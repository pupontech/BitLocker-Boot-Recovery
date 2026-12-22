// SPDX-License-Identifier: MIT
package main

// The update archive: a local folder of Microsoft-signed KEK/db/dbx update
// files, built on the technician's PC from public sources. Nothing is shipped
// in the repository; the archive pins the SHA-256 of every file it knows.
//
// Sources:
//   - github.com/fwupd/dbx-firmware  (the LVFS dbx release mirror; pinned below)
//   - the local PC's Windows\System32\SecureBootUpdates folder (what Windows
//     Update itself installed on this machine) and its WinSxS component store
//     (which keeps superseded versions until component cleanup), or the same
//     folders of a mounted image or another PC's disk
//   - optional extra files an operator supplies (an expanded .msu or .cab),
//     searched recursively and filed by the variable their signature names

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Pin is a known public update and the SHA-256 it must have.
type Pin struct {
	Name     string
	Variable string
	Bytes    int
	SHA256   string
}

// Upstream locations and refresh tuning. Variables, not constants, so tests can
// point the refresh at a local server and skip the waits.
var (
	fwupdRawBase = "https://raw.githubusercontent.com/fwupd/dbx-firmware/main/"
	fwupdAPIList = "https://api.github.com/repos/fwupd/dbx-firmware/contents"

	// httpBodyLimit is the largest response accepted. A larger body is an
	// error, never a silently cut file.
	httpBodyLimit int64 = 8 * 1024 * 1024
	// httpRetryDelays are the waits before the second and third try of a
	// request that failed on the network or with HTTP 429 or 5xx.
	httpRetryDelays = []time.Duration{250 * time.Millisecond, 1 * time.Second}
	httpSleep       = time.Sleep

	// archiveLockStale is the age after which an archive\.lock left behind by
	// a crashed refresh is replaced.
	archiveLockStale = 30 * time.Minute
)

// maxScannedFileBytes is the largest local file read as a possible update.
// Real update files are under 100 KB; folders such as WinSxS also hold large
// cabinets that are not updates.
const maxScannedFileBytes = 4 * 1024 * 1024

// fwupdPins are the files present in fwupd/dbx-firmware main when this version
// was built. A downloaded file whose bytes differ from its pin is rejected.
var fwupdPins = []Pin{
	{"DBUpdate2024.bin", "db", 4832, "ddade5c1354808438e33a565190f4d70ac71a933b15f8cdbec0f04c54f39e23f"},
	{"DBUpdate3P2023.bin", "db", 4829, "7a8fdc1e88638f4299221ca559e4e11c9d960a5b3ae47c92ca4fb11df96fd3ae"},
	{"DBUpdateOROM2023.bin", "db", 4840, "73c1c7a90e321ffd3aff105d903d991ee344b353b945c7b5f9093014afc88ad2"},
	{"DBXUpdate-20100307.x64.bin", "dbx", 3737, "9ffd339ca62d4e14046830a3941f4292df88606b0de0e4049bcb75c5ef0f1718"},
	{"DBXUpdate-20140413.x64.bin", "dbx", 4011, "a1fcafe3ce43172688ab6410140f704c0dfdbed3bf17c1b6ca59021fd979fa97"},
	{"DBXUpdate-20160809.x64.bin", "dbx", 7085, "0a15d385e02757ac103e51f52db5e2bdd3c83b60d8337a9c2ae74fbdb303dd9b"},
	{"DBXUpdate-20200729.x64.bin", "dbx", 14413, "4311abe7062c3a390d6d9b6cc11856ce4db3c5edd2bd233e336cadadb009858e"},
	{"DBXUpdate-20210429.x64.bin", "dbx", 13501, "46ba1f2a0a2ed7aabe20f9b7b2a8d717cb0b514cea83c7a1a24fe25f6b208784"},
	{"DBXUpdate-20220812.x64.bin", "dbx", 13778, "5257ed64cc924e69a5bf0c0e17da83fd1cce2c8a308edbf392b96e5668614ea0"},
	{"DBXUpdate-20230314.x64.bin", "dbx", 13922, "507ab746941d1f1905e71f09a33c0028977cf3b19807a36dd17b6b550cf20be5"},
	{"DBXUpdate-20230509.x64.bin", "dbx", 21170, "3e56c3d9e5b12edbd9e4006413d87fba099de1eba33d2bea566e742166cb366a"},
	{"DBXUpdate-20241101.x64.bin", "dbx", 15125, "2378fdfe035a8373529ce9acb013fc31b59d3a71d4f9bbbc590bfc8536f90787"},
	{"DBXUpdate-20250507.x64.bin", "dbx", 24005, "d4db2daaee9b52a64564b0ce9f83a4dd12ef895f6f209e6f66bc8aeac4dddbb6"},
	{"DBXUpdate-20250902.x64.bin", "dbx", 24053, "74df077175dca7ff8bcd27ce8285656e38097803f803e2d124467273699e4b17"},
	{"DBXUpdate-20260402.x64.bin", "dbx", 24629, "2089e3125e611376cb44326b5765674255443b2484f88de97251939d18055f68"},
	{"DBXUpdate-20260707.x64.bin", "dbx", 17256, "524c796ade42db0048b656f6cf3863832174ae7f58cad6986d1ccae1e3d3ecd1"},
	{"DBXUpdateSVN-20261020-kek2011.x64.bin", "dbx", 3413, "d9d6d3d51a523b472d687a890f1b77307ae11475c9fef68503457b73cb39e56b"},
	{"DBXUpdateSVN-20261020-kek2023.x64.bin", "dbx", 3432, "18a89ef660cf7f9d6753789f3fef61b506e06265e7fc0a5f50f97e8189e871d0"},
}

// ArchiveManifestFile describes one file in archive/manifest.json.
type ArchiveManifestFile struct {
	File          string `json:"file"`
	Variable      string `json:"variable"`
	Bytes         int    `json:"bytes"`
	SHA256        string `json:"sha256"`
	PayloadSHA256 string `json:"payloadSha256"`
	Stamp         string `json:"stamp,omitempty"`
	Anchor        string `json:"anchor,omitempty"`
	Lists         []int  `json:"lists,omitempty"`
	Entries       int    `json:"entries,omitempty"`
	Pinned        bool   `json:"pinned"`
	Source        string `json:"source"`
	SignedFor     string `json:"signedFor,omitempty"`  // variable the signature covers
	Attributes    uint32 `json:"attributes,omitempty"` // attributes the signature covers
	Signer        string `json:"signer,omitempty"`
	SigVerified   bool   `json:"sigVerified"`
	// Trust is "pinned" (bytes match a pin), "signature" (the signature
	// verifies under the certificate in the file; no trusted key was consulted)
	// or "structure" (neither).
	Trust string `json:"trust"`
}

// ArchiveManifest is archive/manifest.json.
type ArchiveManifest struct {
	Schema       int                   `json:"schema"`
	Tool         string                `json:"tool"`
	GeneratedAt  string                `json:"generatedAt"`
	Architecture string                `json:"architecture"`
	Files        []ArchiveManifestFile `json:"files"`
	Warnings     []string              `json:"warnings,omitempty"`
}

// ArchiveOptions are the inputs of `sbx archive refresh`.
// ArchiveOptions are the inputs of `sbx archive refresh`.
type ArchiveOptions struct {
	OutDir string
	// WindowsDir is the SecureBootUpdates folder, or a Windows folder (or the
	// root of a mounted image that holds Windows\), whose
	// System32\SecureBootUpdates and WinSxS are scanned. "" = this PC's
	// %SystemRoot%; "-" = skip.
	WindowsDir string
	// WindowsImage is another Windows folder or image root to scan the same
	// way (a mounted install image or another PC's disk). "" = none.
	WindowsImage string
	// FromDir is a folder of extra files, searched recursively. A Windows
	// folder or image root is scanned like WindowsImage instead.
	FromDir   string
	NoNetwork bool
	Log       func(format string, args ...any)
}

// errBodyTooLarge marks a response over httpBodyLimit.
var errBodyTooLarge = errors.New("response is larger than the size limit")

type httpStatusError struct {
	code int
	url  string
}

func (e *httpStatusError) Error() string { return fmt.Sprintf("HTTP %d from %s", e.code, e.url) }

// httpRetryable reports whether a failed request is worth another try.
func httpRetryable(err error) bool {
	if errors.Is(err, errBodyTooLarge) {
		return false
	}
	var se *httpStatusError
	if errors.As(err, &se) {
		return se.code == http.StatusTooManyRequests || se.code >= 500
	}
	return true // network error
}

// httpGetOnce runs one GET. With etag set it asks for the body only if it
// changed; notModified reports a 304 answer to that.
func httpGetOnce(client *http.Client, url, etag string) (body []byte, newETag string, notModified bool, err error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, "", false, err
	}
	req.Header.Set("User-Agent", "sbx-archive-builder")
	req.Header.Set("Accept", "application/vnd.github+json")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified && etag != "" {
		return nil, etag, true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", false, &httpStatusError{resp.StatusCode, url}
	}
	body, err = io.ReadAll(io.LimitReader(resp.Body, httpBodyLimit+1))
	if err != nil {
		return nil, "", false, err
	}
	if int64(len(body)) > httpBodyLimit {
		return nil, "", false, fmt.Errorf("%s: %w (%d bytes); not used", url, errBodyTooLarge, httpBodyLimit)
	}
	return body, resp.Header.Get("ETag"), false, nil
}

// httpGetRetry is httpGetOnce with up to len(httpRetryDelays) more tries.
func httpGetRetry(client *http.Client, url, etag string) ([]byte, string, bool, error) {
	for attempt := 0; ; attempt++ {
		body, tag, nm, err := httpGetOnce(client, url, etag)
		if err == nil || !httpRetryable(err) || attempt >= len(httpRetryDelays) {
			if err != nil && attempt > 0 {
				err = fmt.Errorf("%w (after %d tries)", err, attempt+1)
			}
			return body, tag, nm, err
		}
		httpSleep(httpRetryDelays[attempt])
	}
}

func httpGet(client *http.Client, url string) ([]byte, error) {
	body, _, _, err := httpGetRetry(client, url, "")
	return body, err
}

// httpCacheEntry is one URL in archive\.cache.json.
type httpCacheEntry struct {
	ETag string `json:"etag"`
	Body []byte `json:"body"`
}

// archiveHTTPCache is archive\.cache.json: the ETag and body of each listing
// fetched, so a refresh asks GitHub "changed since?" and a 304 costs nothing.
type archiveHTTPCache struct {
	path    string
	Entries map[string]httpCacheEntry `json:"entries"`
	dirty   bool
}

func loadHTTPCache(dir string) *archiveHTTPCache {
	c := &archiveHTTPCache{path: filepath.Join(dir, ".cache.json"), Entries: map[string]httpCacheEntry{}}
	if raw, err := os.ReadFile(c.path); err == nil {
		var disk archiveHTTPCache
		if json.Unmarshal(raw, &disk) == nil && disk.Entries != nil {
			c.Entries = disk.Entries
		}
	}
	return c
}

// get fetches url, sending the cached ETag; a 304 returns the cached body.
func (c *archiveHTTPCache) get(client *http.Client, url string) ([]byte, error) {
	prev, have := c.Entries[url]
	etag := ""
	if have && prev.Body != nil {
		etag = prev.ETag
	}
	body, tag, notModified, err := httpGetRetry(client, url, etag)
	if err != nil {
		return nil, err
	}
	if notModified {
		return prev.Body, nil
	}
	if tag != "" {
		c.Entries[url] = httpCacheEntry{ETag: tag, Body: body}
		c.dirty = true
	} else if have {
		delete(c.Entries, url)
		c.dirty = true
	}
	return body, nil
}

func (c *archiveHTTPCache) save() error {
	if !c.dirty {
		return nil
	}
	return writeJSONAtomic(c.path, c)
}

// acquireArchiveLock takes dir\.lock by exclusive create. A lock younger than
// archiveLockStale means another refresh is running; an older one is left
// over from a crash and is replaced. The returned function removes the lock.
func acquireArchiveLock(dir string) (func(), error) {
	path := filepath.Join(dir, ".lock")
	busy := fmt.Errorf("another archive refresh is running (lock file %s); wait or delete it if stale", path)
	for try := 0; try < 2; try++ {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err == nil {
			_, _ = fmt.Fprintf(f, "pid %d\nstarted %s\n", os.Getpid(), time.Now().UTC().Format(time.RFC3339))
			_ = f.Close()
			return func() { _ = os.Remove(path) }, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("cannot create the archive lock %s: %w", path, err)
		}
		st, serr := os.Stat(path)
		if serr == nil && time.Since(st.ModTime()) < archiveLockStale {
			return nil, busy
		}
		if rerr := os.Remove(path); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			return nil, fmt.Errorf("cannot replace the stale archive lock %s: %w", path, rerr)
		}
	}
	return nil, busy
}

func validUpdateBytes(raw []byte) (*Envelope, error) {
	env, err := SplitUpdate(raw)
	if err != nil {
		return nil, err
	}
	if err := env.Database.Supported(); err != nil {
		return nil, err
	}
	if RejectsDuplicateRecords(env.Database) {
		return nil, errors.New("update repeats a record inside one payload")
	}
	return env, nil
}

// Source labels and the archive file name prefix each local source uses.
const (
	sourceSecureBootUpdates = "local Windows SecureBootUpdates"
	sourceWinSxS            = "Windows WinSxS component store"
	sourceOperator          = "operator-supplied folder"
)

// isDeltaFile reports a PA30/PA31 delta (express package), which is a patch
// against another file and not an update.
func isDeltaFile(raw []byte) bool {
	return len(raw) >= 4 && (string(raw[:4]) == "PA30" || string(raw[:4]) == "PA31")
}

// classifyBySignature returns the archive folder the signature of raw names
// ("dbx", "db", "kek"), the check, and "" when the signature names none or
// cannot be read.
func classifyBySignature(raw []byte) (string, *AuthCheck) {
	c, err := CheckAuth2(raw, nil)
	if err != nil || c == nil || c.SignedFor == "" {
		return "", c
	}
	v := strings.ToLower(c.SignedFor)
	for _, av := range archiveVariables {
		if av == v {
			return v, c
		}
	}
	return "", c
}

// nameVariableLoose guesses the variable of an operator-supplied file by name.
func nameVariableLoose(lower string) string {
	switch {
	case strings.Contains(lower, "dbx"):
		return "dbx"
	case strings.Contains(lower, "kek"):
		return "kek"
	case strings.Contains(lower, "db"):
		return "db"
	}
	return ""
}

// nameVariableWindows guesses the variable of a file in a Windows folder by
// name. SBAT level and policy files have no variable.
func nameVariableWindows(lower string) string {
	switch {
	case strings.Contains(lower, "dbx"):
		return "dbx"
	case strings.HasPrefix(lower, "kekupdate"):
		return "kek"
	case strings.HasPrefix(lower, "db") || strings.Contains(lower, "dbupdate"):
		return "db"
	}
	return ""
}

// winsxsUpdateName matches the update file names looked for in WinSxS.
func winsxsUpdateName(lower string) bool {
	if filepath.Ext(lower) != ".bin" {
		return false
	}
	return strings.HasPrefix(lower, "dbxupdate") || strings.HasPrefix(lower, "dbupdate") || strings.HasPrefix(lower, "kekupdate")
}

// winsxsComponentDir reports a WinSxS component folder that can hold Secure
// Boot update files. On Windows 11 24H2 they sit in
// amd64_microsoft-windows-s..boot-firmwareupdate_<version>; "secureboot" also
// covers untruncated names.
func winsxsComponentDir(lower string) bool {
	return strings.Contains(lower, "firmwareupdate") || strings.Contains(lower, "secureboot")
}

func isDir(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.IsDir()
}

// windowsRootOf returns the Windows folder (the one holding System32 and
// WinSxS) that dir is or contains: C:\Windows, an image root holding
// Windows\, or "" when dir is neither.
func windowsRootOf(dir string) string {
	switch {
	case isDir(filepath.Join(dir, "WinSxS")) || isDir(filepath.Join(dir, "System32", "SecureBootUpdates")):
		return dir
	case isDir(filepath.Join(dir, "Windows", "WinSxS")) || isDir(filepath.Join(dir, "Windows", "System32", "SecureBootUpdates")):
		return filepath.Join(dir, "Windows")
	}
	return ""
}

// windowsScanTargets turns the options into SecureBootUpdates folders and
// Windows roots (for WinSxS) to scan, each once.
func windowsScanTargets(opts ArchiveOptions) (sbuDirs, roots []string) {
	seen := map[string]bool{}
	addSBU := func(d string) {
		if k := "s:" + strings.ToLower(filepath.Clean(d)); d != "" && !seen[k] {
			seen[k] = true
			sbuDirs = append(sbuDirs, d)
		}
	}
	addRoot := func(r string) {
		if k := "r:" + strings.ToLower(filepath.Clean(r)); r != "" && !seen[k] {
			seen[k] = true
			roots = append(roots, r)
		}
	}
	addWindows := func(dir string) {
		if root := windowsRootOf(dir); root != "" {
			addSBU(filepath.Join(root, "System32", "SecureBootUpdates"))
			addRoot(root)
			return
		}
		addSBU(dir)
		// A SecureBootUpdates folder given directly: its Windows folder is two up.
		parent := filepath.Dir(dir)
		if strings.EqualFold(filepath.Base(dir), "SecureBootUpdates") && strings.EqualFold(filepath.Base(parent), "System32") {
			addRoot(filepath.Dir(parent))
		}
	}
	switch opts.WindowsDir {
	case "-":
	case "":
		if sr := os.Getenv("SystemRoot"); sr != "" {
			addWindows(sr)
		}
	default:
		addWindows(opts.WindowsDir)
	}
	if opts.WindowsImage != "" {
		addWindows(opts.WindowsImage)
	}
	if opts.FromDir != "" {
		if root := windowsRootOf(opts.FromDir); root != "" {
			addWindows(root)
		}
	}
	return sbuDirs, roots
}

// RefreshArchive builds or refreshes the update archive in opts.OutDir.
func RefreshArchive(opts ArchiveOptions) (*ArchiveManifest, error) {
	logf := opts.Log
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if st, err := os.Stat(opts.OutDir); err == nil && !st.IsDir() {
		return nil, fmt.Errorf("%s exists and is not a folder", opts.OutDir)
	}
	if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
		return nil, err
	}
	unlock, err := acquireArchiveLock(opts.OutDir)
	if err != nil {
		return nil, err
	}
	defer unlock()
	for _, v := range archiveVariables {
		if err := os.MkdirAll(filepath.Join(opts.OutDir, v), 0o755); err != nil {
			return nil, err
		}
	}
	client := &http.Client{Timeout: 120 * time.Second}
	manifest := &ArchiveManifest{
		Schema:       2,
		Tool:         toolName() + " " + Version,
		GeneratedAt:  time.Now().UTC().Format(time.RFC3339),
		Architecture: "x64",
	}
	warn := func(format string, args ...any) {
		manifest.Warnings = append(manifest.Warnings, fmt.Sprintf(format, args...))
	}

	// held maps variable -> SHA-256 -> archive file name, so the same bytes
	// found in a second place are not stored twice.
	held := map[string]map[string]string{}
	for _, v := range archiveVariables {
		held[v] = map[string]string{}
		entries, _ := os.ReadDir(filepath.Join(opts.OutDir, v))
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if raw, rerr := os.ReadFile(filepath.Join(opts.OutDir, v, e.Name())); rerr == nil {
				if _, ok := held[v][sha256Hex(raw)]; !ok {
					held[v][sha256Hex(raw)] = e.Name()
				}
			}
		}
	}

	store := func(variable, name string, raw []byte, source string, pinned bool) bool {
		if _, perr := validUpdateBytes(raw); perr != nil {
			warn("%s (%s): not a valid signed update: %v", name, source, perr)
			logf("  skipped %s from %s: %v", name, source, perr)
			return false
		}
		dest := filepath.Join(opts.OutDir, variable, name)
		if existing, err := os.ReadFile(dest); err == nil && sha256Hex(existing) == sha256Hex(raw) {
			return true
		}
		if have, ok := held[variable][sha256Hex(raw)]; ok && !pinned && have != name {
			logf("  have %s/%s (same bytes as %s from %s)", variable, have, name, source)
			return true
		}
		if err := writeFileAtomic(dest, raw); err != nil {
			warn("%s: cannot write: %v", name, err)
			return false
		}
		held[variable][sha256Hex(raw)] = name
		logf("  added %s/%s (%d bytes, %s)", variable, name, len(raw), source)
		return true
	}

	// ingest classifies one local file by its signature (the variable it is
	// signed for), falling back to the name, and stores it. nameVar guesses by
	// name; quietInvalid skips files that are not valid updates without a
	// warning (placeholders such as a 3-byte dbupdate.bin in Windows folders).
	ingest := func(path, prefix, source string, nameVar func(string) string, quietInvalid bool) {
		base := filepath.Base(path)
		lower := strings.ToLower(base)
		st, err := os.Stat(path)
		if err != nil || st.IsDir() || st.Size() > maxScannedFileBytes {
			return
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return
		}
		guess := nameVar(lower)
		if isDeltaFile(raw) {
			if guess != "" {
				warn("%s (%s): a %s delta from an express package, not an update; skipped", path, source, string(raw[:4]))
			}
			return
		}
		_, splitErr := SplitUpdate(raw)
		if splitErr != nil && (quietInvalid || !strings.EqualFold(filepath.Ext(base), ".bin")) {
			return // not an update at all
		}
		variable, check := classifyBySignature(raw)
		switch {
		case variable != "" && !check.SigOK:
			warn("%s (%s): signed for %s but the signature does not verify; skipped", path, source, check.SignedFor)
			return
		case variable == "" && check != nil && check.SignedFor != "":
			logf("  skipped %s: an update for %s, which the archive does not hold", path, check.SignedFor)
			return
		case variable == "":
			variable = guess
		}
		if variable == "" {
			return
		}
		if quietInvalid {
			if _, verr := validUpdateBytes(raw); verr != nil {
				return
			}
		}
		name := fmt.Sprintf("%s-%s-%s.bin", prefix, kitCleanName(stemOf(base)), sha256Hex(raw)[:8])
		store(variable, strings.ToLower(name), raw, source, false)
	}

	// 1. Pinned fwupd/dbx-firmware files.
	pinnedNames := map[string]bool{}
	for _, pin := range fwupdPins {
		pinnedNames[pin.Name] = true
		destName := "fwupd-" + pin.Name
		dest := filepath.Join(opts.OutDir, pin.Variable, destName)
		if existing, err := os.ReadFile(dest); err == nil && len(existing) == pin.Bytes && sha256Hex(existing) == pin.SHA256 {
			logf("  have %s/%s", pin.Variable, destName)
			continue
		}
		if opts.NoNetwork {
			warn("offline: %s is not in the archive yet", destName)
			continue
		}
		raw, err := httpGet(client, fwupdRawBase+pin.Name)
		if err != nil {
			warn("%s: download failed: %v", pin.Name, err)
			logf("  FAILED %s: %v", pin.Name, err)
			continue
		}
		if len(raw) != pin.Bytes || sha256Hex(raw) != pin.SHA256 {
			warn("%s: downloaded bytes do not match the pinned SHA-256; not stored", pin.Name)
			logf("  REJECTED %s: hash differs from the pin", pin.Name)
			continue
		}
		store(pin.Variable, destName, raw, "github.com/fwupd/dbx-firmware", true)
	}

	// 2. Files upstream added after this build (unpinned, structurally valid only).
	if !opts.NoNetwork {
		cache := loadHTTPCache(opts.OutDir)
		if body, err := cache.get(client, fwupdAPIList); err == nil {
			var items []struct {
				Name string `json:"name"`
				Type string `json:"type"`
			}
			if uerr := json.Unmarshal(body, &items); uerr != nil {
				warn("upstream listing unreadable (%v); using pinned files only", uerr)
			}
			for _, it := range items {
				if it.Type != "file" || !strings.HasSuffix(it.Name, ".bin") || pinnedNames[it.Name] {
					continue
				}
				var variable string
				switch {
				case regexp.MustCompile(`^DBXUpdate.*\.x64\.bin$`).MatchString(it.Name):
					variable = "dbx"
				case regexp.MustCompile(`^DBUpdate.*\.bin$`).MatchString(it.Name):
					variable = "db"
				default:
					continue
				}
				if _, serr := os.Stat(filepath.Join(opts.OutDir, variable, "fwupd-"+it.Name)); serr == nil {
					continue
				}
				raw, gerr := httpGet(client, fwupdRawBase+it.Name)
				if gerr != nil {
					warn("%s: %v", it.Name, gerr)
					continue
				}
				if _, verr := validUpdateBytes(raw); verr != nil {
					warn("%s: new upstream file is not a valid update: %v", it.Name, verr)
					continue
				}
				store(variable, "fwupd-"+it.Name, raw, "github.com/fwupd/dbx-firmware", false)
			}
		} else {
			logf("  upstream listing unavailable (%v); using pinned files only", err)
			warn("upstream listing unavailable (%v); using pinned files only", err)
		}
		if serr := cache.save(); serr != nil {
			logf("  cannot save the download cache: %v", serr)
		}
	}

	// 3. Windows folders: this PC's (or an image's) SecureBootUpdates and the
	// WinSxS component store, which keeps superseded versions until cleanup.
	sbuDirs, winRoots := windowsScanTargets(opts)
	for _, dir := range sbuDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ".bin") {
				continue
			}
			ingest(filepath.Join(dir, e.Name()), "win", sourceSecureBootUpdates, nameVariableWindows, true)
		}
	}
	for _, root := range winRoots {
		sxs := filepath.Join(root, "WinSxS")
		comps, err := os.ReadDir(sxs)
		if err != nil {
			continue
		}
		for _, c := range comps {
			if !c.IsDir() || !winsxsComponentDir(strings.ToLower(c.Name())) {
				continue
			}
			files, ferr := os.ReadDir(filepath.Join(sxs, c.Name()))
			if ferr != nil {
				continue
			}
			for _, f := range files {
				if f.IsDir() || !winsxsUpdateName(strings.ToLower(f.Name())) {
					continue
				}
				ingest(filepath.Join(sxs, c.Name(), f.Name()), "winsxs", sourceWinSxS, nameVariableWindows, true)
			}
		}
	}

	// 4. Files an operator supplied, searched recursively (an expanded .msu or
	// .cab). A Windows folder or image root was scanned in step 3 instead.
	if opts.FromDir != "" && windowsRootOf(opts.FromDir) == "" {
		var paths []string
		werr := filepath.WalkDir(opts.FromDir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if path == opts.FromDir {
					return err
				}
				return nil // unreadable subfolder
			}
			if d.Type().IsRegular() {
				paths = append(paths, path)
			}
			return nil
		})
		if werr != nil {
			warn("extra folder unreadable: %v", werr)
		}
		sort.Strings(paths)
		for _, p := range paths {
			ingest(p, "local", sourceOperator, nameVariableLoose, false)
		}
	}

	// 5. Manifest from whatever is now in the archive.
	pinByDest := map[string]Pin{}
	for _, p := range fwupdPins {
		pinByDest[p.Variable+"/fwupd-"+p.Name] = p
	}
	for _, v := range archiveVariables {
		entries, err := os.ReadDir(filepath.Join(opts.OutDir, v))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || strings.EqualFold(e.Name(), "README.txt") {
				continue
			}
			ext := strings.ToLower(filepath.Ext(e.Name()))
			if ext != ".bin" && ext != ".efiauth2" {
				continue
			}
			raw, rerr := os.ReadFile(filepath.Join(opts.OutDir, v, e.Name()))
			if rerr != nil {
				continue
			}
			env, verr := validUpdateBytes(raw)
			if verr != nil {
				warn("%s/%s: %v", v, e.Name(), verr)
				continue
			}
			rec := ArchiveManifestFile{
				File:          v + "/" + e.Name(),
				Variable:      v,
				Bytes:         len(raw),
				SHA256:        sha256Hex(raw),
				PayloadSHA256: sha256Hex(env.Payload),
				Lists:         env.Database.Counts(),
				Entries:       env.Database.TotalEntries(),
				Source:        "archive",
			}
			if st := AuthStamp(env.Stamp); !st.IsZero() {
				rec.Stamp = st.Format("2006-01-02")
			}
			if issuer, aerr := ParseSignerIssuer(env.Signature); aerr == nil {
				rec.Anchor = issuer
			}
			if pin, ok := pinByDest[v+"/"+e.Name()]; ok && pin.SHA256 == rec.SHA256 {
				rec.Pinned = true
				rec.Source = "github.com/fwupd/dbx-firmware"
			} else if pinFor(v, e.Name()) != nil {
				rec.Pinned = false
				rec.Source = "name matches a pin but the bytes differ - re-run the refresh"
				warn("%s/%s: bytes do not match the pinned SHA-256; the file is ignored by the solver until refreshed", v, e.Name())
			} else if strings.HasPrefix(e.Name(), "win-") {
				rec.Source = sourceSecureBootUpdates
			} else if strings.HasPrefix(e.Name(), "winsxs-") {
				rec.Source = sourceWinSxS
			} else if strings.HasPrefix(e.Name(), "local-") {
				rec.Source = sourceOperator
			} else if strings.HasPrefix(e.Name(), "fwupd-") {
				rec.Source = "github.com/fwupd/dbx-firmware (newer than this build's pins)"
				warn("%s/%s: accepted although it is not in this build's pinned list (unpinned)", v, e.Name())
			}
			rec.Trust = "structure"
			if check, cerr := CheckAuth2(raw, nil); cerr == nil {
				rec.SignedFor, rec.Attributes, rec.Signer = check.SignedFor, check.Attributes, check.Signer
				rec.SigVerified = check.SigOK
				if check.SigOK {
					rec.Trust = "signature"
				}
				if _, warning := archiveAuthRule(v, check); warning != "" {
					warn("%s: %s", rec.File, warning)
				}
			}
			if rec.Pinned || KnownFileBySHA256(rec.SHA256) != nil {
				rec.Trust = "pinned"
			}
			manifest.Files = append(manifest.Files, rec)
		}
	}
	sort.Slice(manifest.Files, func(i, j int) bool { return manifest.Files[i].File < manifest.Files[j].File })
	manifestPath := filepath.Join(opts.OutDir, "manifest.json")
	keepGeneratedAtIfUnchanged(manifestPath, manifest)
	if err := writeJSONAtomic(manifestPath, manifest); err != nil {
		return nil, err
	}
	return manifest, nil
}

// keepGeneratedAtIfUnchanged reuses the old manifest's time stamp when nothing
// else differs, so a refresh that changes nothing leaves manifest.json as it was.
func keepGeneratedAtIfUnchanged(path string, m *ArchiveManifest) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var old ArchiveManifest
	if json.Unmarshal(raw, &old) != nil || old.GeneratedAt == "" {
		return
	}
	cur := *m
	cur.GeneratedAt = old.GeneratedAt
	a, aerr := json.Marshal(old)
	b, berr := json.Marshal(cur)
	if aerr == nil && berr == nil && string(a) == string(b) {
		m.GeneratedAt = old.GeneratedAt
	}
}

// SummariseManifest returns per-variable counts and total bytes.
func SummariseManifest(m *ArchiveManifest) (counts map[string]int, bytes int, total int) {
	counts = map[string]int{}
	for _, f := range m.Files {
		counts[f.Variable]++
		bytes += f.Bytes
		total++
	}
	return
}

// AuthFor returns the signature check of one archived update, named by its path
// ("dbx/file.bin") or, when that is unambiguous, by its base name. It returns
// nil for a file that is not in the archive and for an inferred prefix, which
// has no signature. No trust list is applied, so ChainsTo is always empty; use
// CheckAuth2 with TrustCertificates for that.
func (a *Archive) AuthFor(pathOrBase string) *AuthCheck {
	u := a.Lookup[pathOrBase]
	if u == nil {
		for _, list := range a.ByVar {
			for _, c := range list {
				if c.Base != pathOrBase {
					continue
				}
				if u != nil {
					return nil
				}
				u = c
			}
		}
	}
	if u == nil || u.Hypothesis {
		return nil
	}
	check, err := CheckAuth2(u.Raw, nil)
	if err != nil {
		return nil
	}
	return check
}

// archiveAuthRule decides what a signature check means for a file in the
// archive folder of variable. A file is dropped only when the signature proves
// it cannot work there:
//   - the signed content matches another variable, or
//   - the signed content matches this variable but the RSA signature is wrong.
//
// Everything else is kept with a warning: a signature this code cannot check,
// and one that matches no known variable and attribute combination (the content
// may be altered, or signed in a way not modelled here). Firmware refuses such
// a file if it is bad, and kit-check refuses it before that.
func archiveAuthRule(variable string, c *AuthCheck) (drop bool, warning string) {
	switch {
	case c.SignedFor != "" && !strings.EqualFold(c.SignedFor, variable):
		return true, "skipped: signed for " + c.SignedFor + ", not " + variable
	case !c.Checkable:
		return false, "signature not checkable: " + c.Reason
	case c.SignedFor != "" && !c.SigOK:
		return true, "skipped: signature does not verify"
	case !c.SigOK:
		return false, "signature mismatch: " + c.Reason
	}
	return false, ""
}

// ApplyAuthRules runs archiveAuthRule over every loaded update, removes the
// dropped ones from ByVar and Lookup, and records the warnings. LoadArchive
// must call it once before it returns.
func (a *Archive) ApplyAuthRules() {
	for _, v := range archiveVariables {
		var keep []*Update
		for _, u := range a.ByVar[v] {
			drop := false
			if c := a.AuthFor(u.Path); c != nil {
				var warning string
				if drop, warning = archiveAuthRule(v, c); warning != "" {
					a.Warnings = append(a.Warnings, u.Path+": "+warning)
				}
			}
			if drop {
				delete(a.Lookup, u.Path)
				continue
			}
			keep = append(keep, u)
		}
		a.ByVar[v] = keep
	}
}
