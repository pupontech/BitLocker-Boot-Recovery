// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// writeTestFile writes raw to dir/rel, creating folders.
func writeTestFile(t *testing.T, dir, rel string, raw []byte) string {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// archiveFiles lists "variable/name" of the update files in an archive folder.
func archiveFiles(t *testing.T, dir string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, v := range archiveVariables {
		entries, _ := os.ReadDir(filepath.Join(dir, v))
		for _, e := range entries {
			out[v+"/"+e.Name()] = true
		}
	}
	return out
}

// findPrefix returns the archive file in variable whose name starts with prefix.
func findPrefix(files map[string]bool, variable, prefix string) string {
	for f := range files {
		if strings.HasPrefix(f, variable+"/"+prefix) {
			return f
		}
	}
	return ""
}

func TestArchiveLockBlocksSecondRefresh(t *testing.T) {
	out := t.TempDir()
	lock := filepath.Join(out, ".lock")

	release, err := acquireArchiveLock(out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acquireArchiveLock(out); err == nil || !strings.Contains(err.Error(), "another archive refresh is running") {
		t.Fatalf("second lock: %v", err)
	}
	if _, err := RefreshArchive(ArchiveOptions{OutDir: out, WindowsDir: "-", NoNetwork: true}); err == nil || !strings.Contains(err.Error(), "another archive refresh is running") || !strings.Contains(err.Error(), lock) {
		t.Fatalf("refresh under a fresh lock: %v", err)
	}
	release()
	if _, err := os.Stat(lock); !os.IsNotExist(err) {
		t.Fatalf("lock not removed: %v", err)
	}

	// A lock left by a crash 31 minutes ago is replaced, and removed after.
	writeTestFile(t, out, ".lock", []byte("pid 1\n"))
	old := time.Now().Add(-31 * time.Minute)
	if err := os.Chtimes(lock, old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := RefreshArchive(ArchiveOptions{OutDir: out, WindowsDir: "-", NoNetwork: true}); err != nil {
		t.Fatalf("refresh with a stale lock: %v", err)
	}
	if _, err := os.Stat(lock); !os.IsNotExist(err) {
		t.Fatalf("lock left after the refresh: %v", err)
	}
}

func TestFromDirRecursiveClassifiesBySignature(t *testing.T) {
	signer := newRSAID(t, "Signer", nil, 0)
	from, out := t.TempDir(), t.TempDir()
	payload := func(seed uint32) []byte { return shaList(fakeRecord(0x51, seed)) }

	// Names that point at the wrong variable, or at none, deep in subfolders.
	writeTestFile(t, from, "pkg/a/b/kekish.bin", signAuth2(t, signer, "dbx", payload(1), signOptions{}))
	writeTestFile(t, from, "pkg/payload.dat", signAuth2(t, signer, "db", payload(2), signOptions{}))
	writeTestFile(t, from, "pkg/c/dbxupdate.bin", signAuth2(t, signer, "KEK", payload(3), signOptions{}))
	// Unsigned (opaque signature): falls back to the name.
	writeTestFile(t, from, "pkg/d/kek-extra.bin", fakeUpdateBytes(payload(4)))
	// A delta from an express package.
	writeTestFile(t, from, "pkg/e/dbxupdate.bin", append([]byte("PA30"), bytes.Repeat([]byte{7}, 60)...))
	// Signed for dbx, but the signature is broken.
	broken := signAuth2(t, signer, "dbx", payload(5), signOptions{signedAttrs: true})
	broken[len(broken)-len(payload(5))-1] ^= 1
	writeTestFile(t, from, "pkg/f/other.bin", broken)
	// Not an update at all, with a name that would match.
	writeTestFile(t, from, "pkg/g/dbghelp.dll", []byte("MZ not an update"))

	m, err := RefreshArchive(ArchiveOptions{OutDir: out, WindowsDir: "-", FromDir: from, NoNetwork: true})
	if err != nil {
		t.Fatal(err)
	}
	files := archiveFiles(t, out)
	for _, want := range []struct{ variable, prefix string }{
		{"dbx", "local-kekish-"},
		{"db", "local-payload-"},
		{"kek", "local-dbxupdate-"},
		{"kek", "local-kek-extra-"},
	} {
		if findPrefix(files, want.variable, want.prefix) == "" {
			t.Errorf("no %s/%s* in %v", want.variable, want.prefix, files)
		}
	}
	if len(files) != 4 {
		t.Errorf("archive holds %d files, want 4: %v", len(files), files)
	}
	joined := strings.Join(m.Warnings, "\n")
	if !strings.Contains(joined, "PA30 delta") {
		t.Errorf("no delta warning in:\n%s", joined)
	}
	if !strings.Contains(joined, "signature does not verify; skipped") {
		t.Errorf("no broken-signature warning in:\n%s", joined)
	}
	if strings.Contains(joined, "dbghelp") {
		t.Errorf("a non-update file was reported:\n%s", joined)
	}
	for _, f := range m.Files {
		if f.Source != sourceOperator {
			t.Errorf("%s source %q", f.File, f.Source)
		}
	}
}

// writeFakeWindows builds a Windows folder with SecureBootUpdates and WinSxS.
func writeFakeWindows(t *testing.T, root string, signer *rsaID) {
	t.Helper()
	payload := func(seed uint32) []byte { return shaList(fakeRecord(0x52, seed)) }
	comp := "WinSxS/amd64_microsoft-windows-s..boot-firmwareupdate_31bf3856ad364e35_10.0.26100.1_none_0123456789abcdef/"
	sameDbx := signAuth2(t, signer, "dbx", payload(1), signOptions{})
	writeTestFile(t, root, "System32/SecureBootUpdates/dbxupdate.bin", sameDbx)
	writeTestFile(t, root, "System32/SecureBootUpdates/dbupdate.bin", []byte("#\r\n")) // placeholder
	writeTestFile(t, root, "System32/SecureBootUpdates/KEKUpdate.bin", signAuth2(t, signer, "KEK", payload(2), signOptions{}))
	writeTestFile(t, root, "System32/SecureBootUpdates/SbatLevel.txt", []byte("sbat,1\n"))
	writeTestFile(t, root, comp+"dbxupdate.bin", sameDbx)                                                    // same bytes: stored once
	writeTestFile(t, root, comp+"DBXUpdate2024.bin", signAuth2(t, signer, "dbx", payload(3), signOptions{})) // an older version
	writeTestFile(t, root, comp+"KEKUpdate_OEM.bin", signAuth2(t, signer, "KEK", payload(4), signOptions{}))
	writeTestFile(t, root, comp+"dbupdate2024.bin", signAuth2(t, signer, "db", payload(5), signOptions{}))
	writeTestFile(t, root, comp+"notes.txt", []byte("x"))
	// Another component: not a Secure Boot one, not scanned.
	writeTestFile(t, root, "WinSxS/amd64_microsoft-windows-notepad_31bf_10.0_none_aa/dbxupdate.bin", signAuth2(t, signer, "dbx", payload(6), signOptions{}))
}

func TestWinSxSScanIncludesKEK(t *testing.T) {
	signer := newRSAID(t, "Signer", nil, 0)
	img := t.TempDir()
	writeFakeWindows(t, filepath.Join(img, "Windows"), signer)

	check := func(t *testing.T, opts ArchiveOptions) {
		t.Helper()
		m, err := RefreshArchive(opts)
		if err != nil {
			t.Fatal(err)
		}
		files := archiveFiles(t, opts.OutDir)
		for _, want := range []struct{ variable, prefix string }{
			{"dbx", "win-dbxupdate-"},
			{"kek", "win-kekupdate-"},
			{"dbx", "winsxs-dbxupdate2024-"},
			{"kek", "winsxs-kekupdate_oem-"},
			{"db", "winsxs-dbupdate2024-"},
		} {
			if findPrefix(files, want.variable, want.prefix) == "" {
				t.Errorf("no %s/%s* in %v", want.variable, want.prefix, files)
			}
		}
		if len(files) != 5 {
			t.Errorf("archive holds %d files, want 5: %v", len(files), files)
		}
		for _, f := range m.Files {
			want := sourceSecureBootUpdates
			if strings.Contains(f.File, "/winsxs-") {
				want = sourceWinSxS
			}
			if f.Source != want {
				t.Errorf("%s source %q, want %q", f.File, f.Source, want)
			}
		}
	}
	t.Run("windows-dir is an image root", func(t *testing.T) {
		check(t, ArchiveOptions{OutDir: t.TempDir(), WindowsDir: img, NoNetwork: true})
	})
	t.Run("windows-dir is SecureBootUpdates", func(t *testing.T) {
		check(t, ArchiveOptions{OutDir: t.TempDir(), WindowsDir: filepath.Join(img, "Windows", "System32", "SecureBootUpdates"), NoNetwork: true})
	})
	t.Run("windows image", func(t *testing.T) {
		check(t, ArchiveOptions{OutDir: t.TempDir(), WindowsDir: "-", WindowsImage: filepath.Join(img, "Windows"), NoNetwork: true})
	})
	t.Run("from-dir is a Windows folder", func(t *testing.T) {
		check(t, ArchiveOptions{OutDir: t.TempDir(), WindowsDir: "-", FromDir: img, NoNetwork: true})
	})
}

func TestRefreshOfflineIsIdempotent(t *testing.T) {
	signer := newRSAID(t, "Signer", nil, 0)
	from, out := t.TempDir(), t.TempDir()
	writeTestFile(t, from, "x/dbx-a.bin", signAuth2(t, signer, "dbx", shaList(fakeRecord(0x53, 1)), signOptions{}))
	writeTestFile(t, from, "kek-b.bin", fakeUpdateBytes(shaList(fakeRecord(0x53, 2))))
	opts := ArchiveOptions{OutDir: out, WindowsDir: "-", FromDir: from, NoNetwork: true}
	if _, err := RefreshArchive(opts); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(filepath.Join(out, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond) // a new second in GeneratedAt
	if _, err := RefreshArchive(opts); err != nil {
		t.Fatal(err)
	}
	second, _ := os.ReadFile(filepath.Join(out, "manifest.json"))
	if !bytes.Equal(first, second) {
		t.Fatalf("manifest changed on a second offline refresh:\n%s\n---\n%s", first, second)
	}
	if _, err := os.Stat(filepath.Join(out, ".cache.json")); !os.IsNotExist(err) {
		t.Fatalf("an offline refresh wrote the download cache: %v", err)
	}
}

// stubRetrySleep records retry waits instead of sleeping.
func stubRetrySleep(t *testing.T) *[]time.Duration {
	t.Helper()
	var waits []time.Duration
	old := httpSleep
	httpSleep = func(d time.Duration) { waits = append(waits, d) }
	t.Cleanup(func() { httpSleep = old })
	return &waits
}

func TestHTTPRetryConditionalGetAndLimit(t *testing.T) {
	waits := stubRetrySleep(t)
	var listHits, missingHits int32
	var sawIfNoneMatch atomic.Value
	sawIfNoneMatch.Store("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/list":
			n := atomic.AddInt32(&listHits, 1)
			if n <= 2 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if inm := r.Header.Get("If-None-Match"); inm != "" {
				sawIfNoneMatch.Store(inm)
				if inm == `"v1"` {
					w.WriteHeader(http.StatusNotModified)
					return
				}
			}
			w.Header().Set("ETag", `"v1"`)
			_, _ = w.Write([]byte(`[{"name":"x.bin","type":"file"}]`))
		case "/big":
			_, _ = w.Write(bytes.Repeat([]byte{1}, 2048))
		default:
			atomic.AddInt32(&missingHits, 1)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	client := srv.Client()
	dir := t.TempDir()

	cache := loadHTTPCache(dir)
	body, err := cache.get(client, srv.URL+"/list")
	if err != nil || !strings.Contains(string(body), "x.bin") {
		t.Fatalf("first get: %q %v", body, err)
	}
	if listHits != 3 || len(*waits) != 2 || (*waits)[0] != 250*time.Millisecond || (*waits)[1] != time.Second {
		t.Fatalf("hits %d, waits %v", listHits, *waits)
	}
	if err := cache.save(); err != nil {
		t.Fatal(err)
	}

	// A new refresh reads the cache and gets a 304.
	cache2 := loadHTTPCache(dir)
	body2, err := cache2.get(client, srv.URL+"/list")
	if err != nil || !bytes.Equal(body, body2) || sawIfNoneMatch.Load() != `"v1"` || listHits != 4 {
		t.Fatalf("conditional get: %q %v, If-None-Match %v, hits %d", body2, err, sawIfNoneMatch.Load(), listHits)
	}

	// 404 is not retried.
	*waits = nil
	if _, err := httpGet(client, srv.URL+"/missing"); err == nil || missingHits != 1 || len(*waits) != 0 {
		t.Fatalf("404: err %v, hits %d, waits %v", err, missingHits, *waits)
	}

	// An over-limit body is an error, not a cut file.
	oldLimit := httpBodyLimit
	httpBodyLimit = 1024
	t.Cleanup(func() { httpBodyLimit = oldLimit })
	if b, err := httpGet(client, srv.URL+"/big"); err == nil || !errors.Is(err, errBodyTooLarge) || b != nil {
		t.Fatalf("big body: %d bytes, err %v", len(b), err)
	}
}

func TestRefreshListingFailureIsAWarning(t *testing.T) {
	stubRetrySleep(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	oldRaw, oldList := fwupdRawBase, fwupdAPIList
	fwupdRawBase, fwupdAPIList = srv.URL+"/raw/", srv.URL+"/list"
	t.Cleanup(func() { fwupdRawBase, fwupdAPIList = oldRaw, oldList })

	m, err := RefreshArchive(ArchiveOptions{OutDir: t.TempDir(), WindowsDir: "-"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(m.Warnings, "\n")
	if !strings.Contains(joined, "upstream listing unavailable") || !strings.Contains(joined, "after 3 tries") {
		t.Fatalf("warnings:\n%s", joined)
	}
}

func TestKnownFilesTable(t *testing.T) {
	list, err := parseKnownFiles(knownFilesJSON)
	if err != nil {
		t.Fatal(err)
	}
	want := []int{4011, 4961, 7085, 13778, 13922, 15077, 15125, 16632, 16709, 17160, 17252, 17256, 24005, 24053}
	got := knownSizes("dbx")
	if len(list) != len(want) || len(got) != len(want) {
		t.Fatalf("%d entries, sizes %v", len(list), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("sizes %v, want %v", got, want)
		}
	}
	if k := KnownFileBySize("dbx", 4961); k == nil || k.Describe() != "the 4,961-byte dbxupdate.bin" {
		t.Fatalf("4961: %+v", k)
	}
	if KnownFileBySHA256("") != nil {
		t.Fatal("an empty hash matched")
	}
	full := KnownFile{Name: "dbxupdate.bin", Variable: "dbx", Size: 24053, SHA256: strings.Repeat("ab", 32), KB: "KB0000000", Date: "2025-01-01"}
	if d := full.Describe(); !strings.Contains(d, "24,053-byte") || !strings.Contains(d, "SHA-256 abab") || !strings.Contains(d, "shipped in KB0000000") {
		t.Fatalf("describe: %s", d)
	}
	for _, bad := range []string{`{"schema":2,"files":[]}`, `{"schema":1,"files":[{"name":"x","variable":"pk","size":1}]}`, `{"schema":1,"files":[{"name":"x","variable":"dbx","size":1,"sha256":"AB"}]}`} {
		if _, err := parseKnownFiles([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestKnownVersionNamedInHypothesis(t *testing.T) {
	// fakeUpdateBytes adds 72 envelope bytes and the list 28 header bytes, so a
	// 101-entry prefix of this file is a 4,948-byte file: within half a record
	// of the 4,961-byte dbxupdate.bin version.
	recs := make([][]byte, 110)
	for i := range recs {
		recs[i] = fakeRecord(0x54, uint32(i))
	}
	dir := writeFakeArchive(t, map[string][][]byte{"dbx": {shaList(recs...)}})
	arch, err := LoadArchive(dir)
	if err != nil {
		t.Fatal(err)
	}
	hs := BuildHypotheses(arch, "dbx", nil, true)
	var found *Update
	for _, h := range hs {
		if h.HypEntries == 101 {
			found = h
		}
	}
	if found == nil {
		t.Fatalf("no 101-entry hypothesis among %d", len(hs))
	}
	if note := found.KnownFileNote(); note != "needs the 4,961-byte dbxupdate.bin" {
		t.Fatalf("known-file note %q", note)
	}
	if !strings.Contains(found.HypothesisNote(), "needs the 4,961-byte dbxupdate.bin") {
		t.Fatalf("hypothesis note %q", found.HypothesisNote())
	}
	// An explicit prefix that matches no known size names no file.
	hs = BuildHypotheses(arch, "dbx", []ExplicitHypothesis{{Source: "ua.bin", Entries: 50}}, false)
	if len(hs) != 1 || hs[0].KnownFile() != nil {
		t.Fatalf("explicit: %d hypotheses, known %v", len(hs), hs[0].KnownFile())
	}
	// A signed update is never a known-file hypothesis.
	if arch.ByVar["dbx"][0].KnownFile() != nil {
		t.Fatal("a signed file reports a known version")
	}
}
