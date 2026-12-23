// SPDX-License-Identifier: MIT
package main

// Evidence collection: `sbx vars`, `sbx collect` and `sbx snapshot`.
//
// The evidence folder written by `collect` is the only thing that has to come
// off the locked PC (besides, optionally, the whole disk's BitLocker metadata,
// which `collect` reads itself):
//
//   evidence-<host>-<time>/
//     collect.json        machine (with SMBIOS UUID and serial), firmware state
//                         and the size and SHA-256 of every exported variable
//     export/PK KEK db dbx [dbt]   raw UEFI variable bytes
//     bitlocker.json      BitLocker volumes found on the raw disks, with each
//                         TPM protector's sealed PCR policy
//
// `snapshot` writes the same plus boot/ (copies of the measured boot logs and
// their analysis) and is meant for a healthy PC, as prevention.

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"
)

var secureBootVars = []string{"PK", "KEK", "db", "dbx", "dbt"}

// collectSchema is the collect.json schema this build writes. LoadEvidence
// reads schema 1 (no machineId) and 2.
const collectSchema = 2

// smbiosProbe reads this PC's SMBIOS identity. Tests replace it.
var smbiosProbe = ReadSMBIOS

// The firmware access CollectEvidence uses. Tests replace them.
var (
	collectEnablePrivilege = EnablePrivilege
	collectReadVariable    = ReadFirmwareVariable
	collectScanBitlocker   = ScanBitlocker
)

// MachineID identifies one physical PC: the SMBIOS system UUID and serial,
// plus manufacturer and product for the messages.
type MachineID struct {
	UUID         string `json:"uuid,omitempty"`
	Serial       string `json:"serial,omitempty"`
	Manufacturer string `json:"manufacturer,omitempty"`
	Product      string `json:"product,omitempty"`
}

// machineIDFromSMBIOS keeps only identity values that tell PCs apart: an empty
// UUID (all zeros or FF) stays empty and a factory placeholder serial is dropped.
func machineIDFromSMBIOS(s SMBIOSInfo) *MachineID {
	m := &MachineID{
		UUID:         strings.ToUpper(strings.TrimSpace(s.UUID)),
		Serial:       cleanSerial(s.Serial),
		Manufacturer: strings.TrimSpace(s.Manufacturer),
		Product:      strings.TrimSpace(s.Product),
	}
	if m.UUID == "" && m.Serial == "" && m.Manufacturer == "" && m.Product == "" {
		return nil
	}
	return m
}

// cleanSerial returns "" for the placeholder serials many boards ship with.
func cleanSerial(serial string) string {
	s := strings.TrimSpace(serial)
	switch strings.ToLower(s) {
	case "", "0", "none", "n/a", "na", "default string", "to be filled by o.e.m.", "to be filled by oem",
		"system serial number", "chassis serial number", "not specified", "not applicable", "123456789", "0123456789":
		return ""
	}
	if strings.Trim(s, "0") == "" || strings.Trim(s, "F") == "" || strings.Trim(s, " .") == "" {
		return ""
	}
	return s
}

// ListSummary is the report form of one signature list.
type ListSummary struct {
	Kind    string `json:"kind"`
	Entries int    `json:"entries"`
	Width   int    `json:"width,omitempty"`
}

// VarSummary describes one Secure Boot variable in collect.json.
type VarSummary struct {
	Present      bool          `json:"present"`
	File         string        `json:"file,omitempty"`
	Bytes        int           `json:"bytes"`
	SHA256       string        `json:"sha256,omitempty"`
	EventSHA256  string        `json:"eventSha256,omitempty"`
	Lists        []ListSummary `json:"lists,omitempty"`
	TotalEntries int           `json:"totalEntries,omitempty"`
	Error        string        `json:"error,omitempty"`
}

// WinVersion is the Windows release, when not in WinRE.
type WinVersion struct {
	ProductName    string `json:"productName,omitempty"`
	DisplayVersion string `json:"displayVersion,omitempty"`
	Build          string `json:"build,omitempty"`
	UBR            uint32 `json:"ubr,omitempty"`
}

// BitlockerSummary is the short form stored in collect.json.
type BitlockerSummary struct {
	Volumes       int    `json:"volumes"`
	TPMProtectors int    `json:"tpmProtectors"`
	WithPolicy    int    `json:"withSealedPolicy"`
	Note          string `json:"note,omitempty"`
	TPMLoad       string `json:"tpmLoad,omitempty"` // advisory TPM load check, counts by result
}

// BootLogsSummary lists the copied measured boot logs.
type BootLogsSummary struct {
	Folder     string     `json:"folder"`
	Count      int        `json:"count"`
	Files      []string   `json:"files"`
	ModelALL   string     `json:"modelAll"`
	DbxMatches bool       `json:"dbxMatchesLatestLog"`
	Logs       []*BootLog `json:"logs"`
}

// CollectInfo is collect.json.
type CollectInfo struct {
	Schema            int                    `json:"schema"`
	Tool              string                 `json:"tool"`
	Kind              string                 `json:"kind"`
	CollectedAt       string                 `json:"collectedAt"`
	Host              string                 `json:"host"`
	WinRE             bool                   `json:"winre"`
	Architecture      string                 `json:"architecture"`
	System            SMBIOSInfo             `json:"system"`
	MachineID         *MachineID             `json:"machineId,omitempty"`
	Windows           *WinVersion            `json:"windows,omitempty"`
	SecureBootPresent bool                   `json:"secureBootPresent"`
	SecureBootEnabled bool                   `json:"secureBootEnabled"`
	SecureBootHex     string                 `json:"secureBootHex,omitempty"`
	SetupModePresent  bool                   `json:"setupModePresent"`
	SetupModeValue    byte                   `json:"setupModeValue"`
	Variables         map[string]*VarSummary `json:"variables"`
	Bitlocker         *BitlockerSummary      `json:"bitlocker,omitempty"`
	BootLogs          *BootLogsSummary       `json:"bootLogs,omitempty"`
	BootLog           *BootLogInfo           `json:"bootLog,omitempty"` // current boot's TCG log and PCRs via TBS
	Warnings          []string               `json:"warnings,omitempty"`
}

func archName() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x64"
	case "386":
		return "x86"
	case "arm64":
		return "arm64"
	case "arm":
		return "arm"
	}
	return runtime.GOARCH
}

func readWindowsVersion() (*WinVersion, bool) {
	winre := false
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\MiniNT`, registry.QUERY_VALUE); err == nil {
		winre = true
		k.Close()
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return nil, winre
	}
	defer k.Close()
	v := &WinVersion{}
	if s, _, err := k.GetStringValue("ProductName"); err == nil {
		v.ProductName = s
	}
	if s, _, err := k.GetStringValue("DisplayVersion"); err == nil {
		v.DisplayVersion = s
	}
	if s, _, err := k.GetStringValue("CurrentBuild"); err == nil {
		v.Build = s
	} else if s, _, err := k.GetStringValue("CurrentBuildNumber"); err == nil {
		v.Build = s
	}
	if u, _, err := k.GetIntegerValue("UBR"); err == nil {
		v.UBR = uint32(u)
	}
	return v, winre
}

// SummariseVariable parses a variable for the report and event digest.
func SummariseVariable(name string, data []byte) *VarSummary {
	s := &VarSummary{Present: true, Bytes: len(data), SHA256: sha256Hex(data)}
	if d, err := EventDigestVar(name, data); err == nil {
		s.EventSHA256 = hex.EncodeToString(d[:])
	}
	if name == "dbx" && len(data) == 0 {
		return s // an empty dbx is a valid start state, not a parse error
	}
	if db, err := ParseDatabase(data); err != nil {
		s.Error = err.Error()
	} else {
		for _, l := range db.Lists {
			s.Lists = append(s.Lists, ListSummary{Kind: l.KindName(), Entries: len(l.Records), Width: l.Width})
		}
		s.TotalEntries = db.TotalEntries()
	}
	return s
}

// exeSHA256 returns the SHA-256 of the running sbx.exe binary, or "".
func exeSHA256() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	raw, err := os.ReadFile(exe)
	if err != nil {
		return ""
	}
	return sha256Hex(raw)
}

// diagLogger writes timestamped diagnostic lines to a log file (best effort).
type diagLogger struct {
	lines []string
}

func (l *diagLogger) log(format string, args ...any) {
	line := time.Now().UTC().Format("2006-01-02T15:04:05Z") + "  " + fmt.Sprintf(format, args...)
	l.lines = append(l.lines, line)
}

func (l *diagLogger) flush(path string) {
	if path == "" || len(l.lines) == 0 {
		return
	}
	_ = writeFileAtomic(path, []byte(strings.Join(l.lines, "\r\n")+"\r\n"))
}

// CollectEvidence gathers variables, BitLocker metadata and machine identity
// into outDir. kind is "collect" or "snapshot".
func CollectEvidence(outDir, kind string, withBootLogs bool) (*CollectInfo, error) {
	dlog := &diagLogger{}
	dlog.log("=== sbx %s (%s %s, exeSha256=%s) ===", kind, toolName(), Version, exeSHA256())
	dlog.log("outDir=%s withBootLogs=%v", outDir, withBootLogs)
	if err := collectEnablePrivilege("SeSystemEnvironmentPrivilege"); err != nil {
		dlog.log("ERROR: enable SeSystemEnvironmentPrivilege failed: %v", err)
		return nil, fmt.Errorf("this must run as an administrator (or as SYSTEM from the WinRE command prompt): %v", err)
	}
	dlog.log("SeSystemEnvironmentPrivilege enabled")
	if err := os.MkdirAll(filepath.Join(outDir, "export"), 0o755); err != nil {
		return nil, err
	}
	defer dlog.flush(filepath.Join(outDir, "collect.log"))
	info := &CollectInfo{
		Schema:       collectSchema,
		Tool:         toolName() + " " + Version,
		Kind:         kind,
		CollectedAt:  time.Now().UTC().Format(time.RFC3339),
		Architecture: archName(),
		Variables:    map[string]*VarSummary{},
	}
	info.Host, _ = os.Hostname()
	info.System = smbiosProbe()
	info.MachineID = machineIDFromSMBIOS(info.System)
	if v, winre := readWindowsVersion(); v != nil {
		info.Windows = v
		info.WinRE = winre
		dlog.log("os: %s %s build %s.%d winre=%v arch=%s host=%s", v.ProductName, v.DisplayVersion, v.Build, v.UBR, winre, info.Architecture, info.Host)
	} else {
		info.WinRE = winre
		dlog.log("os: unknown winre=%v arch=%s host=%s", winre, info.Architecture, info.Host)
	}
	dlog.log("smbios: vendor=%q product=%q bios=%q (%s) serial=%q uuid=%q", info.System.Manufacturer, info.System.Product, info.System.BIOSVersion, info.System.BIOSReleaseDate, info.System.Serial, info.System.UUID)

	// Secure Boot state (single-byte variables).
	if data, _, present, err := collectReadVariable("SecureBoot", guidText(guidGlobal)); err == nil && present {
		info.SecureBootPresent = true
		info.SecureBootHex = hex.EncodeToString(data)
		info.SecureBootEnabled = len(data) == 1 && data[0] == 1
		dlog.log("SecureBoot: present=true hex=%s enabled=%v", info.SecureBootHex, info.SecureBootEnabled)
	} else if err != nil {
		info.Warnings = append(info.Warnings, "SecureBoot variable: "+err.Error())
		dlog.log("SecureBoot: error=%v", err)
	} else {
		dlog.log("SecureBoot: present=false")
	}
	if data, _, present, err := collectReadVariable("SetupMode", guidText(guidGlobal)); err == nil && present {
		info.SetupModePresent = true
		if len(data) == 1 {
			info.SetupModeValue = data[0]
		}
		dlog.log("SetupMode: present=true value=%d", info.SetupModeValue)
	} else if err != nil {
		info.Warnings = append(info.Warnings, "SetupMode variable: "+err.Error())
		dlog.log("SetupMode: error=%v", err)
	} else {
		dlog.log("SetupMode: present=false")
	}

	readAny := false
	for _, name := range secureBootVars {
		guid, _ := VariableGUID(name)
		data, attrs, present, err := collectReadVariable(name, guidText(guid))
		if err != nil {
			dlog.log("var %s: error=%v", name, err)
			if name != "dbt" {
				info.Warnings = append(info.Warnings, name+": "+err.Error())
			}
			continue
		}
		if !present {
			dlog.log("var %s: present=false", name)
			if name != "dbt" {
				info.Variables[name] = &VarSummary{Present: false}
			}
			continue
		}
		readAny = true
		rel := "export/" + name
		if werr := writeFileAtomic(filepath.Join(outDir, "export", name), data); werr != nil {
			dlog.log("var %s: write export failed: %v", name, werr)
			return nil, werr
		}
		sum := SummariseVariable(name, data)
		sum.File = rel
		info.Variables[name] = sum
		dlog.log("var %s: bytes=%d attrs=0x%02X lists=%d entries=%d sha256=%s eventSha256=%s", name, sum.Bytes, attrs, len(sum.Lists), sum.TotalEntries, sum.SHA256, sum.EventSHA256)
	}
	if !readAny {
		// Write collect.json anyway so the partial folder is self-describing.
		_ = writeJSONAtomic(filepath.Join(outDir, "collect.json"), info)
		msg := "no Secure Boot variables could be read; this PC may not boot in UEFI mode or firmware variable access is blocked"
		if len(info.Warnings) > 0 {
			msg += " (" + strings.Join(info.Warnings, "; ") + ")"
		}
		dlog.log("ERROR: %s", msg)
		return info, errors.New(msg)
	}

	// BitLocker metadata from the raw disks (read-only).
	bl := collectScanBitlocker()
	if bl != nil {
		// Before bitlocker.json is written, so that it records the results.
		tpmLoad := checkTPMProtectors(bl, dlog)
		if tpmLoad != "" {
			dlog.log("tpmLoad summary (advisory, untested on physical TPMs): %s", tpmLoad)
		}
		if werr := writeJSONAtomic(filepath.Join(outDir, "bitlocker.json"), bl); werr != nil {
			info.Warnings = append(info.Warnings, "bitlocker.json: "+werr.Error())
			dlog.log("bitlocker.json write error: %v", werr)
		}
		bs := &BitlockerSummary{Volumes: len(bl.Volumes), Note: bl.Note, TPMLoad: tpmLoad}
		for _, v := range bl.Volumes {
			for _, p := range v.Protectors {
				if p.HasTPM {
					bs.TPMProtectors++
					if p.Policy != nil {
						bs.WithPolicy++
						dlog.log("bitlocker: disk=%d part=%d tpmProtector pcrs=%v policyShapeOk=%v pcrDigest=%s", v.Disk, v.Partition, p.Policy.PCRs, p.Policy.PolicyShapeOK, p.Policy.PCRDigest)
					}
				}
			}
		}
		info.Bitlocker = bs
		dlog.log("bitlocker summary: disksScanned=%d volumes=%d tpmProtectors=%d withPolicy=%d note=%q", bl.Disks, bs.Volumes, bs.TPMProtectors, bs.WithPolicy, bs.Note)
	}

	if withBootLogs {
		summary := collectBootLogs(outDir, info)
		info.BootLogs = summary
		if summary != nil {
			dlog.log("bootLogs: count=%d modelAll=%s dbxMatchesLatestLog=%v", summary.Count, summary.ModelALL, summary.DbxMatches)
		}
	}

	// The current boot's measured log and PCRs through TBS. Optional: a PC or
	// WinRE image without TBS gives a warning and nothing else changes.
	info.BootLog = collectCurrentBootLog(outDir, info)
	if info.BootLog != nil {
		dlog.log("tbs bootLog: present=%v model=%s pcr7=%s pcr7Replay=%s pcr11=%s note=%q", info.BootLog.Present, info.BootLog.Model, info.BootLog.PCR7, info.BootLog.PCR7Replay, info.BootLog.PCR11, info.BootLog.Note)
	}

	if err := writeJSONAtomic(filepath.Join(outDir, "collect.json"), info); err != nil {
		dlog.log("ERROR: write collect.json failed: %v", err)
		return nil, err
	}
	dlog.log("collect complete (warnings=%d)", len(info.Warnings))
	return info, nil
}

// collectCurrentBootLog reads the current boot's TCG log and PCR 7 and 11 via
// tbsProbe, writes the log to boot\current.log and analyses it. Every failure
// is a warning in info; the result is never nil.
func collectCurrentBootLog(outDir string, info *CollectInfo) *BootLogInfo {
	raw, err := tbsProbe.CurrentBootLog()
	if err != nil || len(raw) == 0 {
		if err == nil {
			err = errors.New("the log is empty")
		}
		// TBS being unavailable (for example in WinRE) is expected: it goes in
		// the bootLog note, not in the warnings, so solves stay quiet.
		return &BootLogInfo{Present: false, Note: "TBS boot log not read: " + err.Error()}
	}
	bootDir := filepath.Join(outDir, "boot")
	path := filepath.Join(bootDir, "current.log")
	if merr := os.MkdirAll(bootDir, 0o755); merr != nil {
		info.Warnings = append(info.Warnings, "TBS boot log not saved: "+merr.Error())
		return &BootLogInfo{Present: false, Note: merr.Error()}
	}
	if werr := writeFileAtomic(path, raw); werr != nil {
		info.Warnings = append(info.Warnings, "TBS boot log not saved: "+werr.Error())
		return &BootLogInfo{Present: false, Note: werr.Error()}
	}
	bl, aerr := AnalyseBootLog(path)
	if aerr != nil {
		info.Warnings = append(info.Warnings, "TBS boot log could not be parsed: "+aerr.Error())
		return &BootLogInfo{Present: false, File: "boot/current.log", Note: "the log could not be parsed: " + aerr.Error()}
	}
	events, _ := ParseLog(raw) // AnalyseBootLog parsed the same bytes
	pcr7, perr := tbsProbe.ReadPCR(7)
	if perr != nil {
		info.Warnings = append(info.Warnings, "PCR 7 not read: "+perr.Error())
		pcr7 = nil
	}
	pcr11, perr := tbsProbe.ReadPCR(11)
	if perr != nil {
		pcr11 = nil
	}
	sum := summariseBootLog(bl, events, pcr7, pcr11)
	sum.File = "boot/current.log"
	return sum
}

// collectBootLogs copies the newest measured boot logs and analyses them.
func collectBootLogs(outDir string, info *CollectInfo) *BootLogsSummary {
	srcDir := filepath.Join(os.Getenv("SystemRoot"), "Logs", "MeasuredBoot")
	summary := &BootLogsSummary{Folder: "boot", Files: []string{}}
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		summary.ModelALL = "no-logs"
		summary.Logs = []*BootLog{}
		return summary
	}
	type item struct {
		name string
		mod  time.Time
	}
	var items []item
	for _, e := range entries {
		if !e.IsDir() && strings.EqualFold(filepath.Ext(e.Name()), ".log") {
			if fi, err := e.Info(); err == nil {
				items = append(items, item{e.Name(), fi.ModTime()})
			}
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].mod.After(items[j].mod) })
	if len(items) > 12 {
		items = items[:12]
	}
	bootDir := filepath.Join(outDir, "boot")
	_ = os.MkdirAll(bootDir, 0o755)
	allMatch := len(items) > 0
	for _, it := range items {
		raw, rerr := os.ReadFile(filepath.Join(srcDir, it.name))
		if rerr != nil {
			continue
		}
		_ = writeFileAtomic(filepath.Join(bootDir, it.name), raw)
		summary.Files = append(summary.Files, it.name)
		bl, aerr := AnalyseBootLog(filepath.Join(bootDir, it.name))
		if aerr != nil {
			summary.Logs = append(summary.Logs, &BootLog{Path: it.name, Model: "unreadable: " + aerr.Error()})
			allMatch = false
			continue
		}
		bl.Modified = it.mod.UTC()
		summary.Logs = append(summary.Logs, bl)
		if bl.Model != "match" && bl.Model != "no-vars" {
			allMatch = false
		}
	}
	summary.Count = len(summary.Files)
	if summary.Logs == nil {
		summary.Logs = []*BootLog{}
	}
	if len(items) == 0 {
		summary.ModelALL = "no-logs"
	} else if allMatch {
		summary.ModelALL = "match"
	} else {
		summary.ModelALL = "mismatch"
	}
	if len(summary.Logs) > 0 && summary.Logs[0].DbxSHA256 != "" {
		if cur, ok := info.Variables["dbx"]; ok && cur.Present {
			summary.DbxMatches = cur.SHA256 == summary.Logs[0].DbxSHA256
		}
	}
	return summary
}

// Evidence is the in-memory form of a collected folder (or a snapshot).
type Evidence struct {
	Dir       string
	Info      *CollectInfo
	Vars      map[string][]byte
	Bitlocker *BitlockerReport
	// BootLog is collect.json's bootLog (nil when collect did not record one).
	BootLog *BootLogInfo
	// Warnings are problems with the folder that do not stop the analysis,
	// such as a bitlocker.json that could not be parsed.
	Warnings []string
}

// LoadEvidence reads collect.json, the export files and bitlocker.json. Every
// variable collect.json lists as present must have its export file with the
// recorded size and SHA-256: a folder damaged on the way off the locked PC is
// an error, never a silently different start state.
func LoadEvidence(dir string) (*Evidence, error) {
	ev := &Evidence{Dir: dir, Vars: map[string][]byte{}}
	body, err := os.ReadFile(filepath.Join(dir, "collect.json"))
	if err != nil {
		return nil, fmt.Errorf("not an evidence folder (collect.json missing): %w", err)
	}
	var info CollectInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return nil, fmt.Errorf("collect.json is not valid: %w", err)
	}
	if info.Schema != 1 && info.Schema != 2 {
		return nil, fmt.Errorf("collect.json has unsupported schema %d", info.Schema)
	}
	if info.MachineID == nil && info.Schema == 1 {
		// Schema 1 has the SMBIOS strings but no UUID.
		info.MachineID = machineIDFromSMBIOS(info.System)
	}
	ev.Info = &info
	ev.BootLog = info.BootLog
	if err := checkEvidenceExports(dir, &info); err != nil {
		return nil, err
	}
	for _, name := range secureBootVars {
		if data, err := os.ReadFile(filepath.Join(dir, "export", name)); err == nil {
			ev.Vars[name] = data
		}
	}
	// Some firmware ships no dbx. In ev.Vars an empty dbx means "known to be
	// absent or empty", a valid start state; that needs collect.json to say so.
	// A dbx that could not be read has no entry there and stays missing. PK,
	// KEK and db get no such treatment.
	if len(ev.Vars["dbx"]) == 0 {
		delete(ev.Vars, "dbx")
		if sum := info.Variables["dbx"]; sum != nil && (!sum.Present || sum.Bytes == 0) {
			ev.Vars["dbx"] = []byte{}
		}
	}
	if blBody, rerr := os.ReadFile(filepath.Join(dir, "bitlocker.json")); rerr == nil {
		var bl BitlockerReport
		if perr := json.Unmarshal(blBody, &bl); perr != nil {
			ev.Warnings = append(ev.Warnings, "bitlocker.json could not be parsed: "+perr.Error()+"; the sealed PCR digest is unavailable")
		} else {
			ev.Bitlocker = &bl
		}
	} else if !errors.Is(rerr, os.ErrNotExist) {
		ev.Warnings = append(ev.Warnings, "bitlocker.json could not be read: "+rerr.Error()+"; the sealed PCR digest is unavailable")
	}
	return ev, nil
}

// checkEvidenceExports compares each present variable's export file with the
// size and SHA-256 recorded in collect.json.
func checkEvidenceExports(dir string, info *CollectInfo) error {
	return checkExportsAgainst(dir, info, func(name, reason string) error {
		return fmt.Errorf("evidence folder is damaged or incomplete: export\\%s does not match collect.json (%s); copy the evidence folder from the USB again", name, reason)
	})
}

// checkExportsAgainst is checkEvidenceExports with the message chosen by the
// caller (evidence or reference folder).
func checkExportsAgainst(dir string, info *CollectInfo, mismatch func(name, reason string) error) error {
	names := make([]string, 0, len(info.Variables))
	for name := range info.Variables {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		sum := info.Variables[name]
		if sum == nil || !sum.Present {
			continue
		}
		damaged := func(reason string) error { return mismatch(name, reason) }
		if name == "" || name != filepath.Base(name) || strings.ContainsAny(name, `/\:`) {
			return fmt.Errorf("collect.json lists a variable with an invalid name %q", name)
		}
		data, err := os.ReadFile(filepath.Join(dir, "export", name))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return damaged("the file is missing")
			}
			return damaged("the file cannot be read: " + err.Error())
		}
		if len(data) != sum.Bytes {
			return damaged(fmt.Sprintf("%d bytes, collect.json records %d", len(data), sum.Bytes))
		}
		if sum.SHA256 == "" {
			return damaged("collect.json records no SHA-256 for it")
		}
		if got := sha256Hex(data); !strings.EqualFold(got, sum.SHA256) {
			return damaged("SHA-256 " + got + ", collect.json records " + sum.SHA256)
		}
	}
	return nil
}

// sameMachine compares two identities. It returns known=false when the UUIDs
// (or, without UUIDs, the serials) cannot both be read, and why says what was
// compared or why nothing was.
func sameMachine(a, b *MachineID) (same, known bool, why string) {
	if a == nil || b == nil {
		return true, false, "machine identity unavailable"
	}
	if a.UUID != "" && b.UUID != "" {
		if strings.EqualFold(a.UUID, b.UUID) {
			return true, true, "SMBIOS UUID matches"
		}
		return false, true, "SMBIOS UUID differs"
	}
	if a.Serial != "" && b.Serial != "" {
		if strings.EqualFold(a.Serial, b.Serial) {
			return true, true, "no SMBIOS UUID on one side; serial number matches"
		}
		return false, true, "no SMBIOS UUID on one side; serial number differs"
	}
	return true, false, "no SMBIOS UUID or serial number on one side"
}

func describeMachine(m *MachineID) string {
	if m == nil {
		return "UUID (none) serial (none)"
	}
	u, s := m.UUID, m.Serial
	if u == "" {
		u = "(none)"
	}
	if s == "" {
		s = "(none)"
	}
	return "UUID " + u + " serial " + s
}

// LoadReferenceVars reads raw variable files from a snapshot folder: either a
// snapshot or evidence folder made by this tool (export/ inside it) or a bare
// export folder. When the folder has a collect.json, every variable it lists
// as present must have its export file with the recorded size and SHA-256, as
// in LoadEvidence; a loose folder without collect.json is read as before.
func LoadReferenceVars(dir string) (map[string][]byte, error) {
	out := map[string][]byte{}
	exportDir := filepath.Join(dir, "export")
	hasExport := false
	if st, err := os.Stat(exportDir); err != nil || !st.IsDir() {
		exportDir = dir
	} else {
		hasExport = true
	}
	if body, err := os.ReadFile(filepath.Join(dir, "collect.json")); err == nil {
		var info CollectInfo
		if jerr := json.Unmarshal(body, &info); jerr != nil {
			return nil, fmt.Errorf("reference folder %s has a collect.json that is not valid (%v); copy it again", dir, jerr)
		}
		if hasExport {
			if cerr := checkExportsAgainst(dir, &info, func(name, reason string) error {
				return fmt.Errorf("reference/evidence folder %s is damaged or incomplete: export\\%s does not match collect.json (%s); copy it again", dir, name, reason)
			}); cerr != nil {
				return nil, cerr
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("reference folder %s: collect.json cannot be read: %v", dir, err)
	}
	for _, name := range secureBootVars {
		for _, candidate := range []string{name, name + ".bin"} {
			if data, err := os.ReadFile(filepath.Join(exportDir, candidate)); err == nil && len(data) > 0 {
				out[name] = data
				break
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no PK, KEK, db, dbx or dbt files found in %s (looked in export/ and the folder itself)", dir)
	}
	return out, nil
}
