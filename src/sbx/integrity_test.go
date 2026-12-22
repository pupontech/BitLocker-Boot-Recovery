// SPDX-License-Identifier: MIT
package main

// W3: evidence integrity, collect.json schema 2 and atomic writes.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// rewriteCollect loads collect.json, lets edit change it and writes it back.
func rewriteCollect(t *testing.T, evDir string, edit func(info *CollectInfo)) {
	t.Helper()
	path := filepath.Join(evDir, "collect.json")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var info CollectInfo
	if err := json.Unmarshal(body, &info); err != nil {
		t.Fatal(err)
	}
	edit(&info)
	if err := WriteJSON(path, &info); err != nil {
		t.Fatal(err)
	}
}

func wantEvidenceError(t *testing.T, dir, file, reason string) {
	t.Helper()
	_, err := LoadEvidence(dir)
	if err == nil {
		t.Fatalf("LoadEvidence accepted a damaged %s", file)
	}
	msg := err.Error()
	for _, want := range []string{"evidence folder is damaged or incomplete", `export\` + file, reason, "copy the evidence folder from the USB again"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("error %q does not contain %q", msg, want)
		}
	}
}

func TestLoadEvidenceRejectsTruncatedExport(t *testing.T) {
	vars := fakeBaseVars()

	// Truncated: the copy stopped part way.
	dir := writeEvidence(t, vars, nil, "01")
	if err := os.WriteFile(filepath.Join(dir, "export", "dbx"), vars["dbx"][:len(vars["dbx"])-10], 0o644); err != nil {
		t.Fatal(err)
	}
	wantEvidenceError(t, dir, "dbx", "bytes, collect.json records")

	// Same length, different content.
	dir = writeEvidence(t, vars, nil, "01")
	bad := append([]byte(nil), vars["db"]...)
	bad[len(bad)-1] ^= 0xFF
	if err := os.WriteFile(filepath.Join(dir, "export", "db"), bad, 0o644); err != nil {
		t.Fatal(err)
	}
	wantEvidenceError(t, dir, "db", "SHA-256")

	// Missing.
	dir = writeEvidence(t, vars, nil, "01")
	if err := os.Remove(filepath.Join(dir, "export", "KEK")); err != nil {
		t.Fatal(err)
	}
	wantEvidenceError(t, dir, "KEK", "missing")

	// A variable recorded as absent needs no file; an intact folder loads.
	dir = writeEvidence(t, vars, nil, "01")
	rewriteCollect(t, dir, func(info *CollectInfo) { info.Variables["dbt"] = &VarSummary{Present: false} })
	ev, err := LoadEvidence(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Vars) != 4 || len(ev.Warnings) != 0 {
		t.Fatalf("vars %d warnings %v", len(ev.Vars), ev.Warnings)
	}
}

func TestBadBitlockerJsonWarns(t *testing.T) {
	updates, _, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	dir := writeEvidence(t, vars, nil, "01")
	if err := os.WriteFile(filepath.Join(dir, "bitlocker.json"), []byte(`{"schema": 1, "volumes": [`), 0o644); err != nil {
		t.Fatal(err)
	}
	ev, err := LoadEvidence(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Bitlocker != nil {
		t.Fatal("a broken bitlocker.json was parsed")
	}
	if len(ev.Warnings) != 1 || !strings.Contains(ev.Warnings[0], "bitlocker.json could not be parsed") ||
		!strings.Contains(ev.Warnings[0], "the sealed PCR digest is unavailable") {
		t.Fatalf("warnings = %v", ev.Warnings)
	}
	// Solve still runs on the folder and ends as it would without the file.
	clean := writeEvidence(t, vars, nil, "01")
	want := mustSolve(t, SolveOptions{EvidenceDir: clean, ArchiveDir: archiveDir})
	got := mustSolve(t, SolveOptions{EvidenceDir: dir, ArchiveDir: archiveDir})
	if got.Status != want.Status {
		t.Fatalf("status %s with a broken bitlocker.json, %s without one", got.Status, want.Status)
	}

	// No bitlocker.json at all is not a warning.
	ev, err = LoadEvidence(clean)
	if err != nil || len(ev.Warnings) != 0 {
		t.Fatalf("err %v warnings %v", err, ev.Warnings)
	}
}

func TestCollectSchema2MachineID(t *testing.T) {
	vars := fakeBaseVars()
	dir := writeEvidence(t, vars, nil, "01")
	mid := &MachineID{UUID: "4C4C4544-0042-3510-8052-B4C04F4E3732", Serial: "SN-1", Manufacturer: "Acme", Product: "Box 5"}
	rewriteCollect(t, dir, func(info *CollectInfo) {
		info.Schema = 2
		info.MachineID = mid
	})
	ev, err := LoadEvidence(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Info.Schema != 2 || ev.Info.MachineID == nil || *ev.Info.MachineID != *mid {
		t.Fatalf("machineId did not round-trip: %+v", ev.Info.MachineID)
	}

	// Schema 1 still loads; its identity comes from the SMBIOS strings (no UUID).
	dir = writeEvidence(t, vars, nil, "01")
	rewriteCollect(t, dir, func(info *CollectInfo) {
		info.System = SMBIOSInfo{Manufacturer: "Acme", Product: "Box 5", Serial: "To Be Filled By O.E.M."}
	})
	ev, err = LoadEvidence(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Info.Schema != 1 || ev.Info.MachineID == nil || ev.Info.MachineID.UUID != "" || ev.Info.MachineID.Serial != "" || ev.Info.MachineID.Product != "Box 5" {
		t.Fatalf("schema 1 identity = %+v", ev.Info.MachineID)
	}

	// An unknown schema is refused.
	rewriteCollect(t, dir, func(info *CollectInfo) { info.Schema = 3 })
	if _, err := LoadEvidence(dir); err == nil || !strings.Contains(err.Error(), "unsupported schema 3") {
		t.Fatalf("schema 3: %v", err)
	}
}

func TestAtomicWriteLeavesNoPartial(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "plan.json")
	if err := writeFileAtomic(path, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(path, []byte("second, longer")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "second, longer" {
		t.Fatalf("read back %q, %v", got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "plan.json" {
		names := []string{}
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("folder holds %v; want only plan.json", names)
	}

	// A folder that does not exist is an error and creates nothing.
	missing := filepath.Join(dir, "no-such-folder", "x.bin")
	if err := writeFileAtomic(missing, []byte("x")); err == nil {
		t.Fatal("write into a missing folder succeeded")
	}
	// Renaming over a folder fails; the temporary file must not stay behind.
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "keep"), []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(sub, []byte("x")); err == nil {
		t.Fatal("write over a folder succeeded")
	}
	entries, _ = os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("temporary file %s left behind", e.Name())
		}
	}
}
