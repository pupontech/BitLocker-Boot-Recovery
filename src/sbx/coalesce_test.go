// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func coalesceX509Record(tag byte, bodyLen int) []byte {
	rec := make([]byte, 16+bodyLen)
	for i := 0; i < 16; i++ {
		rec[i] = tag
	}
	for i := 16; i < len(rec); i++ {
		rec[i] = byte((int(tag) + i) & 0xFF)
	}
	return rec
}

func coalesceX509List(rec []byte) []byte {
	return encodeList(List{Kind: guidX509, Width: len(rec)}, [][]byte{rec})
}

func pcrDigestSingle(pcr7 [32]byte) [32]byte {
	return sha256.Sum256(pcr7[:])
}

// TestCoalesceAppendLayout verifies that AppendModeCoalesce splices new plain
// 48-byte SHA-256 entries in order onto the end of existing list 0 (before any
// trailing X.509 list) while appending X.509 lists at the tail as usual.
func TestCoalesceAppendLayout(t *testing.T) {
	// Start dbx: list 0 = two SHA-256 entries, list 1 = one X.509 entry.
	r1 := fakeRecord(0x11, 1)
	r2 := fakeRecord(0x22, 2)
	x1 := coalesceX509Record(0xA1, 90)
	startDBX := append(shaList(r1, r2), coalesceX509List(x1)...)

	// Update 1 adds r2 (duplicate) + r3 + r4.
	r3 := fakeRecord(0x33, 3)
	r4 := fakeRecord(0x44, 4)
	u1Payload, err := ParseDatabase(shaList(r2, r3, r4))
	if err != nil {
		t.Fatal(err)
	}
	dbStart, err := ParseDatabase(startDBX)
	if err != nil {
		t.Fatal(err)
	}
	present := PresentKeys(dbStart)

	trailing, _, _, err := SimulateAppendWithMode(startDBX, u1Payload, present, AppendModeTrailing)
	if err != nil {
		t.Fatal(err)
	}
	coalesced, keys, counts, err := SimulateAppendWithMode(startDBX, u1Payload, present, AppendModeCoalesce)
	if err != nil {
		t.Fatal(err)
	}
	if len(counts) != 1 || counts[0] != 2 || len(keys) != 2 {
		t.Fatalf("unexpected counts=%v keys=%d", counts, len(keys))
	}
	// Coalesced must be 28 bytes shorter than trailing (no new ESL header).
	if len(trailing)-len(coalesced) != 28 {
		t.Fatalf("len(trailing)=%d len(coalesced)=%d; want 28-byte difference", len(trailing), len(coalesced))
	}
	wantCoalesced := append(shaList(r1, r2, r3, r4), coalesceX509List(x1)...)
	if !bytes.Equal(coalesced, wantCoalesced) {
		t.Fatalf("coalesced bytes mismatch: got %d bytes, want %d bytes", len(coalesced), len(wantCoalesced))
	}
	if !coalesceCanReach(startDBX, coalesced) {
		t.Fatal("coalesceCanReach(startDBX, coalesced) = false, want true")
	}
	if coalesceCanReach(startDBX, trailing) {
		// trailing appends after x1, which also keeps list 0 as a prefix of target's list 0
		// and keeps trailing bytes as a prefix! Verify coalesceCanReach still rejects
		// a mutated list 0 or unrelated tail.
		bad := append(shaList(r1, r3, r2, r4), coalesceX509List(x1)...)
		if coalesceCanReach(startDBX, bad) {
			t.Fatal("coalesceCanReach accepted reordered list 0")
		}
	}

	// X.509 updates (like db) still append at the tail even under AppendModeCoalesce.
	x2 := coalesceX509Record(0xB2, 110)
	startDB := coalesceX509List(x1)
	dbParsed, _ := ParseDatabase(startDB)
	uDBPayload, _ := ParseDatabase(coalesceX509List(x2))
	nextDBTrail, _, _, _ := SimulateAppendWithMode(startDB, uDBPayload, PresentKeys(dbParsed), AppendModeTrailing)
	nextDBCoal, _, _, _ := SimulateAppendWithMode(startDB, uDBPayload, PresentKeys(dbParsed), AppendModeCoalesce)
	if !bytes.Equal(nextDBTrail, nextDBCoal) {
		t.Fatal("X.509 append differed between trailing and coalesce modes")
	}
}

// TestCoalesceEndToEndSealedReferenceFragmentAndApply exercises the entire
// pipeline (sealed digest solve, reference solve, fragment solve, kit build,
// kit-check, interrupted mid-apply + resume, verify, and diagnostic logs)
// against a coalescing firmware store.
func TestCoalesceEndToEndSealedReferenceFragmentAndApply(t *testing.T) {
	tmp := t.TempDir()
	evDir := filepath.Join(tmp, "evidence")
	snapDir := filepath.Join(tmp, "snapshot")
	archDir := filepath.Join(tmp, "archive")
	for _, sub := range []string{
		filepath.Join(evDir, "export"),
		filepath.Join(snapDir, "export"),
		filepath.Join(archDir, "dbx"),
		filepath.Join(archDir, "db"),
		filepath.Join(archDir, "kek"),
	} {
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Base variables: dbx has a SHA-256 list followed by an X.509 list (just like real UEFI/VMware).
	baseVars := fakeBaseVars()
	r1 := fakeRecord(0x10, 1)
	r2 := fakeRecord(0x10, 2)
	xTrail := coalesceX509Record(0x99, 80)
	baseVars["dbx"] = append(shaList(r1, r2), coalesceX509List(xTrail)...)

	// Two dbx updates and one db update.
	uDbx1 := fakeUpdateBytes(shaList(r2, fakeRecord(0x20, 3), fakeRecord(0x20, 4)))
	uDbx2 := fakeUpdateBytes(shaList(fakeRecord(0x20, 4), fakeRecord(0x30, 5)))
	uDb1 := fakeUpdateBytes(coalesceX509List(coalesceX509Record(0x77, 96)))

	if err := os.WriteFile(filepath.Join(archDir, "dbx", "DBXUpdate-20230509.x64.bin"), uDbx1, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(archDir, "dbx", "DBXUpdate-20250507.x64.bin"), uDbx2, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(archDir, "db", "DBUpdate-20230601.bin"), uDb1, 0o644); err != nil {
		t.Fatal(err)
	}

	// Simulate coalescing firmware applying db1, dbx1, dbx2 to build the sealed target state.
	targetStore := newFakeStore(baseVars)
	targetStore.appendMode = AppendModeCoalesce
	if err := targetStore.Write("db", guidSecurity, uDb1, varAttrAuthAppend); err != nil {
		t.Fatal(err)
	}
	if err := targetStore.Write("dbx", guidSecurity, uDbx1, varAttrAuthAppend); err != nil {
		t.Fatal(err)
	}
	if err := targetStore.Write("dbx", guidSecurity, uDbx2, varAttrAuthAppend); err != nil {
		t.Fatal(err)
	}

	// Compute the sealed PCR 7 policy for targetStore (authority = first db entry).
	dbObj := mustParse(targetStore.vars["db"])
	afterDB := PrefixAfterDB([]byte{1}, targetStore.vars["PK"], targetStore.vars["KEK"], targetStore.vars["db"])
	basePCR7 := AfterDBXAndSeparator(afterDB, targetStore.vars["dbx"])
	authDigest := AuthorityDigest(dbObj.Lists[0].Records[0])
	sealedPCR7 := ExtendPCR(basePCR7, authDigest)
	pol := &SealedPolicy{
		PCRBitmap:     []byte{0x80, 0x00, 0x00}, // PCR 7
		PCRDigest:     sealedPCR7[:],
		PolicyShapeOK: true,
	}
	// BitLocker seals SHA-256(PCR7) in the TPM policy digest.
	pcrDigest := pcrDigestSingle(sealedPCR7)
	pol.PCRDigest = pcrDigest[:]

	// Write evidence (baseVars + BitLocker policy) and snapshot (targetStore.vars).
	writeTestEvidence := func(dir string, vars map[string][]byte, withPolicy bool) {
		info := &CollectInfo{
			Schema:            collectSchema,
			Tool:              toolName() + " " + Version,
			Kind:              "collect",
			Host:              "COAL-TEST",
			Architecture:      "x64",
			SecureBootPresent: true,
			SecureBootEnabled: true,
			SecureBootHex:     "01",
			SetupModePresent:  true,
			SetupModeValue:    0,
			Variables:         map[string]*VarSummary{},
			System:            SMBIOSInfo{Manufacturer: "Dell Inc.", Product: "OptiPlex 7090", Serial: "COAL001", UUID: "11111111-2222-3333-4444-555555555555"},
		}
		info.MachineID = machineIDFromSMBIOS(info.System)
		for _, name := range []string{"PK", "KEK", "db", "dbx"} {
			data := vars[name]
			if err := os.WriteFile(filepath.Join(dir, "export", name), data, 0o644); err != nil {
				t.Fatal(err)
			}
			sum := SummariseVariable(name, data)
			sum.File = "export/" + name
			info.Variables[name] = sum
		}
		if err := WriteJSON(filepath.Join(dir, "collect.json"), info); err != nil {
			t.Fatal(err)
		}
		if withPolicy {
			bl := &BitlockerReport{
				Disks: 1,
				Volumes: []Volume{{
					Disk: 0, Partition: 3, DriveLetters: []string{"C:"},
					Protectors: []Protector{{
						TypeName: "TPM",
						HasTPM:   true,
						Policy: &PolicyJSON{
							PCRBitmap:     hex.EncodeToString(pol.PCRBitmap),
							PCRs:          []int{7},
							PCRDigest:     hex.EncodeToString(pol.PCRDigest),
							PolicyShapeOK: true,
						},
					}},
				}},
			}
			if err := WriteBitlockerReport(filepath.Join(dir, "bitlocker.json"), bl); err != nil {
				t.Fatal(err)
			}
		}
	}
	writeTestEvidence(evDir, baseVars, true)
	writeTestEvidence(snapDir, targetStore.vars, false)

	// 1. Solve from sealed PCR digest ONLY (no snapshot).
	solveDir := filepath.Join(tmp, "solve-sealed")
	if err := os.MkdirAll(solveDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sopts := SolveOptions{EvidenceDir: evDir, ArchiveDir: archDir, OutDir: solveDir, MaxStates: 5000}
	res, err := Solve(sopts)
	if err != nil {
		t.Fatalf("sealed solve failed: %v", err)
	}
	if res.Status != "exact" || len(res.Matches) != 1 {
		t.Fatalf("sealed solve status=%q matches=%d msg=%s warnings=%v", res.Status, len(res.Matches), res.Message, res.Warnings)
	}
	if res.Matches[0].AppendMode != AppendModeCoalesce {
		t.Fatalf("appendMode=%q, want %q", res.Matches[0].AppendMode, AppendModeCoalesce)
	}
	if got := res.Matches[0].Variables["dbx"].EndSHA256; got != sha256Hex(targetStore.vars["dbx"]) {
		t.Fatalf("dbx end sha256=%s, want %s", got, sha256Hex(targetStore.vars["dbx"]))
	}
	solveJSON := filepath.Join(solveDir, "solve.json")
	if err := WriteJSON(solveJSON, res); err != nil {
		t.Fatal(err)
	}
	solveLogPath := filepath.Join(solveDir, "solve.log")
	writeSolveLog(solveLogPath, sopts, res)
	logBytes, err := os.ReadFile(solveLogPath)
	if err != nil || !strings.Contains(string(logBytes), "appendMode=coalesce") {
		t.Fatalf("solve.log missing appendMode=coalesce: err=%v body=%s", err, string(logBytes))
	}

	// 2. Reference snapshot solve should also succeed via AppendModeCoalesce.
	refRes, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archDir, ReferenceDir: snapDir, MaxStates: 5000})
	if err != nil {
		t.Fatalf("reference solve failed: %v", err)
	}
	if refRes.Status != "exact" || len(refRes.Matches) != 1 || refRes.Matches[0].AppendMode != AppendModeCoalesce {
		t.Fatalf("reference solve status=%q mode=%q msg=%s", refRes.Status, refRes.Matches[0].AppendMode, refRes.Message)
	}

	// 3. Screen-fragment solve (no bitlocker.json) should find coalesced dbx.
	fragEvDir := filepath.Join(tmp, "evidence-frag")
	if err := os.MkdirAll(filepath.Join(fragEvDir, "export"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestEvidence(fragEvDir, baseVars, false)
	evDigest := eventHex("dbx", targetStore.vars["dbx"])
	frag := evDigest[:4] + "..." + evDigest[len(evDigest)-4:]
	fragRes, err := Solve(SolveOptions{
		EvidenceDir: fragEvDir,
		ArchiveDir:  archDir,
		Expected:    map[string]string{"dbx": frag},
		MaxStates:   5000,
	})
	if err != nil {
		t.Fatalf("fragment solve failed: %v", err)
	}
	if fragRes.Status != "partial" || len(fragRes.Matches) != 1 || fragRes.Matches[0].AppendMode != AppendModeCoalesce {
		t.Fatalf("fragment solve status=%q matches=%d mode=%v msg=%s", fragRes.Status, len(fragRes.Matches), fragRes.Matches, fragRes.Message)
	}

	// 4. Build kit + kit-check + interrupted mid-apply + resume + verify on coalescing fakeStore.
	kitDir := filepath.Join(tmp, "kit")
	plan, err := BuildKit(solveJSON, evDir, archDir, kitDir, 0)
	if err != nil {
		t.Fatalf("BuildKit failed: %v", err)
	}
	if plan.AppendMode != AppendModeCoalesce {
		t.Fatalf("plan.AppendMode=%q, want coalesce", plan.AppendMode)
	}
	if code, msg := RunKitCheck(kitDir, evDir); code != 0 {
		t.Fatalf("RunKitCheck failed (%d): %s", code, msg)
	}

	// Stub SMBIOS & sealed probe for apply/verify.
	origSMBIOS := smbiosProbe
	origSealed := sealedDigestsProbe
	defer func() { smbiosProbe = origSMBIOS; sealedDigestsProbe = origSealed }()
	smbiosProbe = func() SMBIOSInfo {
		return SMBIOSInfo{Manufacturer: "Dell Inc.", Product: "OptiPlex 7090", Serial: "COAL001", UUID: "11111111-2222-3333-4444-555555555555"}
	}
	sealedDigestsProbe = func() []string { return []string{hex.EncodeToString(pol.PCRDigest)} }

	// Simulate an interrupted run where db + dbx step 1 succeed, then write 3 fails (power cut).
	liveStore := newFakeStore(baseVars)
	liveStore.appendMode = AppendModeCoalesce
	liveStore.rejectWrite = 3
	code, msg := applyKitOptions(liveStore, kitDir, ApplyOptions{})
	if code != 3 {
		t.Fatalf("expected interrupted apply exit 3, got %d: %s", code, msg)
	}
	// Clear the fault and resume: apply must detect stage 1 of 2 on dbx, skip completed steps, and finish!
	liveStore.rejectWrite = 0
	code, msg = applyKitOptions(liveStore, kitDir, ApplyOptions{})
	if code != 0 {
		t.Fatalf("resumed apply failed (%d): %s", code, msg)
	}
	if !bytes.Equal(liveStore.vars["db"], targetStore.vars["db"]) || !bytes.Equal(liveStore.vars["dbx"], targetStore.vars["dbx"]) {
		t.Fatal("resumed apply did not reach exact target bytes")
	}
	applyLog, err := os.ReadFile(filepath.Join(kitDir, "apply.log"))
	if err != nil || !strings.Contains(string(applyLog), "resuming from stage 1 of 2") || !strings.Contains(string(applyLog), "appendMode=coalesce") {
		t.Fatalf("apply.log missing resume/appendMode details: err=%v\n%s", err, string(applyLog))
	}

	// Verify must pass and write verify.log.
	vcode, vmsg := verifyKitOpts(liveStore, kitDir, VerifyOptions{})
	if vcode != 0 {
		t.Fatalf("verify failed (%d): %s", vcode, vmsg)
	}
	verifyLog, err := os.ReadFile(filepath.Join(kitDir, "verify.log"))
	if err != nil || !strings.Contains(string(verifyLog), "planned var OK") {
		t.Fatalf("verify.log missing expected entries: err=%v\n%s", err, string(verifyLog))
	}
}
