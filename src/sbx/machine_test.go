// SPDX-License-Identifier: MIT
package main

// W3: SMBIOS identity, machine binding, sealed-digest liveness and the
// partial-match gate in apply.

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// smbiosTable builds a RawSMBIOSData buffer with one type 1 structure.
func smbiosTable(uuid []byte, mfr, product, serial string) []byte {
	var data []byte
	fields := []byte{1, 2, 3, 4} // manufacturer, product, version, serial
	fields = append(fields, uuid...)
	fields = append(fields, 6, 0, 0) // wake-up type, SKU, family
	data = append(data, 1, byte(4+len(fields)), 0x01, 0x00)
	data = append(data, fields...)
	for _, s := range []string{mfr, product, "v1", serial} {
		data = append(data, s...)
		data = append(data, 0)
	}
	data = append(data, 0)
	data = append(data, 127, 4, 0x02, 0x00, 0, 0) // end of table
	hdr := make([]byte, 8)
	hdr[1], hdr[2] = 3, 4
	binary.LittleEndian.PutUint32(hdr[4:], uint32(len(data)))
	return append(hdr, data...)
}

func TestSMBIOSUUIDFormatting(t *testing.T) {
	uuid := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}
	info := smbiosInfoFromTable(smbiosTable(uuid, "Acme", "Box 5", "SN123"))
	if info.UUID != "33221100-5544-7766-8899-AABBCCDDEEFF" {
		t.Fatalf("UUID = %q", info.UUID)
	}
	if info.Manufacturer != "Acme" || info.Product != "Box 5" || info.Serial != "SN123" {
		t.Fatalf("strings = %+v", info)
	}
	for name, raw := range map[string][]byte{
		"zero":        make([]byte, 16),
		"ff":          []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
		"placeholder": {0x00, 0x02, 0x00, 0x03, 0x00, 0x04, 0x00, 0x05, 0x00, 0x06, 0x00, 0x07, 0x00, 0x08, 0x00, 0x09},
	} {
		if got := smbiosInfoFromTable(smbiosTable(raw, "Acme", "Box 5", "SN123")).UUID; got != "" {
			t.Fatalf("%s UUID formatted as %q; want empty", name, got)
		}
	}
	if m := machineIDFromSMBIOS(SMBIOSInfo{Serial: "Default string"}); m != nil {
		t.Fatalf("placeholder serial kept: %+v", m)
	}
}

// w3Kit builds a dbx-only kit (three steps) from evidence carrying mid, with
// the given solve status and sealed target digest ("" for none).
type w3Kit struct {
	kitDir string
	plan   *KitPlan
	vars   map[string][]byte
	target []byte
}

const w3SealedSource = "disk 0 partition 3 TPM protector (PCRs [7 11])"

func newW3Kit(t *testing.T, mid *MachineID, status, sealed string) *w3Kit {
	t.Helper()
	updates, _, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	evDir := writeEvidence(t, vars, nil, "01")
	if mid != nil {
		rewriteCollect(t, evDir, func(info *CollectInfo) { info.Schema = 2; info.MachineID = mid })
	}
	cur := vars["dbx"]
	sol := &VarSolution{Variable: "dbx", StartSize: len(cur), StartSHA256: sha256Hex(cur)}
	for _, i := range []int{3, 2, 0} {
		cur = applySynth(t, cur, updates["dbx"][i])
		file := "u" + string(rune('a'+i)) + ".bin"
		sol.Steps = append(sol.Steps, StepRecord{File: file, Path: "dbx/" + file, SizeAfter: len(cur), SHA256After: sha256Hex(cur)})
	}
	sol.EndSize, sol.EndSHA256, sol.EndEventSHA256 = len(cur), sha256Hex(cur), eventHex("dbx", cur)
	m := &Match{Variables: map[string]*VarSolution{"dbx": sol}, Evidence: []string{"fragment"}}
	res := &SolveResult{Schema: 1, Tool: "test", Status: status, Matches: []*Match{m}}
	if sealed != "" {
		m.Evidence, m.Target = []string{"fullDigest"}, w3SealedSource
		res.Targets = []TargetSummary{
			{Kind: "sealed", Detail: "disk 1 partition 2 TPM protector (PCRs [7 11])", Value: strings.Repeat("ee", 32)},
			{Kind: "sealed", Detail: w3SealedSource, Value: strings.ToUpper(sealed)},
		}
	}
	work := t.TempDir()
	solvePath := filepath.Join(work, "solve.json")
	if err := WriteJSON(solvePath, res); err != nil {
		t.Fatal(err)
	}
	k := &w3Kit{kitDir: filepath.Join(work, "kit"), vars: vars, target: cur}
	plan, err := BuildKit(solvePath, evDir, archiveDir, k.kitDir, 0)
	if err != nil {
		t.Fatal(err)
	}
	k.plan = plan
	return k
}

func fakeSMBIOS(t *testing.T, info SMBIOSInfo) {
	t.Helper()
	old := smbiosProbe
	smbiosProbe = func() SMBIOSInfo { return info }
	t.Cleanup(func() { smbiosProbe = old })
}

func fakeSealed(t *testing.T, digests ...string) {
	t.Helper()
	old := sealedDigestsProbe
	sealedDigestsProbe = func() []string { return digests }
	t.Cleanup(func() { sealedDigestsProbe = old })
}

func wantNoWrites(t *testing.T, s *fakeStore) {
	t.Helper()
	if len(s.writes) != 0 {
		t.Fatalf("%d writes happened; want none", len(s.writes))
	}
}

func readApplyLog(t *testing.T, kitDir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(kitDir, "apply.log"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestApplyRefusesOtherMachine(t *testing.T) {
	kitPC := &MachineID{UUID: "11111111-2222-3333-4444-555555555555", Serial: "SN-A", Manufacturer: "Acme", Product: "Box 5"}
	k := newW3Kit(t, kitPC, "exact", "")
	if k.plan.Schema != 2 || k.plan.Machine == nil || *k.plan.Machine != *kitPC || k.plan.MatchKind != "exact" {
		t.Fatalf("plan binding: schema %d machine %+v kind %q", k.plan.Schema, k.plan.Machine, k.plan.MatchKind)
	}
	other := SMBIOSInfo{Manufacturer: "Acme", Product: "Box 5", Serial: "SN-B", UUID: "99999999-2222-3333-4444-555555555555"}

	fakeSMBIOS(t, other)
	s := newFakeStore(k.vars)
	code, msg := applyKitOptions(s, k.kitDir, ApplyOptions{})
	wantResult(t, code, msg, 2, "this kit was built for another PC")
	if !strings.Contains(msg, "Nothing was written") || !strings.Contains(msg, "SN-A") || !strings.Contains(msg, "SN-B") {
		t.Fatalf("message lacks detail: %s", msg)
	}
	wantNoWrites(t, s)
	code, msg = verifyKit(s, k.kitDir)
	wantResult(t, code, msg, 2, "this kit was built for another PC")

	// --force-machine overrides the identity check and says so in the log.
	code, msg = applyKitOptions(s, k.kitDir, ApplyOptions{ForceMachine: true})
	wantResult(t, code, msg, 0, "SUCCESS")
	if !strings.Contains(readApplyLog(t, k.kitDir), "machine check overridden") {
		t.Fatal("apply.log does not record the override")
	}

	// Same UUID passes.
	fakeSMBIOS(t, SMBIOSInfo{UUID: strings.ToLower(kitPC.UUID), Serial: "SN-A"})
	s = newFakeStore(k.vars)
	code, msg = applyKitOptions(s, k.kitDir, ApplyOptions{})
	wantResult(t, code, msg, 0, "SUCCESS")
	if code, msg = verifyKit(s, k.kitDir); code != 0 {
		t.Fatalf("verify on the right PC: %d %s", code, msg)
	}

	// No identity readable here: a note, then the byte checks decide.
	fakeSMBIOS(t, SMBIOSInfo{})
	s = newFakeStore(k.vars)
	code, msg = applyKitOptions(s, k.kitDir, ApplyOptions{})
	wantResult(t, code, msg, 0, "SUCCESS")
	if !strings.Contains(readApplyLog(t, k.kitDir), "skipped") {
		t.Fatal("apply.log has no note about the skipped machine check")
	}

	// Without a UUID on either side the serial decides.
	k2 := newW3Kit(t, &MachineID{Serial: "SN-A"}, "exact", "")
	fakeSMBIOS(t, SMBIOSInfo{Serial: "SN-B"})
	s = newFakeStore(k2.vars)
	code, msg = applyKitOptions(s, k2.kitDir, ApplyOptions{})
	wantResult(t, code, msg, 2, "this kit was built for another PC")
	wantNoWrites(t, s)
}

func TestApplyRefusesWhenSealedDigestGone(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	fakeSMBIOS(t, SMBIOSInfo{})
	k := newW3Kit(t, nil, "exact", digest)
	if k.plan.SealedDigest != digest {
		t.Fatalf("plan sealed digest = %q; want the target the match names", k.plan.SealedDigest)
	}

	fakeSealed(t, strings.Repeat("cd", 32))
	s := newFakeStore(k.vars)
	code, msg := applyKitOptions(s, k.kitDir, ApplyOptions{})
	wantResult(t, code, msg, 2, "the TPM protector this kit was built for is no longer on this PC's disks")
	wantNoWrites(t, s)
	// --force-machine does not override this check.
	code, msg = applyKitOptions(s, k.kitDir, ApplyOptions{ForceMachine: true})
	wantResult(t, code, msg, 2, "no longer on this PC's disks")
	wantNoWrites(t, s)

	// Still there (among others, in upper case): passes.
	fakeSealed(t, strings.Repeat("cd", 32), strings.ToUpper(digest))
	code, msg = applyKitOptions(s, k.kitDir, ApplyOptions{})
	wantResult(t, code, msg, 0, "SUCCESS")

	// No protector readable: a note, then continue.
	fakeSealed(t)
	s = newFakeStore(k.vars)
	code, msg = applyKitOptions(s, k.kitDir, ApplyOptions{})
	wantResult(t, code, msg, 0, "SUCCESS")
	if !strings.Contains(readApplyLog(t, k.kitDir), "sealed digest check: no TPM protector could be read") {
		t.Fatal("apply.log has no note about the skipped sealed check")
	}

	// Verify does not need the protector.
	fakeSealed(t, strings.Repeat("cd", 32))
	if code, msg := verifyKit(s, k.kitDir); code != 0 {
		t.Fatalf("verify: %d %s", code, msg)
	}
}

func TestKitSealedDigestChoice(t *testing.T) {
	a, b := strings.Repeat("aa", 32), strings.Repeat("bb", 32)
	two := &SolveResult{Targets: []TargetSummary{{Kind: "sealed", Detail: "x", Value: a}, {Kind: "sealed", Detail: "y", Value: b}}}
	if got := kitSealedDigest(two, &Match{Target: "y"}); got != b {
		t.Fatalf("named target: %q", got)
	}
	if got := kitSealedDigest(two, &Match{}); got != "" {
		t.Fatalf("two digests, none named: %q", got)
	}
	one := &SolveResult{Targets: []TargetSummary{{Kind: "fragment", Value: "1234"}, {Kind: "sealed", Detail: "x", Value: strings.ToUpper(a)}}}
	if got := kitSealedDigest(one, &Match{Target: "prevention snapshot"}); got != a {
		t.Fatalf("single digest: %q", got)
	}
}

func TestPartialKitNeedsTypedWord(t *testing.T) {
	fakeSMBIOS(t, SMBIOSInfo{})

	// A real fragment solve gives a partial kit.
	updates, _, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	target := applySynth(t, vars["dbx"], updates["dbx"][3], updates["dbx"][2], updates["dbx"][0])
	evDir := writeEvidence(t, vars, nil, "01")
	res := mustSolve(t, SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, Expected: map[string]string{"dbx": screenFragment("dbx", target)}})
	if res.Status != "partial" {
		t.Fatalf("solve status %s (%s)", res.Status, res.Message)
	}
	work := t.TempDir()
	solvePath := filepath.Join(work, "solve.json")
	if err := WriteJSON(solvePath, res); err != nil {
		t.Fatal(err)
	}
	kitDir := filepath.Join(work, "kit")
	plan, err := BuildKit(solvePath, evDir, archiveDir, kitDir, 0)
	if err != nil {
		t.Fatal(err)
	}
	if plan.MatchKind != "partial" {
		t.Fatalf("matchKind = %q", plan.MatchKind)
	}
	order, _ := os.ReadFile(filepath.Join(kitDir, "order.txt"))
	if !strings.Contains(string(order), "PARTIAL MATCH") {
		t.Fatal("order.txt does not flag the partial match")
	}

	for _, answer := range []string{"nope\n", "partial\n", "", "PARTIAL-ish\n"} {
		s := newFakeStore(vars)
		code, msg := applyKitOptions(s, kitDir, ApplyOptions{Stdin: strings.NewReader(answer)})
		wantResult(t, code, msg, 2, "the partial-match confirmation word was not typed. Nothing was written.")
		wantNoWrites(t, s)
	}
	s := newFakeStore(vars)
	code, msg := applyKitOptions(s, kitDir, ApplyOptions{}) // no stdin: refuse, never block
	wantResult(t, code, msg, 2, "confirmation word was not typed")
	wantNoWrites(t, s)
	code, msg = applyKit(s, kitDir, true) // dry run needs no word
	wantResult(t, code, msg, 0, "DRY RUN")
	wantNoWrites(t, s)

	code, msg = applyKitOptions(s, kitDir, ApplyOptions{Stdin: strings.NewReader("  PARTIAL \r\n")})
	wantResult(t, code, msg, 0, "SUCCESS")
	if string(s.vars["dbx"]) != string(target) || len(s.writes) != 3 {
		t.Fatalf("dbx not at target after %d writes", len(s.writes))
	}

	s = newFakeStore(vars)
	code, msg = applyKitOptions(s, kitDir, ApplyOptions{YesPartial: true})
	wantResult(t, code, msg, 0, "SUCCESS")
	// Already at the target: nothing to confirm.
	code, msg = applyKitOptions(s, kitDir, ApplyOptions{})
	wantResult(t, code, msg, 0, "SUCCESS")
}

func TestPlanSchema1StillLoads(t *testing.T) {
	fakeSMBIOS(t, SMBIOSInfo{UUID: "99999999-2222-3333-4444-555555555555"})
	k := newW3Kit(t, &MachineID{UUID: "11111111-2222-3333-4444-555555555555"}, "exact", strings.Repeat("ab", 32))
	path := filepath.Join(k.kitDir, "plan.json")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatal(err)
	}
	raw["schema"] = 1
	for _, key := range []string{"machine", "matchKind", "sealedDigest"} {
		if _, ok := raw[key]; !ok {
			t.Fatalf("schema 2 plan has no %s", key)
		}
		delete(raw, key)
	}
	if err := WriteJSON(path, raw); err != nil {
		t.Fatal(err)
	}
	plan, err := LoadKitPlan(k.kitDir)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Schema != 1 || plan.Machine != nil || plan.SealedDigest != "" {
		t.Fatalf("schema 1 plan read as %+v", plan)
	}
	// No binding recorded: apply goes by the variable bytes, as before.
	s := newFakeStore(k.vars)
	code, msg := applyKitOptions(s, k.kitDir, ApplyOptions{})
	wantResult(t, code, msg, 0, "SUCCESS")

	raw["schema"] = 3
	if err := WriteJSON(path, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKitPlan(k.kitDir); err == nil {
		t.Fatal("schema 3 plan accepted")
	}
}
