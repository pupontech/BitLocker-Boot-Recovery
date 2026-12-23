// SPDX-License-Identifier: MIT
package main

// Firmware that ships no dbx: a zero-length start state.

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// noDBXEvidence writes evidence without a dbx export. listed is what
// collect.json says about dbx; nil leaves it out, as after a failed read.
func noDBXEvidence(t *testing.T, vars map[string][]byte, pol *SealedPolicy, listed *VarSummary) string {
	t.Helper()
	without := map[string][]byte{}
	for name, data := range vars {
		if name != "dbx" {
			without[name] = data
		}
	}
	dir := writeEvidence(t, without, policyBlob(tpmVolume(0, 3, nil, pol)), "01")
	if listed != nil {
		info := readCollectJSON(t, dir)
		info.Variables["dbx"] = listed
		body, _ := json.MarshalIndent(info, "", "  ")
		if err := os.WriteFile(filepath.Join(dir, "collect.json"), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// kitDirFor is kitFor that also returns the kit folder.
func kitDirFor(t *testing.T, res *SolveResult, evDir, archiveDir string) (*KitPlan, string) {
	t.Helper()
	work := t.TempDir()
	solvePath := filepath.Join(work, "solve.json")
	if err := WriteJSON(solvePath, res); err != nil {
		t.Fatal(err)
	}
	kitDir := filepath.Join(work, "kit")
	plan, err := BuildKit(solvePath, evDir, archiveDir, kitDir, 0)
	if err != nil {
		t.Fatalf("solve said %s but BuildKit refused: %v", res.Status, err)
	}
	return plan, kitDir
}

// sealedOver seals the boot of db and dbx with db entry 2 as the authority.
func sealedOver(vars map[string][]byte, db, dbx []byte) *SealedPolicy {
	auth := mustParse(vars["db"]).Lists[0].Records[1]
	pcr7 := ExtendPCR(AfterDBXAndSeparator(PrefixAfterDB([]byte{1}, vars["PK"], vars["KEK"], db), dbx), AuthorityDigest(auth))
	buf := make([]byte, 64)
	copy(buf, pcr7[:])
	sum := sha256.Sum256(buf)
	pol := &SealedPolicy{PCRDigest: sum[:], PCRBitmap: []byte{0x80, 0x08}}
	pol.AuthPolicy = pol.ExpectedPolicy()
	return pol
}

func TestEmptyDbxSolveKitApplyVerify(t *testing.T) {
	updates, _, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	delete(vars, "dbx")
	// uA then uC: two appends to a variable that does not exist yet.
	target := applySynth(t, []byte{}, updates["dbx"][3], updates["dbx"][1])
	pol := sealedOver(vars, vars["db"], target)

	absent := noDBXEvidence(t, vars, pol, &VarSummary{Present: false})
	withEmpty := fakeBaseVars()
	withEmpty["dbx"] = []byte{}
	zeroLength := writeEvidence(t, withEmpty, policyBlob(tpmVolume(0, 3, nil, pol)), "01")

	for name, evDir := range map[string]string{"absent": absent, "zero length": zeroLength} {
		t.Run(name, func(t *testing.T) {
			res, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, MaxStates: 20000})
			if err != nil {
				t.Fatal(err)
			}
			if res.Status != "exact" || res.Matches[0].Variables["dbx"].StartSize != 0 || res.Matches[0].Variables["dbx"].EndSHA256 != sha256Hex(target) {
				t.Fatalf("status %s (%s) warnings %v", res.Status, res.Message, res.Warnings)
			}
			plan, kitDir := kitDirFor(t, res, evDir, archiveDir)
			s := newFakeStore(vars)
			if name == "zero length" {
				s.vars["dbx"] = []byte{}
			}
			if code, msg := RunKitCheck(kitDir, ""); code != 0 {
				t.Fatalf("kit-check: %s", msg)
			}
			code, msg := verifyKit(s, kitDir)
			wantResult(t, code, msg, 2, "NOT YET")
			code, msg = applyKit(s, kitDir, false)
			wantResult(t, code, msg, 0, "SUCCESS")
			if len(s.writes) != len(plan.Variables[0].Steps) || string(s.vars["dbx"]) != string(target) {
				t.Fatalf("writes %v, dbx %d bytes", s.writes, len(s.vars["dbx"]))
			}
			for _, w := range s.writes {
				if w.attrs != 0x67 || w.name != "dbx" {
					t.Fatalf("write %+v", w)
				}
			}
			code, msg = verifyKit(s, kitDir)
			wantResult(t, code, msg, 0, "VERIFIED")
		})
	}
}

// A db-only recovery on a PC with no dbx: the kit expects dbx to stay empty.
func TestEmptyDbxUnchanged(t *testing.T) {
	updates, _, _ := synthUpdates()
	updates["db"] = [][]byte{shaList(fakeRecord(0x20, 10))}
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	delete(vars, "dbx")
	newDB := applySynth(t, vars["db"], updates["db"][0])
	evDir := noDBXEvidence(t, vars, sealedOver(vars, newDB, nil), &VarSummary{Present: false})
	res, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, MaxStates: 20000})
	if err != nil || res.Status != "exact" {
		t.Fatalf("solve: %v %+v", err, res)
	}
	// With the unchanged dbx left out of the match, as a db-only fragment match
	// has it, the kit must record that dbx is empty.
	delete(res.Matches[0].Variables, "dbx")
	plan, kitDir := kitDirFor(t, res, evDir, archiveDir)
	if exp, ok := plan.Expect["dbx"]; !ok || exp.Bytes != 0 {
		t.Fatalf("expect %+v", plan.Expect)
	}
	s := newFakeStore(vars)
	s.vars["dbx"] = shaList(fakeRecord(0x30, 1))
	code, msg := applyKit(s, kitDir, false)
	wantResult(t, code, msg, 2, "dbx does not match the evidence")
	s.remove("dbx")
	code, msg = applyKit(s, kitDir, false)
	wantResult(t, code, msg, 0, "SUCCESS")
	code, msg = verifyKit(s, kitDir)
	wantResult(t, code, msg, 0, "VERIFIED")
	s.vars["dbx"] = shaList(fakeRecord(0x30, 1))
	code, msg = verifyKit(s, kitDir)
	wantResult(t, code, msg, 2, "dbx does not match the evidence")
}

func TestEmptyDbxFragment(t *testing.T) {
	updates, _, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	delete(vars, "dbx")
	target := applySynth(t, []byte{}, updates["dbx"][1])
	evDir := noDBXEvidence(t, vars, sealedOver(vars, vars["db"], target), &VarSummary{Present: false})
	res, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, MaxStates: 20000,
		Expected: map[string]string{"dbx": screenFragment("dbx", target)},
		Observed: map[string]string{"dbx": screenFragment("dbx", nil)}})
	if err != nil || res.Status != "exact" {
		t.Fatalf("solve: %v %+v", err, res)
	}
}

// Only a dbx that collect.json records as absent or empty counts; PK, KEK and
// db are never treated that way.
func TestEmptyStartStillRefused(t *testing.T) {
	updates, pol, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	solve := func(evDir string) *SolveResult {
		res, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, MaxStates: 2000})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := solve(noDBXEvidence(t, vars, pol, nil)); res.Status == "exact" || !hasWarning(res.Warnings, "missing PK, KEK, db or dbx") {
		t.Fatalf("unlisted dbx: %s %v", res.Status, res.Warnings)
	}
	for _, name := range []string{"PK", "KEK", "db"} {
		v := fakeBaseVars()
		v[name] = []byte{}
		if res := solve(writeEvidence(t, v, policyBlob(tpmVolume(0, 3, nil, pol)), "01")); res.Status == "exact" || !hasWarning(res.Warnings, "missing PK, KEK, db or dbx") {
			t.Fatalf("empty %s: %s %v", name, res.Status, res.Warnings)
		}
	}
}
