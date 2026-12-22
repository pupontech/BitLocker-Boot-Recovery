// SPDX-License-Identifier: MIT
package main

// Solve-level tests for workstream W1: which sealed policies count, which signed
// variant a step names, and what the hypothesis pass repeats.

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// screenFragment is the 4...4 form of a variable's event digest.
func screenFragment(variable string, raw []byte) string {
	h := eventHex(variable, raw)
	return h[:4] + "..." + h[len(h)-4:]
}

func mustSolve(t *testing.T, opts SolveOptions) *SolveResult {
	t.Helper()
	if opts.MaxStates == 0 {
		opts.MaxStates = 20000
	}
	res, err := Solve(opts)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func withDBX(vars map[string][]byte, dbx []byte) map[string][]byte {
	out := map[string][]byte{}
	for k, v := range vars {
		out[k] = v
	}
	out["dbx"] = dbx
	return out
}

// kitFor builds a kit from a solve result, the way `sbx kit` does.
func kitFor(t *testing.T, res *SolveResult, evDir, archiveDir string) *KitPlan {
	t.Helper()
	work := t.TempDir()
	solvePath := filepath.Join(work, "solve.json")
	if err := WriteJSON(solvePath, res); err != nil {
		t.Fatal(err)
	}
	plan, err := BuildKit(solvePath, evDir, archiveDir, filepath.Join(work, "kit"), 0)
	if err != nil {
		t.Fatalf("solve said %s but BuildKit refused: %v", res.Status, err)
	}
	return plan
}

func TestStaleSnapshotRejectedWhenVolumeLetterIsD(t *testing.T) {
	updates, pol, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	stale := applySynth(t, vars["dbx"], updates["dbx"][3])
	target := applySynth(t, vars["dbx"], updates["dbx"][3], updates["dbx"][2], updates["dbx"][0])
	evDir := writeEvidence(t, vars, policyBlob(tpmVolume(0, 3, []string{`D:\`}, pol)), "01")
	refDir := writeEvidence(t, withDBX(vars, stale), nil, "01")
	res := mustSolve(t, SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, ReferenceDir: refDir})
	if res.Status != "exact" || len(res.Matches) != 1 {
		t.Fatalf("got %s (%s)", res.Status, res.Message)
	}
	m := res.Matches[0]
	if containsString(m.Evidence, "reference") || m.Variables["dbx"].EndSHA256 != sha256Hex(target) {
		t.Fatalf("the stale snapshot was used: evidence=%v", m.Evidence)
	}
}

func TestFragmentCrossCheckedWithoutLetterC(t *testing.T) {
	updates, pol, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	other := applySynth(t, vars["dbx"], updates["dbx"][3])
	evDir := writeEvidence(t, vars, policyBlob(tpmVolume(0, 3, []string{`E:\`}, pol)), "01")
	res := mustSolve(t, SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, Expected: map[string]string{"dbx": screenFragment("dbx", other)}})
	if res.Status != "no_match" || len(res.Matches) != 0 || !strings.Contains(res.Message, "rejected") {
		t.Fatalf("a fragment match contradicting the sealed digest was kept: %s (%s)", res.Status, res.Message)
	}
}

func TestDualBootPoliciesAnyMatch(t *testing.T) {
	updates, pol, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	target := applySynth(t, vars["dbx"], updates["dbx"][3], updates["dbx"][2], updates["dbx"][0])
	// Disk 0 seals a state nothing reaches; disk 1 seals the snapshot state. An
	// untestable policy sits in front of both.
	unreachable := makeSealedPolicy(t, vars, shaList(fakeRecord(0x7E, 1)), 1)
	untestable := &SealedPolicy{AuthPolicy: pol.AuthPolicy, PCRDigest: pol.PCRDigest, PCRBitmap: []byte{0x80, 0x01}}
	both := policyBlob(tpmVolume(0, 1, nil, untestable), tpmVolume(0, 3, []string{`C:\`}, unreachable), tpmVolume(1, 3, []string{`D:\`}, pol))
	evDir := writeEvidence(t, vars, both, "01")
	refDir := writeEvidence(t, withDBX(vars, target), nil, "01")

	res := mustSolve(t, SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, ReferenceDir: refDir})
	if res.Status != "exact" || res.Matches[0].Evidence[0] != "reference" || !containsString(res.Matches[0].Evidence, "fullDigest") {
		t.Fatalf("one matching policy is enough for the snapshot: %s (%s)", res.Status, res.Message)
	}
	if !strings.Contains(res.Matches[0].Note, "disk 1 partition 3") {
		t.Fatalf("the match does not name its volume: %q", res.Matches[0].Note)
	}

	res = mustSolve(t, SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir})
	if res.Status != "exact" || !strings.Contains(res.Matches[0].Target, "disk 1 partition 3") {
		t.Fatalf("the sealed search should reach the second policy: %s (%s)", res.Status, res.Message)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "not checked (disk 0 partition 1") {
		t.Fatalf("expected a not-checked warning, got %v", res.Warnings)
	}

	// A state that matches neither policy is a contradiction.
	stale := applySynth(t, vars["dbx"], updates["dbx"][3])
	refStale := writeEvidence(t, withDBX(vars, stale), nil, "01")
	res = mustSolve(t, SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, ReferenceDir: refStale})
	if res.Status != "exact" || containsString(res.Matches[0].Evidence, "reference") {
		t.Fatalf("a snapshot matching no policy must be set aside: %s", res.Status)
	}
}

// variantFixture is a PC whose KEK holds only the 2011 certificate, and an
// archive whose KEK update adds the 2023 one.
type variantFixture struct {
	t        *testing.T
	pki11    testPKI
	pki23    testPKI
	dir      string
	vars     map[string][]byte
	kekAfter []byte
}

func newVariantFixture(t *testing.T) *variantFixture {
	f := &variantFixture{t: t, dir: t.TempDir(), vars: fakeBaseVars(),
		pki11: newTestPKI(t, "Test KEK CA 2011", "Signer 2011"),
		pki23: newTestPKI(t, "Test KEK 2K CA 2023", "Signer 2023")}
	f.vars["KEK"] = kekWithCert(t, f.pki11.ca)
	add2023 := kekWithCert(t, f.pki23.ca)
	f.add("kek", "kek-add-2023.bin", add2023, newTestPKI(t, "OEM PK CA", "OEM PK Signer"))
	f.kekAfter = applySynth(t, f.vars["KEK"], add2023)
	return f
}

func (f *variantFixture) add(variable, name string, payload []byte, pki testPKI) {
	f.t.Helper()
	sub := filepath.Join(f.dir, variable)
	if err := os.MkdirAll(sub, 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, name), fakeUpdateWithSignature(payload, pki.minimalSignedData(f.t)), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

// evidence seals the state (kek, dbx) with the fixture's db.
func (f *variantFixture) evidence(kek, dbx []byte) string {
	f.t.Helper()
	pol := makeSealedPolicy(f.t, map[string][]byte{"PK": f.vars["PK"], "KEK": kek, "db": f.vars["db"]}, dbx, 1)
	return writeEvidence(f.t, f.vars, policyBlob(tpmVolume(0, 3, nil, pol)), "01")
}

func TestVariantBoundToKEKState(t *testing.T) {
	f := newVariantFixture(t)
	payload := shaList(fakeRecord(0x30, 50))
	// The 2023 variant sorts first, so an unbound search would name it.
	f.add("dbx", "a-2023.bin", payload, f.pki23)
	f.add("dbx", "b-2011.bin", payload, f.pki11)
	// This one only works after the KEK update.
	later := shaList(fakeRecord(0x30, 51))
	f.add("dbx", "c-2023only.bin", later, f.pki23)
	target := applySynth(t, f.vars["dbx"], payload)
	bare := writeEvidence(t, f.vars, nil, "01")

	check := func(name string, evDir string, opts SolveOptions, status string, steps ...string) {
		t.Helper()
		opts.EvidenceDir, opts.ArchiveDir = evDir, f.dir
		res := mustSolve(t, opts)
		if res.Status != status {
			t.Fatalf("%s: got %s (%s)", name, res.Status, res.Message)
		}
		var got []string
		for _, s := range res.Matches[0].Variables["dbx"].Steps {
			got = append(got, s.File)
			if s.PayloadSHA256 == "" {
				t.Fatalf("%s: step %s has no payload hash", name, s.File)
			}
		}
		if strings.Join(got, ",") != strings.Join(steps, ",") {
			t.Fatalf("%s: steps %v, want %v", name, got, steps)
		}
		kitFor(t, res, evDir, f.dir)
	}
	check("sealed", f.evidence(f.vars["KEK"], target), SolveOptions{}, "exact", "b-2011.bin")
	check("snapshot", bare, SolveOptions{ReferenceDir: writeEvidence(t, withDBX(f.vars, target), nil, "01")}, "exact", "b-2011.bin")
	check("fragment", bare, SolveOptions{Expected: map[string]string{"dbx": screenFragment("dbx", target)}}, "partial", "b-2011.bin")

	// With the KEK step in the match, the 2023-only update becomes usable.
	target2 := applySynth(t, f.vars["dbx"], later)
	after := withDBX(f.vars, target2)
	after["KEK"] = f.kekAfter
	check("sealed+KEK", f.evidence(f.kekAfter, target2), SolveOptions{}, "exact", "c-2023only.bin")
	check("snapshot+KEK", bare, SolveOptions{ReferenceDir: writeEvidence(t, after, nil, "01")}, "exact", "c-2023only.bin")
	check("fragment+KEK", bare, SolveOptions{Expected: map[string]string{"kek": screenFragment("KEK", f.kekAfter), "dbx": screenFragment("dbx", target2)}}, "partial", "c-2023only.bin")
}

func TestNoVariantForKEKStateIsNotExact(t *testing.T) {
	f := newVariantFixture(t)
	r1, r2 := fakeRecord(0x30, 60), fakeRecord(0x30, 61)
	f.add("dbx", "a-2023only.bin", shaList(r1), f.pki23)
	target := applySynth(t, f.vars["dbx"], shaList(r1))
	bare := writeEvidence(t, f.vars, nil, "01")

	for name, opts := range map[string]SolveOptions{
		"sealed":   {EvidenceDir: f.evidence(f.vars["KEK"], target)},
		"snapshot": {EvidenceDir: bare, ReferenceDir: writeEvidence(t, withDBX(f.vars, target), nil, "01")},
		"fragment": {EvidenceDir: bare, Expected: map[string]string{"dbx": screenFragment("dbx", target)}},
	} {
		opts.ArchiveDir = f.dir
		res := mustSolve(t, opts)
		if res.Status != "no_match" || len(res.Matches) != 0 {
			t.Fatalf("%s: a step this KEK cannot accept gave %s (%s)", name, res.Status, res.Message)
		}
		if name != "sealed" && !strings.Contains(res.Message, "a-2023only.bin") {
			t.Fatalf("%s: the message does not name the unusable update: %s", name, res.Message)
		}
	}

	// The same bytes through another route: a different payload that adds the same
	// new record. Dropping the first route must not hide the second.
	f.add("dbx", "b-2011.bin", shaList(fakeRecord(0x30, 1), r1), f.pki11)
	f.add("dbx", "c-2011.bin", shaList(r2), f.pki11)
	target = applySynth(t, f.vars["dbx"], shaList(r1), shaList(r2))
	evDir := f.evidence(f.vars["KEK"], target)
	res := mustSolve(t, SolveOptions{EvidenceDir: evDir, ArchiveDir: f.dir})
	if res.Status != "exact" || res.Matches[0].Variables["dbx"].Steps[0].File != "b-2011.bin" {
		t.Fatalf("the usable route was not found: %s (%s)", res.Status, res.Message)
	}
	kitFor(t, res, evDir, f.dir)
}

func TestHypothesisPassSkipsEvaluatedStates(t *testing.T) {
	recs := [][]byte{fakeRecord(0x30, 1), fakeRecord(0x30, 2)}
	for i := uint32(3); i <= 8; i++ {
		recs = append(recs, fakeRecord(0x30, i))
	}
	dir := writeFakeArchive(t, map[string][][]byte{"dbx": {shaList(recs...), shaList(fakeRecord(0x30, 40)), shaList(fakeRecord(0x30, 41))}})
	arch, err := LoadArchive(dir)
	if err != nil {
		t.Fatal(err)
	}
	hyps := BuildHypotheses(arch, "dbx", []ExplicitHypothesis{{Source: "ua.bin", Entries: 4}}, false)
	if len(hyps) != 1 {
		t.Fatalf("hypotheses: %d", len(hyps))
	}
	vars := fakeBaseVars()
	ev := &Evidence{Vars: vars}
	search := func(target []byte) (signed, second, full *sealedOutcome) {
		st := sealedTarget{Policy: makeSealedPolicy(t, vars, target, 1), Source: "test"}
		signed = arch.searchSealed(ev, st, 5000, 0, nil, nil, nil)
		full = arch.searchSealed(ev, st, 5000, 0, hyps, nil, nil)
		return signed, arch.searchSealed(ev, st, 5000, 0, hyps, signed, nil), full
	}

	signed, second, full := search(shaList(fakeRecord(0x7E, 1))) // unreachable
	if signed.match != nil || second.match != nil || full.match != nil {
		t.Fatal("an unreachable state matched")
	}
	if signed.evaluations == 0 || second.evaluations == 0 || second.evaluations != full.evaluations-signed.evaluations {
		t.Fatalf("evaluations: signed %d, hypothesis pass %d, hypothesis pass alone %d", signed.evaluations, second.evaluations, full.evaluations)
	}
	if second.explored != full.explored || second.reason != full.reason {
		t.Fatalf("skipping changed the walk: %d/%q, want %d/%q", second.explored, second.reason, full.explored, full.reason)
	}

	// A state behind states that are skipped is still found.
	target := applySynth(t, vars["dbx"], shaList(fakeRecord(0x30, 40)), shaList(recs[:4]...))
	signed, second, full = search(target)
	if signed.match != nil || second.match == nil || full.match == nil {
		t.Fatal("the hypothesis state was not found by the hypothesis pass only")
	}
	if a, b := second.match.Variables["dbx"], full.match.Variables["dbx"]; a.EndSHA256 != b.EndSHA256 || len(a.Steps) != len(b.Steps) || !a.UsesHypothesis {
		t.Fatalf("results differ: %+v, want %+v", a, b)
	}
}

func TestMalformedObservedHashAloneIsAnError(t *testing.T) {
	updates, pol, _ := synthUpdates()
	evDir := writeEvidence(t, fakeBaseVars(), policyBlob(tpmVolume(0, 3, nil, pol)), "01")
	_, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: writeFakeArchive(t, updates), Observed: map[string]string{"dbx": "12zz"}})
	if err == nil || !strings.Contains(err.Error(), "dbx observed hash") {
		t.Fatalf("a malformed observed hash was ignored: %v", err)
	}
}

func TestExtraArgumentRejected(t *testing.T) {
	dir := t.TempDir()
	commands := map[string]func() int{
		"vars":            func() int { return cmdVars([]string{"--out", dir, "stray"}) },
		"bitlocker":       func() int { return cmdBitlocker([]string{"stray"}) },
		"collect":         func() int { return cmdCollect([]string{"--out", dir, "stray"}, "collect", false) },
		"snapshot":        func() int { return cmdCollect([]string{"--out", dir, "stray"}, "snapshot", true) },
		"archive refresh": func() int { return cmdArchive([]string{"refresh", "--offline", "--out", dir, "stray"}) },
		"solve":           func() int { return cmdSolve([]string{"--evidence", dir, "--archive", dir, "--out", dir, "stray"}) },
		"kit": func() int {
			return cmdKit([]string{"--solve", dir, "--evidence", dir, "--archive", dir, "--out", dir, "stray"})
		},
		"apply":  func() int { return cmdApply([]string{"--dry-run", "--kit", dir, "stray"}) },
		"verify": func() int { return cmdVerify([]string{"--kit", dir, "stray"}) },
	}
	for name, run := range commands {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		saved := os.Stderr
		os.Stderr = w
		code := run()
		os.Stderr = saved
		w.Close()
		out, _ := io.ReadAll(r)
		r.Close()
		if code != 1 || !strings.Contains(string(out), `unexpected argument "stray" for `+name) {
			t.Errorf("%s: exit %d, stderr %q", name, code, out)
		}
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("a rejected command wrote %d item(s)", len(left))
	}
}

// Two states can share a 32-bit screen fragment. Without a sealed digest both are
// listed; with one that neither reproduces, both are rejected.
func TestAmbiguousFragmentCheckedAgainstSealedDigest(t *testing.T) {
	vars := fakeBaseVars()
	seen := map[string]uint32{}
	var first, second []byte
	for seed := uint32(100); second == nil; seed++ {
		if seed > 2000000 {
			t.Fatal("no fragment collision found")
		}
		next := append(append([]byte{}, vars["dbx"]...), shaList(fakeRecord(0x30, seed))...)
		frag := screenFragment("dbx", next)
		if prev, ok := seen[frag]; ok {
			first, second = shaList(fakeRecord(0x30, prev)), shaList(fakeRecord(0x30, seed))
		}
		seen[frag] = seed
	}
	archiveDir := writeFakeArchive(t, map[string][][]byte{"dbx": {first, second}})
	expected := map[string]string{"dbx": screenFragment("dbx", applySynth(t, vars["dbx"], first))}

	res := mustSolve(t, SolveOptions{EvidenceDir: writeEvidence(t, vars, nil, "01"), ArchiveDir: archiveDir, Expected: expected})
	if res.Status != "ambiguous" || len(res.Matches) != 2 || res.Matches[0].Variables["dbx"].EndSHA256 == res.Matches[1].Variables["dbx"].EndSHA256 {
		t.Fatalf("got %s with %d matches (%s)", res.Status, len(res.Matches), res.Message)
	}

	pol := makeSealedPolicy(t, vars, shaList(fakeRecord(0x7E, 1)), 1)
	res = mustSolve(t, SolveOptions{EvidenceDir: writeEvidence(t, vars, policyBlob(tpmVolume(0, 3, nil, pol)), "01"), ArchiveDir: archiveDir, Expected: expected})
	if res.Status != "no_match" || len(res.Matches) != 0 {
		t.Fatalf("contradicted candidates were kept: %s with %d matches", res.Status, len(res.Matches))
	}
}
