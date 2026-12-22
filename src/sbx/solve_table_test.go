// SPDX-License-Identifier: MIT
package main

// W9: one table over evidence kinds crossed with archive shapes. Each row names
// its inputs, the solve status, whether matches are offered, the first evidence
// kind of the first match, and whether BuildKit accepts the result.

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// matrixFixture is the synthUpdates world: base variables, the archive
// updates (D, C, B, A), the sealed target reached by A, B, D, and a stale state
// reached by A alone.
type matrixFixture struct {
	vars    map[string][]byte
	updates map[string][][]byte
	pol     *SealedPolicy
	pcr7    [32]byte
	target  []byte
	stale   []byte
}

func newMatrixFixture(t *testing.T) *matrixFixture {
	t.Helper()
	updates, pol, pcr7 := synthUpdates()
	vars := fakeBaseVars()
	u := updates["dbx"]
	return &matrixFixture{
		vars: vars, updates: updates, pol: pol, pcr7: pcr7,
		target: applySynth(t, vars["dbx"], u[3], u[2], u[0]),
		stale:  applySynth(t, vars["dbx"], u[3]),
	}
}

// archive shapes
const (
	archComplete  = "complete"  // all of synthUpdates
	archMissing   = "missing"   // update D, needed for the target, is absent
	archDuplicate = "duplicate" // update D is present twice under two names
	archEmpty     = "empty"     // the dbx folder exists and holds no file
)

func (fx *matrixFixture) archive(t *testing.T, shape string) string {
	t.Helper()
	u := fx.updates["dbx"]
	switch shape {
	case archComplete:
		return writeFakeArchive(t, fx.updates)
	case archMissing:
		return writeFakeArchive(t, map[string][][]byte{"dbx": {u[1], u[2], u[3]}})
	case archDuplicate:
		return writeFakeArchive(t, map[string][][]byte{"dbx": {u[0], u[1], u[2], u[3], u[0]}})
	case archEmpty:
		return writeFakeArchive(t, map[string][][]byte{"dbx": {}})
	}
	t.Fatalf("unknown archive shape %q", shape)
	return ""
}

// evidence kinds
const (
	evSnapFresh          = "snapshot fresh"
	evSnapOtherPC        = "snapshot other PC"
	evSnapOtherPCSealed  = "snapshot other PC + sealed"
	evSnapStaleSealed    = "snapshot stale + sealed"
	evSealed711          = "sealed 7+11"
	evSealed7            = "sealed 7"
	evSealedUnsupported  = "sealed unsupported"
	evUnsupportedFrag8   = "sealed unsupported + fragment 8"
	evFragment8          = "fragment 8"
	evFragment64         = "fragment 64"
	evFragment8AndSealed = "fragment 8 + sealed"
	evNone               = "none"
)

// sealed7Only seals the same PCR 7 as fx.pol with a PCR 7-only selection.
func (fx *matrixFixture) sealed7Only() *SealedPolicy {
	sum := sha256.Sum256(fx.pcr7[:])
	p := &SealedPolicy{PCRDigest: sum[:], PCRBitmap: []byte{0x80}}
	p.AuthPolicy = p.ExpectedPolicy()
	return p
}

// evidence returns the solve options (without ArchiveDir) for one kind.
func (fx *matrixFixture) evidence(t *testing.T, kind string) SolveOptions {
	t.Helper()
	sealed := policyBlob(tpmVolume(0, 3, []string{`C:\`}, fx.pol))
	unsupported := &SealedPolicy{AuthPolicy: fx.pol.AuthPolicy, PCRDigest: fx.pol.PCRDigest, PCRBitmap: []byte{0x80, 0x01}}
	otherPC := withDBX(fx.vars, fx.target)
	otherPC["PK"] = shaList(fakeRecord(0x10, 99))
	full := eventHex("dbx", fx.target)
	frag8 := map[string]string{"dbx": screenFragment("dbx", fx.target)}
	bare := func() string { return writeEvidence(t, fx.vars, nil, "01") }
	with := func(bl *BitlockerReport) string { return writeEvidence(t, fx.vars, bl, "01") }
	ref := func(v map[string][]byte) string { return writeEvidence(t, v, nil, "01") }
	switch kind {
	case evSnapFresh:
		return SolveOptions{EvidenceDir: bare(), ReferenceDir: ref(withDBX(fx.vars, fx.target))}
	case evSnapOtherPC:
		return SolveOptions{EvidenceDir: bare(), ReferenceDir: ref(otherPC)}
	case evSnapOtherPCSealed:
		return SolveOptions{EvidenceDir: with(sealed), ReferenceDir: ref(otherPC)}
	case evSnapStaleSealed:
		return SolveOptions{EvidenceDir: with(sealed), ReferenceDir: ref(withDBX(fx.vars, fx.stale))}
	case evSealed711:
		return SolveOptions{EvidenceDir: with(sealed)}
	case evSealed7:
		return SolveOptions{EvidenceDir: with(policyBlob(tpmVolume(0, 3, []string{`C:\`}, fx.sealed7Only())))}
	case evSealedUnsupported:
		return SolveOptions{EvidenceDir: with(policyBlob(tpmVolume(0, 3, []string{`C:\`}, unsupported)))}
	case evUnsupportedFrag8:
		return SolveOptions{EvidenceDir: with(policyBlob(tpmVolume(0, 3, []string{`C:\`}, unsupported))), Expected: frag8}
	case evFragment8:
		return SolveOptions{EvidenceDir: bare(), Expected: frag8}
	case evFragment64:
		return SolveOptions{EvidenceDir: bare(), Expected: map[string]string{"dbx": full}}
	case evFragment8AndSealed:
		return SolveOptions{EvidenceDir: with(sealed), Expected: frag8}
	case evNone:
		return SolveOptions{EvidenceDir: bare()}
	}
	t.Fatalf("unknown evidence kind %q", kind)
	return SolveOptions{}
}

func TestSolveEvidenceMatrix(t *testing.T) {
	type row struct {
		evidence, archive string
		status            string
		matches           bool
		firstEvidence     string // first entry of matches[0].evidence, "" = not checked
		noReference       bool   // "reference" must not be in matches[0].evidence
	}
	rows := []row{
		// complete archive
		{evSnapFresh, archComplete, "exact", true, "reference", false},
		{evSnapOtherPC, archComplete, "error", false, "", false},
		{evSnapOtherPCSealed, archComplete, "exact", true, "fullDigest", true},
		{evSnapStaleSealed, archComplete, "exact", true, "fullDigest", true},
		{evSealed711, archComplete, "exact", true, "fullDigest", false},
		{evSealed7, archComplete, "exact", true, "fullDigest", false},
		{evSealedUnsupported, archComplete, "no_match", false, "", false}, // the untestable policy is a target that yields no match
		{evUnsupportedFrag8, archComplete, "partial", true, "", false},
		{evFragment8, archComplete, "partial", true, "", false},
		{evFragment64, archComplete, "partial", true, "", false},
		{evFragment8AndSealed, archComplete, "exact", true, "", false},
		{evNone, archComplete, "error", false, "", false},
		// the update the target needs is missing
		{evSnapFresh, archMissing, "no_match", false, "", false},
		{evSealed711, archMissing, "no_match", false, "", false},
		{evSealed7, archMissing, "no_match", false, "", false},
		{evFragment8, archMissing, "no_match", false, "", false},
		{evNone, archMissing, "error", false, "", false},
		// the same update twice under two names: still one final state
		{evSnapFresh, archDuplicate, "exact", true, "reference", false},
		{evSealed711, archDuplicate, "exact", true, "fullDigest", false},
		{evFragment8, archDuplicate, "partial", true, "", false},
		// no dbx update at all
		{evSnapFresh, archEmpty, "no_match", false, "", false},
		{evSealed711, archEmpty, "no_match", false, "", false},
		{evFragment8, archEmpty, "no_match", false, "", false},
	}
	fx := newMatrixFixture(t)
	for _, r := range rows {
		r := r
		t.Run(r.evidence+"/"+r.archive, func(t *testing.T) {
			t.Parallel() // rows share fx read-only
			opts := fx.evidence(t, r.evidence)
			opts.ArchiveDir = fx.archive(t, r.archive)
			res := mustSolve(t, opts)
			if res.Status != r.status {
				t.Fatalf("status %s, want %s (%s)", res.Status, r.status, res.Message)
			}
			if got := len(res.Matches) > 0; got != r.matches {
				t.Fatalf("%d matches, want matches=%v (%s)", len(res.Matches), r.matches, res.Message)
			}
			if res.Message == "" {
				t.Errorf("status %s with no message", res.Status)
			}
			if r.matches {
				m := res.Matches[0]
				if len(m.Evidence) == 0 {
					t.Fatalf("match with no evidence list")
				}
				if r.firstEvidence != "" && m.Evidence[0] != r.firstEvidence {
					t.Errorf("evidence %v, want %s first", m.Evidence, r.firstEvidence)
				}
				if r.noReference && containsString(m.Evidence, "reference") {
					t.Errorf("a snapshot that should be ignored was used: %v", m.Evidence)
				}
				if sol := m.Variables["dbx"]; sol == nil || sol.EndSHA256 != sha256Hex(fx.target) {
					t.Errorf("the match does not end at the target dbx: %+v", sol)
				}
			}
			kitErr := buildKitErr(t, res, opts.EvidenceDir, opts.ArchiveDir)
			accepted := res.Status == "exact" || res.Status == "partial"
			if accepted && kitErr != nil {
				t.Errorf("solve said %s but BuildKit refused: %v", res.Status, kitErr)
			}
			if !accepted && kitErr == nil {
				t.Errorf("BuildKit accepted a %s result", res.Status)
			}
		})
	}
}

// buildKitErr runs BuildKit on a solve result in a fresh folder and returns its
// error (kitFor in solve_flow_test.go fails the test instead).
func buildKitErr(t *testing.T, res *SolveResult, evDir, archiveDir string) error {
	t.Helper()
	work := t.TempDir()
	solvePath := filepath.Join(work, "solve.json")
	if err := WriteJSON(solvePath, res); err != nil {
		t.Fatal(err)
	}
	_, err := BuildKit(solvePath, evDir, archiveDir, filepath.Join(work, "kit"), 0)
	return err
}

// TestSolveJSONShape checks the solve.json keys the scripts and the kit read,
// without pinning whole files.
func TestSolveJSONShape(t *testing.T) {
	fx := newMatrixFixture(t)
	opts := fx.evidence(t, evSealed711)
	opts.ArchiveDir = fx.archive(t, archComplete)
	res := mustSolve(t, opts)
	if res.Status != "exact" {
		t.Fatalf("status %s (%s)", res.Status, res.Message)
	}
	path := filepath.Join(t.TempDir(), "solve.json")
	if err := WriteJSON(path, res); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("solve.json is not JSON: %v", err)
	}
	for _, k := range []string{"schema", "status", "message", "exploredStates", "stateLimit", "targets", "matches", "archiveDir", "evidenceDir"} {
		if _, ok := doc[k]; !ok {
			t.Errorf("solve.json has no %q", k)
		}
	}
	if doc["status"] != "exact" {
		t.Errorf("status %v", doc["status"])
	}
	if n, ok := doc["exploredStates"].(float64); !ok || n <= 0 {
		t.Errorf("exploredStates %v", doc["exploredStates"])
	}
	if targets, ok := doc["targets"].([]any); !ok || len(targets) == 0 {
		t.Errorf("targets %v", doc["targets"])
	}
	matches, ok := doc["matches"].([]any)
	if !ok || len(matches) != 1 {
		t.Fatalf("matches %v", doc["matches"])
	}
	m := matches[0].(map[string]any)
	if ev, ok := m["evidence"].([]any); !ok || len(ev) == 0 {
		t.Errorf("match evidence %v", m["evidence"])
	}
	vars, ok := m["variables"].(map[string]any)
	if !ok || len(vars) == 0 {
		t.Fatalf("match variables %v", m["variables"])
	}
	for name, v := range vars {
		sol := v.(map[string]any)
		for _, k := range []string{"variable", "startSize", "startSha256", "steps", "endSize", "endSha256", "endEventSha256"} {
			if _, ok := sol[k]; !ok {
				t.Errorf("%s: solution has no %q", name, k)
			}
		}
		steps, ok := sol["steps"].([]any)
		if !ok || len(steps) == 0 {
			t.Fatalf("%s: steps %v", name, sol["steps"])
		}
		for i, s := range steps {
			st := s.(map[string]any)
			if f, _ := st["file"].(string); f == "" {
				t.Errorf("%s step %d: file %v", name, i, st["file"])
			}
			if n, ok := st["sizeAfter"].(float64); !ok || n <= 0 {
				t.Errorf("%s step %d: sizeAfter %v", name, i, st["sizeAfter"])
			}
			if h, _ := st["sha256After"].(string); len(h) != 64 || strings.Trim(h, "0123456789abcdef") != "" {
				t.Errorf("%s step %d: sha256After %v", name, i, st["sha256After"])
			}
		}
	}
	// The document reads back into the struct BuildKit uses.
	var back SolveResult
	if err := json.Unmarshal(raw, &back); err != nil || back.Status != res.Status || len(back.Matches) != len(res.Matches) {
		t.Fatalf("solve.json does not read back: %v", err)
	}
}
