// SPDX-License-Identifier: MIT
package main

// Apply and verify against an in-memory firmware.

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// applyFixture is a kit with two db steps (writes 1 and 2) followed by three
// dbx steps (writes 3 to 5), plus the bytes of every state on the way.
type applyFixture struct {
	kitDir string
	plan   *KitPlan
	vars   map[string][]byte   // evidence state
	stages map[string][][]byte // db and dbx: start, after each step
}

func newApplyFixture(t *testing.T) *applyFixture {
	t.Helper()
	updates, _, _ := synthUpdates()
	updates["db"] = [][]byte{shaList(fakeRecord(0x20, 10)), shaList(fakeRecord(0x20, 11), fakeRecord(0x20, 12))}
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	evDir := writeEvidence(t, vars, nil, "01")
	fx := &applyFixture{vars: vars, stages: map[string][][]byte{}}

	// Archive files are named ua.bin, ub.bin, ... in payload order.
	order := map[string][]int{"db": {0, 1}, "dbx": {3, 2, 0}}
	sols := map[string]*VarSolution{}
	for _, v := range []string{"db", "dbx"} {
		start := vars[v]
		cur := start
		fx.stages[v] = [][]byte{start}
		sol := &VarSolution{Variable: v, StartSize: len(start), StartSHA256: sha256Hex(start)}
		for _, i := range order[v] {
			cur = applySynth(t, cur, updates[v][i])
			fx.stages[v] = append(fx.stages[v], cur)
			file := "u" + string(rune('a'+i)) + ".bin"
			sol.Steps = append(sol.Steps, StepRecord{File: file, Path: v + "/" + file, SizeAfter: len(cur), SHA256After: sha256Hex(cur)})
		}
		sol.EndSize, sol.EndSHA256, sol.EndEventSHA256 = len(cur), sha256Hex(cur), eventHex(v, cur)
		sols[v] = sol
	}
	res := &SolveResult{Schema: 1, Tool: "test", Status: "exact", Matches: []*Match{{Variables: sols, Evidence: []string{"reference"}}}}
	work := t.TempDir()
	solvePath := filepath.Join(work, "solve.json")
	if err := WriteJSON(solvePath, res); err != nil {
		t.Fatal(err)
	}
	fx.kitDir = filepath.Join(work, "kit")
	plan, err := BuildKit(solvePath, evDir, archiveDir, fx.kitDir, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Variables) != 2 || len(plan.Variables[0].Steps) != 2 || len(plan.Variables[1].Steps) != 3 {
		t.Fatalf("unexpected plan: %+v", plan.Variables)
	}
	fx.plan = plan
	return fx
}

func (fx *applyFixture) target(v string) []byte { return fx.stages[v][len(fx.stages[v])-1] }

func wantResult(t *testing.T, code int, msg string, wantCode int, wantText string) {
	t.Helper()
	if code != wantCode || !strings.Contains(msg, wantText) {
		t.Fatalf("got exit %d %q; want exit %d containing %q", code, msg, wantCode, wantText)
	}
}

// wantState checks the stored db and dbx and that every write was an append.
func (fx *applyFixture) wantState(t *testing.T, s *fakeStore, writes int, db, dbx []byte) {
	t.Helper()
	if len(s.writes) != writes {
		t.Fatalf("got %d writes %v; want %d", len(s.writes), s.writes, writes)
	}
	for i, w := range s.writes {
		if w.attrs != 0x67 {
			t.Fatalf("write %d (%s) used attributes 0x%X, want 0x67", i+1, w.name, w.attrs)
		}
	}
	if !bytes.Equal(s.vars["db"], db) {
		t.Fatalf("db is %d bytes, want %d", len(s.vars["db"]), len(db))
	}
	if !bytes.Equal(s.vars["dbx"], dbx) {
		t.Fatalf("dbx is %d bytes, want %d", len(s.vars["dbx"]), len(dbx))
	}
	for _, name := range []string{"PK", "KEK"} {
		if data, ok := s.vars[name]; ok && !bytes.Equal(data, fx.vars[name]) {
			t.Fatalf("%s changed", name)
		}
	}
}

func TestApplyHappyPathDbAndDbx(t *testing.T) {
	fx := newApplyFixture(t)
	s := newFakeStore(fx.vars)
	code, msg := applyKit(s, fx.kitDir, false)
	wantResult(t, code, msg, 0, "SUCCESS")
	fx.wantState(t, s, 5, fx.target("db"), fx.target("dbx"))
	for i, want := range []string{"db", "db", "dbx", "dbx", "dbx"} {
		if s.writes[i].name != want {
			t.Fatalf("write %d went to %s, want %s", i+1, s.writes[i].name, want)
		}
	}
	logText, err := os.ReadFile(filepath.Join(fx.kitDir, "apply.log"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(logText), " accepted; now "); n != 5 {
		t.Fatalf("apply.log has %d accepted lines, want 5:\n%s", n, logText)
	}
	// Running again writes nothing.
	code, msg = applyKit(s, fx.kitDir, false)
	wantResult(t, code, msg, 0, "SUCCESS")
	fx.wantState(t, s, 5, fx.target("db"), fx.target("dbx"))
}

func TestApplyResumesMidVariable(t *testing.T) {
	fx := newApplyFixture(t)
	s := newFakeStore(fx.vars)
	s.vars["db"] = fx.target("db")
	s.vars["dbx"] = fx.stages["dbx"][1]
	code, msg := applyKit(s, fx.kitDir, false)
	wantResult(t, code, msg, 0, "SUCCESS")
	fx.wantState(t, s, 2, fx.target("db"), fx.target("dbx"))
}

func TestApplyRefusesBeforeAnyWrite(t *testing.T) {
	cases := []struct {
		name string
		edit func(*fakeStore)
		want string
	}{
		{"dbx differs", func(s *fakeStore) { s.vars["dbx"] = shaList(fakeRecord(0x31, 1)) }, "dbx is not the state"},
		{"dbx missing", func(s *fakeStore) { s.remove("dbx") }, "dbx is not the state"},
		{"PK differs", func(s *fakeStore) { s.vars["PK"] = shaList(fakeRecord(0x99, 1)) }, "PK does not match the evidence"},
		{"KEK differs", func(s *fakeStore) { s.vars["KEK"] = shaList(fakeRecord(0x99, 2)) }, "KEK does not match the evidence"},
		{"KEK missing", func(s *fakeStore) { s.remove("KEK") }, "KEK does not match the evidence"},
	}
	fx := newApplyFixture(t)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newFakeStore(fx.vars)
			c.edit(s)
			code, msg := applyKit(s, fx.kitDir, false)
			wantResult(t, code, msg, 2, c.want)
			if len(s.writes) != 0 || !bytes.Equal(s.vars["db"], fx.vars["db"]) {
				t.Fatalf("db was touched: writes %v", s.writes)
			}
		})
	}
}

func TestApplyRejectedWriteExit3(t *testing.T) {
	fx := newApplyFixture(t)
	s := newFakeStore(fx.vars)
	s.rejectWrite = 4
	code, msg := applyKit(s, fx.kitDir, false)
	wantResult(t, code, msg, 3, "firmware rejected "+fx.plan.Variables[1].Steps[1].File)
	if strings.Contains(msg, "administrator") || !strings.Contains(msg, "signature") {
		t.Fatalf("a refused write must point at the signature, got %q", msg)
	}
	fx.wantState(t, s, 4, fx.target("db"), fx.stages["dbx"][1])
	// The fault was for one write only: a rerun resumes and finishes.
	code, msg = applyKit(s, fx.kitDir, false)
	wantResult(t, code, msg, 0, "SUCCESS")
	fx.wantState(t, s, 6, fx.target("db"), fx.target("dbx"))
}

func TestApplySilentNoOpExit3(t *testing.T) {
	fx := newApplyFixture(t)
	s := newFakeStore(fx.vars)
	s.noOpWrite = 1
	code, msg := applyKit(s, fx.kitDir, false)
	wantResult(t, code, msg, 3, "not what the simulation predicts")
	fx.wantState(t, s, 1, fx.vars["db"], fx.vars["dbx"])
}

func TestApplyCorruptAppendExit3(t *testing.T) {
	fx := newApplyFixture(t)
	s := newFakeStore(fx.vars)
	s.corruptWrite = 2
	code, msg := applyKit(s, fx.kitDir, false)
	wantResult(t, code, msg, 3, "not what the simulation predicts")
	if len(s.writes) != 2 || !bytes.Equal(s.vars["dbx"], fx.vars["dbx"]) {
		t.Fatalf("apply went on after a wrong result: %v", s.writes)
	}
	// The wrong db is not a kit state, so a rerun refuses without writing.
	code, msg = applyKit(s, fx.kitDir, false)
	wantResult(t, code, msg, 2, "db is not the state")
	if len(s.writes) != 2 {
		t.Fatalf("rerun wrote to a corrupted db: %v", s.writes)
	}
}

func TestApplyReadBackFailureExit3(t *testing.T) {
	fx := newApplyFixture(t)
	s := newFakeStore(fx.vars)
	s.failReadBack = 1
	code, msg := applyKit(s, fx.kitDir, false)
	wantResult(t, code, msg, 3, "could not read db back")
	fx.wantState(t, s, 1, fx.stages["db"][1], fx.vars["dbx"])
}

func TestApplySetupModeExit2(t *testing.T) {
	fx := newApplyFixture(t)
	s := newFakeStore(fx.vars)
	s.setSetupMode()
	code, msg := applyKit(s, fx.kitDir, false)
	wantResult(t, code, msg, 2, "Setup Mode")
	fx.wantState(t, s, 0, fx.vars["db"], fx.vars["dbx"])
}

func TestApplyDryRunWritesNothing(t *testing.T) {
	fx := newApplyFixture(t)
	s := newFakeStore(fx.vars)
	code, msg := applyKit(s, fx.kitDir, true)
	wantResult(t, code, msg, 0, "DRY RUN")
	fx.wantState(t, s, 0, fx.vars["db"], fx.vars["dbx"])
}

func TestApplyMissingPlanExit1(t *testing.T) {
	code, msg := applyKit(newFakeStore(nil), t.TempDir(), false)
	wantResult(t, code, msg, 1, "no plan.json")
}

func TestVerifyAfterApply(t *testing.T) {
	fx := newApplyFixture(t)
	s := newFakeStore(fx.vars)
	code, msg := verifyKit(s, fx.kitDir)
	wantResult(t, code, msg, 2, "NOT YET")
	if code, msg = applyKit(s, fx.kitDir, false); code != 0 {
		t.Fatalf("apply failed: %d %s", code, msg)
	}
	code, msg = verifyKit(s, fx.kitDir)
	wantResult(t, code, msg, 0, "VERIFIED: ")
	if len(s.writes) != 5 {
		t.Fatalf("verify wrote to firmware: %v", s.writes)
	}
}

func TestVerifySecureBootOff(t *testing.T) {
	fx := newApplyFixture(t)
	s := newFakeStore(fx.vars)
	s.vars["db"], s.vars["dbx"] = fx.target("db"), fx.target("dbx")
	s.vars["SecureBoot"] = []byte{0}
	code, msg := verifyKit(s, fx.kitDir)
	wantResult(t, code, msg, 2, "Secure Boot is off")
	s.remove("SecureBoot")
	code, msg = verifyKit(s, fx.kitDir)
	wantResult(t, code, msg, 0, "could not be read")
}

func TestVerifyRefusesUnplannedVariableMismatch(t *testing.T) {
	fx := newApplyFixture(t)
	for _, name := range []string{"PK", "KEK"} {
		for _, missing := range []bool{false, true} {
			s := newFakeStore(fx.vars)
			s.vars["db"], s.vars["dbx"] = fx.target("db"), fx.target("dbx")
			if missing {
				s.remove(name)
			} else {
				s.vars[name] = shaList(fakeRecord(0x99, 1))
			}
			code, msg := verifyKit(s, fx.kitDir)
			wantResult(t, code, msg, 2, name+" does not match the evidence this kit was built from")
			if !strings.Contains(msg, "another PC or changed state") {
				t.Fatalf("message does not explain the mismatch: %q", msg)
			}
		}
	}
}

func TestWriteStatusHints(t *testing.T) {
	for status, want := range map[uint32]string{
		0xC0000022: "signature",
		0xC0000061: "administrator rights",
		0xC000009A: "out of resources",
		0xC00000A2: "write protected",
	} {
		if got := ntWriteStatusHint(status); !strings.Contains(got, want) {
			t.Errorf("0x%08X: %q does not mention %q", status, got, want)
		}
	}
	if got := ntWriteStatusHint(0xC0000022); strings.Contains(got, "administrator") {
		t.Errorf("access denied on a write must not ask for administrator rights: %q", got)
	}
	if got := ntReadStatusHint(0xC0000022); !strings.Contains(got, "administrator rights") {
		t.Errorf("access denied on a read: %q", got)
	}
}
