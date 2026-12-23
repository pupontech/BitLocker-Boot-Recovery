// SPDX-License-Identifier: MIT
package main

// Boot logs outside the PCR 7 model.

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func modelLog(events ...tcgEvent) []byte { return synthTcgLog(events) }

func pcr7Event(typ uint32, data []byte) tcgEvent {
	return tcgEvent{pcr: 7, typ: typ, digest: sha256.Sum256(data), data: data}
}

func varEvent(name string, value []byte) tcgEvent {
	guid, _ := VariableGUID(name)
	return pcr7Event(evVarConfig, VariableEventData(guid, name, value))
}

func TestBootLogModelReasons(t *testing.T) {
	vars := fakeBaseVars()
	sb, pk, kek := varEvent("SecureBoot", []byte{1}), varEvent("PK", vars["PK"]), varEvent("KEK", vars["KEK"])
	db, dbx := varEvent("db", vars["db"]), varEvent("dbx", vars["dbx"])
	dbt := varEvent("dbt", vars["db"])
	sep := pcr7Event(evSeparator, []byte{0, 0, 0, 0})
	action := pcr7Event(0x80000007, []byte("action"))
	auth := pcr7Event(evVarAuth, VariableEventData(guidSecurity, "db", []byte("authority")))
	cases := []struct {
		name          string
		events        []tcgEvent
		model, reason string
	}{
		{"expected", []tcgEvent{sb, pk, kek, db, dbx, sep, auth}, "match", ""},
		{"empty dbx", []tcgEvent{sb, pk, kek, db, varEvent("dbx", nil), sep, auth}, "match", ""},
		{"no variables", []tcgEvent{sep}, "no-vars", ""},
		{"sixth variable", []tcgEvent{sb, pk, kek, db, dbx, dbt, sep, auth}, "mismatch", "extra-variable=dbt"},
		{"action event", []tcgEvent{sb, pk, kek, db, dbx, sep, action, auth}, "mismatch", "unexpected-event=0x80000007"},
		{"no separator", []tcgEvent{sb, pk, kek, db, dbx, auth}, "mismatch", "missing-separator"},
		{"two separators", []tcgEvent{sb, pk, kek, db, dbx, sep, sep}, "mismatch", "repeated-separator"},
		{"missing dbx", []tcgEvent{sb, pk, kek, db, sep}, "mismatch", "missing-variable=dbx"},
		{"repeated db", []tcgEvent{sb, pk, kek, db, db, dbx, sep}, "mismatch", "repeated-variable=db"},
		{"order", []tcgEvent{sb, kek, pk, db, dbx, sep}, "mismatch", "variable-order"},
		{"unreadable", []tcgEvent{sb, pk, kek, db, dbx, pcr7Event(evVarConfig, []byte("x")), sep}, "mismatch", "unreadable-variable-event"},
		{"authority before separator", []tcgEvent{sb, pk, kek, db, dbx, auth, sep}, "mismatch", "event-order"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "current.log")
			if err := os.WriteFile(path, modelLog(c.events...), 0o644); err != nil {
				t.Fatal(err)
			}
			bl, err := AnalyseBootLog(path)
			if err != nil {
				t.Fatal(err)
			}
			if bl.Model != c.model || bl.Reason != c.reason {
				t.Fatalf("model %q reason %q; want %q %q", bl.Model, bl.Reason, c.model, c.reason)
			}
		})
	}
}

func TestBootLogReasonReachesCollectAndSolve(t *testing.T) {
	vars := fakeBaseVars()
	fakeCollect(t, vars)
	raw := modelLog(varEvent("SecureBoot", []byte{1}), varEvent("PK", vars["PK"]), varEvent("KEK", vars["KEK"]),
		varEvent("db", vars["db"]), varEvent("dbx", vars["dbx"]), varEvent("dbt", vars["db"]),
		pcr7Event(evSeparator, []byte{0, 0, 0, 0}))
	useTbs(t, fakeTbs{log: raw, pcrErr: errTbsUnavailable})
	dir := t.TempDir()
	if _, err := CollectEvidence(dir, "collect", false); err != nil {
		t.Fatal(err)
	}
	bl := readCollectJSON(t, dir).BootLog
	if bl == nil || bl.Model != "mismatch" || bl.Reason != "extra-variable=dbt" || !strings.Contains(bl.Note, "extra-variable=dbt") {
		t.Fatalf("bootLog %+v", bl)
	}
	updates, _, _ := synthUpdates()
	res, err := Solve(SolveOptions{EvidenceDir: dir, ArchiveDir: writeFakeArchive(t, updates), MaxStates: 20000})
	if err != nil {
		t.Fatal(err)
	}
	if !hasWarning(res.Warnings, "outside this solver's model (extra-variable=dbt)") {
		t.Fatalf("warnings %v", res.Warnings)
	}
}
