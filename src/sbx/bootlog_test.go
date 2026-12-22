// SPDX-License-Identifier: MIT
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tcgEvent is one event of a synthetic TCG2 log.
type tcgEvent struct {
	pcr, typ uint32
	digest   [32]byte
	data     []byte
}

// synthTcgLog is a crypto-agile log with one SHA-256 bank: the Spec ID
// header event, then the events given.
func synthTcgLog(events []tcgEvent) []byte {
	spec := []byte("Spec ID Event03\x00")
	spec = binary.LittleEndian.AppendUint32(spec, 0)
	spec = append(spec, 0, 2, 0, 2)
	spec = binary.LittleEndian.AppendUint32(spec, 1)
	spec = binary.LittleEndian.AppendUint16(spec, sha256AlgID)
	spec = binary.LittleEndian.AppendUint16(spec, 32)
	spec = append(spec, 0)
	out := binary.LittleEndian.AppendUint32(nil, 0)
	out = binary.LittleEndian.AppendUint32(out, evNoAction)
	out = append(out, make([]byte, 20)...)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(spec)))
	out = append(out, spec...)
	for _, e := range events {
		out = binary.LittleEndian.AppendUint32(out, e.pcr)
		out = binary.LittleEndian.AppendUint32(out, e.typ)
		out = binary.LittleEndian.AppendUint32(out, 1)
		out = binary.LittleEndian.AppendUint16(out, sha256AlgID)
		out = append(out, e.digest[:]...)
		out = binary.LittleEndian.AppendUint32(out, uint32(len(e.data)))
		out = append(out, e.data...)
	}
	return out
}

// secureBootLog is the PCR 7 part of a Secure Boot boot over vars, with the
// given db records as authorities, and the PCR 7 value it replays to.
func secureBootLog(vars map[string][]byte, authorities ...[]byte) ([]byte, [32]byte) {
	var evs []tcgEvent
	var pcr7 [32]byte
	add := func(typ uint32, data []byte) {
		d := sha256.Sum256(data)
		evs = append(evs, tcgEvent{pcr: 7, typ: typ, digest: d, data: data})
		pcr7 = ExtendPCR(pcr7, d)
	}
	for _, name := range []string{"SecureBoot", "PK", "KEK", "db", "dbx"} {
		value := vars[name]
		if name == "SecureBoot" {
			value = []byte{1}
		}
		guid, _ := VariableGUID(name)
		add(evVarConfig, VariableEventData(guid, name, value))
	}
	add(evSeparator, []byte{0, 0, 0, 0})
	for _, a := range authorities {
		add(evVarAuth, VariableEventData(guidSecurity, "db", a))
	}
	// An event on another PCR is ignored by the model.
	evs = append(evs, tcgEvent{pcr: 4, typ: 0x80000003, digest: sha256.Sum256([]byte("bootmgr")), data: []byte("bootmgr")})
	return synthTcgLog(evs), pcr7
}

// fakeCollect replaces CollectEvidence's firmware access with vars.
func fakeCollect(t *testing.T, vars map[string][]byte) {
	t.Helper()
	oldPriv, oldRead, oldScan, oldSMBIOS := collectEnablePrivilege, collectReadVariable, collectScanBitlocker, smbiosProbe
	collectEnablePrivilege = func(string) error { return nil }
	collectReadVariable = func(name, _ string) ([]byte, uint32, bool, error) {
		switch name {
		case "SecureBoot":
			return []byte{1}, 0x27, true, nil
		case "SetupMode":
			return []byte{0}, 0x27, true, nil
		}
		data, ok := vars[name]
		return append([]byte(nil), data...), 0x27, ok, nil
	}
	collectScanBitlocker = func() *BitlockerReport { return nil }
	smbiosProbe = func() SMBIOSInfo { return SMBIOSInfo{} }
	t.Cleanup(func() {
		collectEnablePrivilege, collectReadVariable, collectScanBitlocker, smbiosProbe = oldPriv, oldRead, oldScan, oldSMBIOS
	})
}

func readCollectJSON(t *testing.T, dir string) *CollectInfo {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(dir, "collect.json"))
	if err != nil {
		t.Fatal(err)
	}
	var info CollectInfo
	if err := json.Unmarshal(body, &info); err != nil {
		t.Fatal(err)
	}
	return &info
}

func TestCollectRecordsBootLogModel(t *testing.T) {
	vars := fakeBaseVars()
	fakeCollect(t, vars)
	auth := mustParse(vars["db"]).Lists[0].Records[1]
	raw, pcr7 := secureBootLog(vars, auth)
	pcr11 := sha256.Sum256([]byte("pcr11"))
	wrong := sha256.Sum256([]byte("other"))
	authDigest := AuthorityDigest(auth)
	dbxDigest := MustEventDigest("dbx", vars["dbx"])

	cases := []struct {
		name      string
		pcrs      map[int][]byte
		wantModel string
	}{
		{"replays to the TPM", map[int][]byte{7: pcr7[:], 11: pcr11[:]}, "match"},
		{"TPM PCR 7 differs", map[int][]byte{7: wrong[:], 11: pcr11[:]}, "mismatch"},
		{"PCRs unreadable", nil, "match"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			useTbs(t, fakeTbs{log: raw, pcrs: c.pcrs})
			dir := t.TempDir()
			if _, err := CollectEvidence(dir, "collect", false); err != nil {
				t.Fatal(err)
			}
			info := readCollectJSON(t, dir)
			bl := info.BootLog
			if bl == nil || !bl.Present || bl.Model != c.wantModel || bl.File != "boot/current.log" {
				t.Fatalf("bootLog %+v", bl)
			}
			if bl.DbxEventDigest != hex.EncodeToString(dbxDigest[:]) {
				t.Fatalf("dbx event digest %s", bl.DbxEventDigest)
			}
			if len(bl.Authorities) != 1 || bl.Authorities[0] != hex.EncodeToString(authDigest[:]) {
				t.Fatalf("authorities %v", bl.Authorities)
			}
			if bl.PCR7Replay != hex.EncodeToString(pcr7[:]) {
				t.Fatalf("replay %s", bl.PCR7Replay)
			}
			if c.pcrs != nil && (bl.PCR7 != hex.EncodeToString(c.pcrs[7]) || bl.PCR11 != hex.EncodeToString(pcr11[:])) {
				t.Fatalf("pcrs %s %s", bl.PCR7, bl.PCR11)
			}
			if c.pcrs == nil && (bl.PCR7 != "" || !hasWarning(info.Warnings, "PCR 7 not read")) {
				t.Fatalf("pcr7 %q warnings %v", bl.PCR7, info.Warnings)
			}
			if saved, err := os.ReadFile(filepath.Join(dir, "boot", "current.log")); err != nil || string(saved) != string(raw) {
				t.Fatalf("boot\\current.log not saved: %v", err)
			}
			// The evidence still loads and carries the bootLog to solve.
			ev, err := LoadEvidence(dir)
			if err != nil || ev.BootLog == nil || ev.BootLog.Model != c.wantModel {
				t.Fatalf("LoadEvidence: %v %+v", err, ev)
			}
		})
	}
}

func TestCollectWithoutTbsStillSucceeds(t *testing.T) {
	vars := fakeBaseVars()
	fakeCollect(t, vars)
	for _, tc := range []struct {
		probe    fakeTbs
		wantWarn string
	}{
		{fakeTbs{logErr: errTbsUnavailable}, ""}, // unavailable TBS is a note, not a warning
		{fakeTbs{log: []byte("not a TCG log")}, "TBS boot log could not be parsed"},
	} {
		useTbs(t, tc.probe)
		dir := t.TempDir()
		if _, err := CollectEvidence(dir, "collect", false); err != nil {
			t.Fatalf("collect failed: %v", err)
		}
		info := readCollectJSON(t, dir)
		if info.BootLog == nil || info.BootLog.Present || info.BootLog.Model != "" {
			t.Fatalf("bootLog %+v", info.BootLog)
		}
		if info.BootLog.Note == "" {
			t.Fatalf("bootLog note is empty: %+v", info.BootLog)
		}
		if tc.wantWarn == "" && hasWarning(info.Warnings, "TBS boot log") {
			t.Fatalf("unavailable TBS should not be a warning: %v", info.Warnings)
		}
		if tc.wantWarn != "" && !hasWarning(info.Warnings, tc.wantWarn) {
			t.Fatalf("missing warning %q: %v", tc.wantWarn, info.Warnings)
		}
		if len(info.Variables) != 4 || info.Variables["dbx"].SHA256 != sha256Hex(vars["dbx"]) {
			t.Fatalf("variables changed: %+v", info.Variables)
		}
		if _, err := LoadEvidence(dir); err != nil {
			t.Fatal(err)
		}
	}
}

func hasWarning(ws []string, part string) bool {
	for _, w := range ws {
		if strings.Contains(w, part) {
			return true
		}
	}
	return false
}
