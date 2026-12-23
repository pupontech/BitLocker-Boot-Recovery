// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The test binary never talks to this machine's real TPM: every test sees an
// unavailable TBS unless it installs its own fake.
func init() {
	tbsProbe = fakeTbs{logErr: errTbsUnavailable, pcrErr: errTbsUnavailable, loadErr: errTbsUnavailable}
}

// fakeTbs is a scripted TbsProbe.
type fakeTbs struct {
	log     []byte
	logErr  error
	pcrs    map[int][]byte
	pcrErr  error
	loadRC  uint32 // TPM response code of LoadSealed
	loadErr error
}

func (f fakeTbs) CurrentBootLog() ([]byte, error) {
	if f.logErr != nil {
		return nil, f.logErr
	}
	return append([]byte(nil), f.log...), nil
}

func (f fakeTbs) ReadPCR(index int) ([]byte, error) {
	if f.pcrErr != nil {
		return nil, f.pcrErr
	}
	v, ok := f.pcrs[index]
	if !ok {
		return nil, errors.New("TPM 2.0 command failed: no such PCR in the fake")
	}
	return append([]byte(nil), v...), nil
}

func (f fakeTbs) LoadSealed(private, public []byte) (uint32, error) {
	return f.loadRC, f.loadErr
}

func useTbs(t *testing.T, p TbsProbe) {
	t.Helper()
	old := tbsProbe
	tbsProbe = p
	t.Cleanup(func() { tbsProbe = old })
}

// pcrReadResponse is a TPM2_PCR_Read response with one SHA-256 selection.
func pcrReadResponse(rc uint32, index int, digest []byte) []byte {
	body := binary.BigEndian.AppendUint32(nil, 7) // pcrUpdateCounter
	body = binary.BigEndian.AppendUint32(body, 1)
	body = binary.BigEndian.AppendUint16(body, tpmAlgSHA256)
	sel := []byte{0, 0, 0}
	sel[index/8] = 1 << uint(index%8)
	body = append(body, 3)
	body = append(body, sel...)
	body = binary.BigEndian.AppendUint32(body, 1)
	body = binary.BigEndian.AppendUint16(body, uint16(len(digest)))
	body = append(body, digest...)
	out := binary.BigEndian.AppendUint16(nil, tpmStNoSessions)
	out = binary.BigEndian.AppendUint32(out, uint32(10+len(body)))
	out = binary.BigEndian.AppendUint32(out, rc)
	return append(out, body...)
}

func TestPCRReadCommandAndResponse(t *testing.T) {
	cmd, err := buildPCRReadCommand(7)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := hex.DecodeString("8001000000140000017E00000001000B03800000")
	if !bytes.Equal(cmd, want) {
		t.Fatalf("command %x, want %x", cmd, want)
	}
	if cmd11, _ := buildPCRReadCommand(11); cmd11[len(cmd11)-2] != 0x08 {
		t.Fatalf("PCR 11 select bytes wrong: %x", cmd11)
	}
	if _, err := buildPCRReadCommand(24); err == nil {
		t.Fatal("PCR 24 accepted")
	}
	d := sha256.Sum256([]byte("pcr7"))
	got, err := parsePCRReadResponse(pcrReadResponse(0, 7, d[:]), 7)
	if err != nil || !bytes.Equal(got, d[:]) {
		t.Fatalf("parse: %x %v", got, err)
	}
	if _, err := parsePCRReadResponse(pcrReadResponse(0x18B, 7, d[:]), 7); err == nil || !strings.Contains(err.Error(), "0x18B") {
		t.Fatalf("error response: %v", err)
	}
	if _, err := parsePCRReadResponse(pcrReadResponse(0, 11, d[:]), 7); err == nil {
		t.Fatal("a response for PCR 11 was accepted as PCR 7")
	}
	full := pcrReadResponse(0, 7, d[:])
	for n := 0; n < len(full); n++ {
		if _, err := parsePCRReadResponse(full[:n], 7); err == nil {
			t.Fatalf("truncated response (%d of %d bytes) accepted", n, len(full))
		}
	}
	if _, err := parsePCRReadResponse(pcrReadResponse(0, 7, d[:20]), 7); err == nil {
		t.Fatal("20-byte digest accepted")
	}
}

func TestWithAuthorityChain(t *testing.T) {
	db := mustParse(tierVars()["db"])
	tree := AuthorityTree(db, 1)
	a, b := sha256.Sum256([]byte("a")), sha256.Sum256([]byte("b"))
	got := withAuthorityChain(tree, [][32]byte{a, b})
	if len(got) != len(tree)+2 || got[len(tree)].parent != 0 || got[len(tree)+1].parent != int32(len(tree)) {
		t.Fatalf("chain not appended from the root: %+v", got[len(tree):])
	}
	labels := authorityLabels(got, len(got)-1)
	if len(labels) != 2 || labels[0] != hex.EncodeToString(a[:4]) || labels[1] != hex.EncodeToString(b[:4]) {
		t.Fatalf("labels %v", labels)
	}
	if len(withAuthorityChain(tree, nil)) != len(tree) {
		t.Fatal("empty chain changed the tree")
	}
}

// addBootLog stores a bootLog object in an evidence folder's collect.json.
func addBootLog(t *testing.T, evDir string, bl *BootLogInfo) {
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
	info.BootLog = bl
	out, _ := json.MarshalIndent(&info, "", "  ")
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSolveWarnsOnModelMismatch(t *testing.T) {
	updates, pol, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	const want = "does not replay to the TPM's PCR 7"
	for _, model := range []string{"mismatch", "match"} {
		evDir := writeEvidence(t, fakeBaseVars(), policyBlob(tpmVolume(0, 3, nil, pol)), "01")
		addBootLog(t, evDir, &BootLogInfo{Present: true, Model: model})
		res, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, MaxStates: 20000})
		if err != nil {
			t.Fatal(err)
		}
		warned := false
		for _, w := range res.Warnings {
			warned = warned || strings.Contains(w, want)
		}
		if warned != (model == "mismatch") {
			t.Fatalf("model %s: warned=%v; warnings %v", model, warned, res.Warnings)
		}
		if res.Status != "exact" {
			t.Fatalf("model %s: the warning changed the result: %s (%s)", model, res.Status, res.Message)
		}
	}
}

// TestLoggedAuthorityHintMatches seals a two-authority boot whose second
// authority is not a db entry (WinRE from other media). MaxAuthorities 1 and
// the db cannot produce it; the logged sequence does.
func TestLoggedAuthorityHintMatches(t *testing.T) {
	updates, _, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := tierVars()
	recs := dbRecords(vars)
	target := applySynth(t, vars["dbx"], updates["dbx"][3], updates["dbx"][2], updates["dbx"][0])
	first := AuthorityDigest(recs[2])
	foreign := sha256.Sum256([]byte("an authority from USB media"))

	afterDB := PrefixAfterDB([]byte{1}, vars["PK"], vars["KEK"], vars["db"])
	pcr7 := ExtendAll(AfterDBXAndSeparator(afterDB, target), first, foreign)
	pol := &SealedPolicy{PCRBitmap: []byte{0x80, 0x08}}
	buf := make([]byte, 64)
	copy(buf[:32], pcr7[:])
	sum := sha256.Sum256(buf)
	pol.PCRDigest = sum[:]
	pol.AuthPolicy = pol.ExpectedPolicy()

	opts := func(evDir string) SolveOptions {
		return SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, MaxStates: 20000, MaxAuthorities: 1, NoAutoHypotheses: true}
	}
	plain := writeEvidence(t, vars, policyBlob(tpmVolume(0, 3, nil, pol)), "01")
	res, err := Solve(opts(plain))
	if err != nil {
		t.Fatal(err)
	}
	if res.Status == "exact" {
		t.Fatalf("found without the hint: %+v", res.Matches[0])
	}

	hinted := writeEvidence(t, vars, policyBlob(tpmVolume(0, 3, nil, pol)), "01")
	addBootLog(t, hinted, &BootLogInfo{Present: true, Model: "match", Authorities: []string{hex.EncodeToString(first[:]), hex.EncodeToString(foreign[:])}})
	for _, noTiers := range []bool{false, true} {
		res := solveTiers(t, opts(hinted), noTiers)
		if res.Status != "exact" {
			t.Fatalf("noTiers=%v: status %s (%s)", noTiers, res.Status, res.Message)
		}
		m := res.Matches[0]
		if m.ComputedPCR7 != hex.EncodeToString(pcr7[:]) || strings.Join(m.Authorities, ",") != hex.EncodeToString(first[:4])+","+hex.EncodeToString(foreign[:4]) {
			t.Fatalf("noTiers=%v: match %+v", noTiers, m)
		}
	}

	// A hint that does not fit never removes an answer: the plain synthetic
	// case still solves with a wrong logged sequence.
	upd, pol1, _ := synthUpdates()
	arch1 := writeFakeArchive(t, upd)
	ev1 := writeEvidence(t, fakeBaseVars(), policyBlob(tpmVolume(0, 3, nil, pol1)), "01")
	addBootLog(t, ev1, &BootLogInfo{Present: true, Model: "match", Authorities: []string{hex.EncodeToString(foreign[:])}})
	res1, err := Solve(SolveOptions{EvidenceDir: ev1, ArchiveDir: arch1, MaxStates: 20000})
	if err != nil || res1.Status != "exact" || len(res1.Matches[0].Authorities) != 1 {
		t.Fatalf("wrong hint changed the answer: %v %+v", err, res1)
	}
}

func TestVerifyReportsPcr7Match(t *testing.T) {
	updates, pol, pcr7 := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	evDir := writeEvidence(t, vars, policyBlob(tpmVolume(0, 3, nil, pol)), "01")
	res, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, MaxStates: 20000})
	if err != nil || res.Status != "exact" {
		t.Fatalf("solve: %v %+v", err, res)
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
	if plan.ComputedPCR7 != hex.EncodeToString(pcr7[:]) {
		t.Fatalf("plan computedPcr7 %q", plan.ComputedPCR7)
	}
	s := newFakeStore(vars)
	if code, msg := applyKit(s, kitDir, false); code != 0 {
		t.Fatalf("apply: %d %s", code, msg)
	}
	other := sha256.Sum256([]byte("usb boot"))
	// The plan's authority is db entry 2; entry 1 stands for another loader.
	recs := mustParse(vars["db"]).Lists[0].Records
	sealedLog, _ := secureBootLog(vars, recs[1])
	otherLog, _ := secureBootLog(vars, recs[0])
	const authorityNote = "a different boot authority"
	otherDigest, sealedDigest := AuthorityDigest(recs[0]), AuthorityDigest(recs[1])
	for _, c := range []struct {
		name string
		tbs  fakeTbs
		want bool
	}{
		{"other authority", fakeTbs{pcrs: map[int][]byte{7: other[:]}, log: otherLog}, true},
		{"same authority", fakeTbs{pcrs: map[int][]byte{7: other[:]}, log: sealedLog}, false},
		{"no log", fakeTbs{pcrs: map[int][]byte{7: other[:]}, logErr: errTbsUnavailable}, false},
		{"unparsable log", fakeTbs{pcrs: map[int][]byte{7: other[:]}, log: []byte("junk")}, false},
		{"PCR 7 equal", fakeTbs{pcrs: map[int][]byte{7: pcr7[:]}, log: otherLog}, false},
	} {
		t.Run("authority "+c.name, func(t *testing.T) {
			useTbs(t, c.tbs)
			code, msg := verifyKit(s, kitDir)
			wantResult(t, code, msg, 0, "VERIFIED: ")
			if strings.Contains(msg, authorityNote) != c.want {
				t.Fatalf("authority note wanted=%v: %q", c.want, msg)
			}
			if c.want {
				for _, part := range []string{"this boot: " + hex.EncodeToString(otherDigest[:4]), "sealed: " + hex.EncodeToString(sealedDigest[:4]), `"Windows Boot Manager"`, `\EFI\Boot\bootx64.efi`} {
					if !strings.Contains(msg, part) {
						t.Fatalf("message %q lacks %q", msg, part)
					}
				}
			}
		})
	}
	cases := []struct {
		name string
		tbs  fakeTbs
		want string
	}{
		{"equal", fakeTbs{pcrs: map[int][]byte{7: pcr7[:]}}, "PCR 7 equals the prediction"},
		{"different", fakeTbs{pcrs: map[int][]byte{7: other[:]}}, "PCR 7 differs from the prediction"},
		{"unreadable", fakeTbs{pcrErr: errTbsUnavailable}, "PCR 7 could not be read: TBS is not available"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			useTbs(t, c.tbs)
			code, msg := verifyKit(s, kitDir)
			wantResult(t, code, msg, 0, "VERIFIED: ")
			if !strings.Contains(msg, c.want) {
				t.Fatalf("message %q lacks %q", msg, c.want)
			}
		})
	}
}

func TestLoadReferenceVarsRejectsTamperedExport(t *testing.T) {
	vars := fakeBaseVars()
	cases := []struct {
		name string
		edit func(dir string)
		want string
	}{
		{"intact", func(string) {}, ""},
		{"wrong size", func(dir string) {
			_ = os.WriteFile(filepath.Join(dir, "export", "dbx"), append(append([]byte(nil), vars["dbx"]...), 0), 0o644)
		}, `export\dbx does not match collect.json`},
		{"same size, other bytes", func(dir string) {
			b := append([]byte(nil), vars["dbx"]...)
			b[len(b)-1] ^= 0xFF
			_ = os.WriteFile(filepath.Join(dir, "export", "dbx"), b, 0o644)
		}, "SHA-256"},
		{"missing", func(dir string) { _ = os.Remove(filepath.Join(dir, "export", "db")) }, `export\db does not match collect.json (the file is missing)`},
		{"no collect.json", func(dir string) {
			_ = os.Remove(filepath.Join(dir, "collect.json"))
			_ = os.WriteFile(filepath.Join(dir, "export", "dbx"), []byte("loose snapshot bytes"), 0o644)
		}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := writeEvidence(t, vars, nil, "01")
			c.edit(dir)
			got, err := LoadReferenceVars(dir)
			if c.want == "" {
				if err != nil || len(got) != 4 {
					t.Fatalf("got %d vars, %v", len(got), err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "copy it again") {
				t.Fatalf("error %v; want %q", err, c.want)
			}
		})
	}
}
