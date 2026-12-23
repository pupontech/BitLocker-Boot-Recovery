// SPDX-License-Identifier: MIT
package main

// The advisory TPM protector load check. No test talks to a TPM.

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var (
	testPrivate = []byte{0x00, 0x03, 0xA1, 0xA2, 0xA3}
	testPublic  = []byte{0x00, 0x02, 0xB1, 0xB2}
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func tpmResp(tag uint16, rc uint32, body []byte) []byte {
	return tpmCommand(tag, rc, body) // same header shape: tag, size, code
}

func readPublicResp(attributes uint32) []byte {
	body := []byte{0x00, 0x08, 0x00, 0x01, 0x00, 0x0B}
	return tpmResp(tpmStNoSessions, 0, binary.BigEndian.AppendUint32(body, attributes))
}

func loadResp(handle uint32) []byte {
	body := binary.BigEndian.AppendUint32(nil, handle)
	body = binary.BigEndian.AppendUint32(body, 2) // parameterSize
	body = append(body, 0, 0)                     // name
	body = append(body, 0, 0, 1, 0, 0)            // password acknowledgment
	return tpmResp(tpmStSessions, 0, body)
}

// scriptedTpm answers submit calls from a list and records the commands.
type scriptedTpm struct {
	responses [][]byte
	sent      [][]byte
}

func (s *scriptedTpm) submit(cmd []byte) ([]byte, error) {
	s.sent = append(s.sent, append([]byte(nil), cmd...))
	if len(s.sent) > len(s.responses) {
		return nil, errors.New("TBS failed")
	}
	return s.responses[len(s.sent)-1], nil
}

func TestTpmLoadCommandBytes(t *testing.T) {
	tpm := &scriptedTpm{responses: [][]byte{
		readPublicResp(tpmaObjectNoDA), loadResp(0x80000001), tpmResp(tpmStNoSessions, 0, nil),
	}}
	rc, err := tpmLoadSealed(tpm.submit, testPrivate, testPublic)
	if rc != 0 || err != nil {
		t.Fatalf("rc=0x%X err=%v", rc, err)
	}
	want := []string{
		// TPM2_ReadPublic(0x81000001)
		"8001 0000000E 00000173 81000001",
		// TPM2_Load: parent, authorizationSize 9, TPM_RS_PW, empty nonce,
		// attributes 0, empty password, inPrivate, inPublic
		"8002 00000024 00000157 81000001 00000009 40000009 0000 00 0000 0003A1A2A3 0002B1B2",
		// TPM2_FlushContext(0x80000001)
		"8001 0000000E 00000165 80000001",
	}
	if len(tpm.sent) != len(want) {
		t.Fatalf("sent %d commands: %x", len(tpm.sent), tpm.sent)
	}
	for i := range want {
		if !bytes.Equal(tpm.sent[i], unhex(t, want[i])) {
			t.Fatalf("command %d: %x, want %s", i, tpm.sent[i], want[i])
		}
	}
}

func TestTpmLoadSequence(t *testing.T) {
	ok := readPublicResp(tpmaObjectNoDA)
	cases := []struct {
		name      string
		responses [][]byte
		result    string
		sent      int
	}{
		{"loads", [][]byte{ok, loadResp(0x80000000), tpmResp(tpmStNoSessions, 0, nil)}, tpmLoadLoads, 3},
		{"flush fails", [][]byte{ok, loadResp(0x80000000)}, tpmLoadLoads, 3},
		{"integrity", [][]byte{ok, tpmResp(tpmStNoSessions, 0x1DF, nil)}, tpmLoadRejected, 2},
		{"no parent", [][]byte{tpmResp(tpmStNoSessions, 0x18B, nil)}, tpmLoadNoSRK, 1},
		{"parent has DA protection", [][]byte{readPublicResp(0)}, tpmLoadUnknown, 1},
		{"TBS error", nil, tpmLoadUnknown, 1},
		{"short ReadPublic", [][]byte{tpmResp(tpmStNoSessions, 0, []byte{0, 1})}, tpmLoadUnknown, 1},
		{"short load response", [][]byte{ok, tpmResp(tpmStSessions, 0, nil)}, tpmLoadUnknown, 2},
		{"not a transient handle", [][]byte{ok, loadResp(tpmSrkHandle)}, tpmLoadUnknown, 2},
		{"bad size field", [][]byte{ok, {0x80, 0x02, 0, 0, 0, 99, 0, 0, 0, 0}}, tpmLoadUnknown, 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tpm := &scriptedTpm{responses: c.responses}
			got := classifyTpmLoad(tpmLoadSealed(tpm.submit, testPrivate, testPublic))
			if got.Result != c.result || len(tpm.sent) != c.sent {
				t.Fatalf("result %+v after %d commands; want %s after %d", got, len(tpm.sent), c.result, c.sent)
			}
		})
	}
	for _, bad := range [][]byte{nil, {0, 0}, {0, 5, 1}} {
		tpm := &scriptedTpm{}
		if _, err := tpmLoadSealed(tpm.submit, bad, testPublic); err == nil || len(tpm.sent) != 0 {
			t.Fatalf("bad blob %x: err=%v sent=%d", bad, err, len(tpm.sent))
		}
	}
}

func TestClassifyTpmLoad(t *testing.T) {
	cases := map[uint32]string{
		0:          tpmLoadLoads,
		0x1DF:      tpmLoadRejected, // TPM_RC_INTEGRITY, parameter 1
		0x2DF:      tpmLoadUnknown,  // parameter 2
		0x09F:      tpmLoadUnknown,  // no parameter number
		0x99F:      tpmLoadUnknown,  // session 1
		0x18B:      tpmLoadNoSRK,    // TPM_RC_HANDLE, handle 1
		0x1CB:      tpmLoadUnknown,  // parameter 1
		0x98B:      tpmLoadUnknown,  // session 1
		0x9A2:      tpmLoadUnknown,  // TPM_RC_BAD_AUTH
		0x921:      tpmLoadUnknown,  // format zero warning (lockout)
		0x101:      tpmLoadUnknown,  // TPM_RC_FAILURE
		0x802801DF: tpmLoadUnknown,  // another layer's code
	}
	for rc, want := range cases {
		if got := classifyTpmLoad(rc, nil); got.Result != want {
			t.Errorf("0x%X: %+v, want %s", rc, got, want)
		}
	}
	if got := classifyTpmLoad(0, errTbsUnavailable); got.Result != tpmLoadUnknown || got.Code != "" {
		t.Errorf("TBS unavailable: %+v", got)
	}
}

func TestParseTpmEncodedKeepsBlobs(t *testing.T) {
	_, pol, _ := synthUpdates()
	payload := buildTpmPayload(pol.AuthPolicy, pol.PCRDigest, pol.PCRBitmap)
	parsed, err := ParseTpmEncoded(payload)
	if err != nil {
		t.Fatal(err)
	}
	if !sizedBuffer(parsed.Private) || !sizedBuffer(parsed.Public) || !bytes.HasPrefix(payload, append(append([]byte(nil), parsed.Private...), parsed.Public...)) {
		t.Fatalf("private %x public %x", parsed.Private, parsed.Public)
	}
}

// loadCheckEvidence collects with one TPM protector and the given TPM answer.
func loadCheckEvidence(t *testing.T, tbs fakeTbs) (string, *SealedPolicy) {
	t.Helper()
	_, pol, _ := synthUpdates()
	fakeCollect(t, fakeBaseVars())
	collectScanBitlocker = func() *BitlockerReport {
		proto := Protector{Type: 0x0100, TypeName: "TPM", HasTPM: true}
		parseTpmPayload(append(make([]byte, 4), buildTpmPayload(pol.AuthPolicy, pol.PCRDigest, pol.PCRBitmap)...), &proto)
		return &BitlockerReport{Schema: 1, Tool: "test", Volumes: []Volume{{Partition: 3, Protectors: []Protector{proto}}}}
	}
	useTbs(t, tbs)
	dir := t.TempDir()
	if _, err := CollectEvidence(dir, "collect", false); err != nil {
		t.Fatal(err)
	}
	return dir, pol
}

func TestCollectAndSolveTpmLoad(t *testing.T) {
	none := errTbsUnavailable
	cases := []struct {
		name   string
		tbs    fakeTbs
		result string
		warn   bool
	}{
		{"loads", fakeTbs{logErr: none}, tpmLoadLoads, false},
		{"integrity", fakeTbs{logErr: none, loadRC: 0x1DF}, tpmLoadRejected, true},
		{"handle", fakeTbs{logErr: none, loadRC: 0x18B}, tpmLoadNoSRK, true},
		{"TBS error", fakeTbs{logErr: none, loadErr: none}, tpmLoadUnknown, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir, _ := loadCheckEvidence(t, c.tbs)
			if got := readCollectJSON(t, dir).Bitlocker.TPMLoad; got != c.result+"=1" {
				t.Fatalf("summary %q", got)
			}
			body, err := os.ReadFile(filepath.Join(dir, "bitlocker.json"))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(body), `"result": "`+c.result+`"`) || strings.Contains(string(body), `"private"`) {
				t.Fatalf("bitlocker.json:\n%s", body)
			}
			logText, _ := os.ReadFile(filepath.Join(dir, "collect.log"))
			if !strings.Contains(string(logText), "tpmLoad summary (advisory, untested on physical TPMs): "+c.result+"=1") {
				t.Fatalf("collect.log:\n%s", logText)
			}
			updates, _, _ := synthUpdates()
			arch := writeFakeArchive(t, updates)
			res, err := Solve(SolveOptions{EvidenceDir: dir, ArchiveDir: arch, MaxStates: 20000})
			if err != nil {
				t.Fatal(err)
			}
			// The result is the normal one either way.
			if res.Status != "exact" {
				t.Fatalf("status %s (%s)", res.Status, res.Message)
			}
			first := len(res.Warnings) > 0 && res.Warnings[0] == tpmNotRecognisedWarning
			if first != c.warn || strings.HasPrefix(res.Message, tpmNotRecognisedWarning) != c.warn {
				t.Fatalf("warn=%v message %q warnings %v", c.warn, res.Message, res.Warnings)
			}
			// apply only logs it.
			plan := kitFor(t, res, dir, arch)
			if plan.TPMLoad != c.result+"=1" {
				t.Fatalf("plan tpmLoad %q", plan.TPMLoad)
			}
		})
	}
}

func TestApplyOnlyLogsTpmLoad(t *testing.T) {
	fx := newApplyFixture(t)
	fx.plan.TPMLoad = "rejected=1"
	if err := WriteJSON(filepath.Join(fx.kitDir, "plan.json"), fx.plan); err != nil {
		t.Fatal(err)
	}
	code, msg := applyKit(newFakeStore(fx.vars), fx.kitDir, false)
	wantResult(t, code, msg, 0, "SUCCESS")
	logText, _ := os.ReadFile(filepath.Join(fx.kitDir, "apply.log"))
	if !strings.Contains(string(logText), "advisory, not acted on): rejected=1") {
		t.Fatalf("apply.log:\n%s", logText)
	}
}

func TestTpmDoesNotRecogniseNeedsEveryProtector(t *testing.T) {
	report := func(results ...string) *BitlockerReport {
		v := Volume{}
		for _, r := range results {
			v.Protectors = append(v.Protectors, Protector{TPMLoad: &TpmLoad{Result: r}})
		}
		return &BitlockerReport{Volumes: []Volume{v}}
	}
	if !tpmDoesNotRecognise(report(tpmLoadRejected, tpmLoadNoSRK)) {
		t.Fatal("all rejected was not reported")
	}
	for _, r := range [][]string{{}, {tpmLoadRejected, tpmLoadLoads}, {tpmLoadRejected, tpmLoadUnknown}} {
		if tpmDoesNotRecognise(report(r...)) {
			t.Fatalf("%v reported", r)
		}
	}
}

func FuzzTpmLoadResponses(f *testing.F) {
	f.Add(readPublicResp(tpmaObjectNoDA), loadResp(0x80000001))
	f.Add(tpmResp(tpmStNoSessions, 0x18B, nil), []byte{})
	f.Add([]byte{0x80, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0}, []byte("x"))
	f.Fuzz(func(t *testing.T, a, b []byte) {
		tpm := &scriptedTpm{responses: [][]byte{a, b}}
		classifyTpmLoad(tpmLoadSealed(tpm.submit, testPrivate, testPublic))
		if len(tpm.sent) == 3 && tpm.sent[2][10] != tpmHtTransient {
			t.Fatalf("flushed %x", tpm.sent[2])
		}
	})
}
