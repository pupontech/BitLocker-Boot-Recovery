// SPDX-License-Identifier: MIT
package main

// Regression tests added after the independent code audit (2026-12-22).

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func derWrap(tag byte, body []byte) []byte {
	n := len(body)
	var lenBytes []byte
	if n < 128 {
		lenBytes = []byte{byte(n)}
	} else {
		var tmp []byte
		for x := n; x > 0; x >>= 8 {
			tmp = append([]byte{byte(x & 0xff)}, tmp...)
		}
		lenBytes = append([]byte{0x80 | byte(len(tmp))}, tmp...)
	}
	return append(append([]byte{tag}, lenBytes...), body...)
}

func mustDER(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// testPKI holds a CA certificate and a leaf certificate issued by it, used to
// give synthetic updates a real signer issuer that the anchor parser can read.
type testPKI struct {
	ca   *x509.Certificate
	leaf *x509.Certificate
}

func newTestPKI(t *testing.T, caCN, leafCN string) testPKI {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: caCN},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: leafCN},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return testPKI{ca: ca, leaf: leaf}
}

// minimalSignedData builds a structurally valid PKCS#7 SignedData blob that
// carries the leaf certificate and an IssuerAndSerialNumber signer identifier.
// It is not cryptographically signed; the anchor parser only identifies the
// signer certificate.
func (p testPKI) minimalSignedData(t *testing.T) []byte {
	t.Helper()
	algID := mustDER(t, struct {
		Alg   asn1.ObjectIdentifier
		Param asn1.RawValue
	}{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, asn1.NullRawValue})
	digestAlgs := derWrap(0x31, algID)
	encap := derWrap(0x30, mustDER(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}))
	certs := derWrap(0xa0, p.leaf.Raw)
	issuerSerial := derWrap(0x30, append(append([]byte{}, p.leaf.RawIssuer...), mustDER(t, p.leaf.SerialNumber)...))
	sig := derWrap(0x04, []byte{0})
	signerInfo := derWrap(0x30, bytes.Join([][]byte{mustDER(t, 1), issuerSerial, algID, algID, sig}, nil))
	signerInfos := derWrap(0x31, signerInfo)
	return derWrap(0x30, bytes.Join([][]byte{mustDER(t, 1), digestAlgs, encap, certs, signerInfos}, nil))
}

func fakeUpdateWithSignature(payload, sig []byte) []byte {
	stamp := make([]byte, 16)
	stamp[0] = 0xE8
	stamp[2], stamp[3] = 5, 6
	out := make([]byte, 0, 40+len(sig)+len(payload))
	out = append(out, stamp...)
	tmp := make([]byte, 4)
	l := uint32(24 + len(sig))
	tmp[0], tmp[1], tmp[2], tmp[3] = byte(l), byte(l>>8), byte(l>>16), byte(l>>24)
	out = append(out, tmp...)
	out = append(out, 0x00, 0x02, 0xF1, 0x0E) // revision 0x200, cert type 0xEF1
	out = append(out, guidPkcs7[:]...)
	out = append(out, sig...)
	out = append(out, payload...)
	return out
}

func kekWithCert(t *testing.T, ca *x509.Certificate) []byte {
	t.Helper()
	rec := make([]byte, 0, 16+len(ca.Raw))
	rec = append(rec, make([]byte, 16)...)
	rec = append(rec, ca.Raw...)
	l := List{Kind: guidX509, Width: len(rec), Records: [][]byte{rec}}
	return l.Encode(nil)
}

// C2: two signed variants share a payload; only the one whose signer chains to
// a KEK certificate this PC has is kept.
func TestFilterForKEKKeepsCompatibleVariant(t *testing.T) {
	payload := shaList(fakeRecord(0x60, 1))
	pki11 := newTestPKI(t, "Test KEK CA 2011", "Test Signer 2011")
	pki23 := newTestPKI(t, "Test KEK 2K CA 2023", "Test Signer 2023")
	sig11 := pki11.minimalSignedData(t)
	sig23 := pki23.minimalSignedData(t)
	if issuer, err := ParseSignerIssuer(sig11); err != nil || issuer != "Test KEK CA 2011" {
		t.Fatalf("signer 2011 parse: %q %v", issuer, err)
	}
	if issuer, err := ParseSignerIssuer(sig23); err != nil || issuer != "Test KEK 2K CA 2023" {
		t.Fatalf("signer 2023 parse: %q %v", issuer, err)
	}
	dir := t.TempDir()
	sub := filepath.Join(dir, "dbx")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "variant-2011.bin"), fakeUpdateWithSignature(payload, sig11), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "variant-2023.bin"), fakeUpdateWithSignature(payload, sig23), 0o644); err != nil {
		t.Fatal(err)
	}
	arch, err := LoadArchive(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(arch.ByVar["dbx"]) != 2 {
		t.Fatalf("both signed variants should load, got %d (warnings: %v)", len(arch.ByVar["dbx"]), arch.Warnings)
	}
	kek := kekWithCert(t, pki11.ca)
	filtered, warnings := arch.FilterForKEK(kek)
	if len(filtered.ByVar["dbx"]) != 1 || filtered.ByVar["dbx"][0].Base != "variant-2011.bin" {
		t.Fatalf("expected the 2011-signed variant to be kept, got %+v", filtered.ByVar["dbx"])
	}
	if len(warnings) != 0 {
		t.Fatalf("a payload with a usable variant should not warn, got %v", warnings)
	}
	// A KEK database with neither signer CA: the payload is dropped with a warning.
	otherPKI := newTestPKI(t, "Test Other CA", "Other Signer")
	otherKek := kekWithCert(t, otherPKI.ca)
	filteredNone, warningsNone := arch.FilterForKEK(otherKek)
	if len(filteredNone.ByVar["dbx"]) != 0 {
		t.Fatalf("no variant should be usable with an unrelated KEK")
	}
	if len(warningsNone) != 1 || !strings.Contains(warningsNone[0], "not in this PC's KEK database") {
		t.Fatalf("expected one warning about the dropped payload, got %v", warningsNone)
	}
	// With a KEK that has the 2023 certificate as well, both variants remain.
	rec23 := make([]byte, 0, 16+len(pki23.ca.Raw))
	rec23 = append(rec23, make([]byte, 16)...)
	rec23 = append(rec23, pki23.ca.Raw...)
	both := append(append([]byte{}, kek...), (List{Kind: guidX509, Width: len(rec23), Records: [][]byte{rec23}}).Encode(nil)...)
	filtered2, warnings2 := arch.FilterForKEK(both)
	if len(filtered2.ByVar["dbx"]) != 2 || len(warnings2) != 0 {
		t.Fatalf("with both KEK certificates both variants should remain, got %d warnings %v", len(filtered2.ByVar["dbx"]), warnings2)
	}
}

// Real archive check (skipped when the gitignored archive is absent): the CMS
// parser must identify the KEK anchor of the real Microsoft-signed files.
func TestAnchorParsingRealArchive(t *testing.T) {
	dir := "../../archive/dbx"
	if _, err := os.Stat(filepath.Join(dir, "fwupd-DBXUpdate-20260707.x64.bin")); err != nil {
		t.Skip("local update archive not built")
	}
	arch, err := LoadArchive("../../archive")
	if err != nil {
		t.Fatal(err)
	}
	anchors := map[string]string{}
	for _, u := range arch.ByVar["dbx"] {
		anchors[u.Base] = u.Anchor
	}
	if anchors["fwupd-DBXUpdate-20260707.x64.bin"] != "Microsoft Corporation KEK 2K CA 2023" {
		t.Fatalf("2026-07-07 anchor = %q", anchors["fwupd-DBXUpdate-20260707.x64.bin"])
	}
	if anchors["fwupd-DBXUpdate-20220812.x64.bin"] != "Microsoft Corporation KEK CA 2011" {
		t.Fatalf("2022-08-12 anchor = %q", anchors["fwupd-DBXUpdate-20220812.x64.bin"])
	}
	// The win- files depend on what this PC's Windows Update folder carried;
	// check them only when present.
	if _, ok := anchors["win-dbxupdate2024legacy-b81fdbf0.bin"]; ok {
		if anchors["win-dbxupdate2024legacy-b81fdbf0.bin"] != "Microsoft Corporation KEK CA 2011" {
			t.Fatalf("legacy variant anchor = %q", anchors["win-dbxupdate2024legacy-b81fdbf0.bin"])
		}
		if anchors["win-dbxupdate2024-1138feb9.bin"] != "Microsoft Corporation KEK 2K CA 2023" {
			t.Fatalf("2023 variant anchor = %q", anchors["win-dbxupdate2024-1138feb9.bin"])
		}
		var p2011, p2023 string
		for _, u := range arch.ByVar["dbx"] {
			switch u.Base {
			case "win-dbxupdate2024-1138feb9.bin":
				p2023 = u.PayloadSHA256
			case "win-dbxupdate2024legacy-b81fdbf0.bin":
				p2011 = u.PayloadSHA256
			}
		}
		if p2011 == "" || p2023 == "" || p2011 != p2023 {
			t.Fatalf("both 2024 variants should load with the same payload (2011=%q 2023=%q)", p2011, p2023)
		}
	}
}

// I2: a snapshot whose rebuilt state contradicts the sealed digest must not
// produce a kit; the sealed digest search still runs and gives the exact answer.
func TestStaleSnapshotFallsThroughToSealedDigest(t *testing.T) {
	updates, pol, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	// Stale snapshot: a reachable state that is NOT the sealed one (only uA applied).
	stale := vars["dbx"]
	{
		present := PresentKeys(mustParse(stale))
		stale, _, _, _ = SimulateAppend(stale, mustParse(updates["dbx"][3]), present)
	}
	bl := &BitlockerReport{Schema: 1, Tool: "test", Volumes: []Volume{{Disk: 0, Partition: 3, Protectors: []Protector{{Type: 0x0100, TypeName: "TPM", HasTPM: true, Policy: &PolicyJSON{
		AuthPolicy: hexOf(pol.AuthPolicy), PCRDigest: hexOf(pol.PCRDigest), PCRBitmap: hexOf(pol.PCRBitmap), PCRs: []int{7, 11}, PolicyShapeOK: true,
	}}}}}}
	evDir := writeEvidence(t, vars, bl, "01")
	refDir := writeEvidence(t, map[string][]byte{"PK": vars["PK"], "KEK": vars["KEK"], "db": vars["db"], "dbx": stale}, nil, "01")
	res, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, ReferenceDir: refDir, MaxStates: 20000})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "exact" || len(res.Matches) != 1 {
		t.Fatalf("stale snapshot + valid sealed digest should give exact, got %s (%s)", res.Status, res.Message)
	}
	m := res.Matches[0]
	hasFull, hasRef := false, false
	for _, e := range m.Evidence {
		if e == "fullDigest" {
			hasFull = true
		}
		if e == "reference" {
			hasRef = true
		}
	}
	if !hasFull || hasRef {
		t.Fatalf("expected a fullDigest match from the sealed search, evidence=%v", m.Evidence)
	}
	if res.Matches[0].Variables["dbx"].EndSize == len(stale) {
		t.Fatalf("the stale snapshot state was returned")
	}
	foundWarn := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "snapshot") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("expected a warning about the stale snapshot, got %v", res.Warnings)
	}
}

// I3: a snapshot from another machine (different PK) is ignored.
func TestSnapshotPKMismatchIgnored(t *testing.T) {
	updates, _, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	evDir := writeEvidence(t, vars, nil, "01")
	// Snapshot with a different PK and a different dbx target.
	otherPK := shaList(fakeRecord(0x99, 1))
	target := vars["dbx"]
	{
		present := PresentKeys(mustParse(target))
		target, _, _, _ = SimulateAppend(target, mustParse(updates["dbx"][3]), present)
	}
	refDir := writeEvidence(t, map[string][]byte{"PK": otherPK, "KEK": vars["KEK"], "db": vars["db"], "dbx": target}, nil, "01")
	res, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, ReferenceDir: refDir, Expected: map[string]string{"dbx": eventHex("dbx", vars["dbx"])[:4] + "..." + eventHex("dbx", vars["dbx"])[len(eventHex("dbx", vars["dbx"]))-4:]}, MaxStates: 20000})
	if err != nil {
		t.Fatal(err)
	}
	// The snapshot must not be used: the only other target is the start state itself.
	if res.Status == "exact" {
		t.Fatalf("a snapshot from another PK must not give exact: %s", res.Message)
	}
	for _, m := range res.Matches {
		for _, e := range m.Evidence {
			if e == "reference" {
				t.Fatalf("reference evidence used despite PK mismatch")
			}
		}
	}
	found := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "PK differs") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a PK mismatch warning, got %v", res.Warnings)
	}
}

// M7: snapshot identical to the collected state and nothing else.
func TestIdenticalSnapshotMessage(t *testing.T) {
	updates, _, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	evDir := writeEvidence(t, vars, nil, "01")
	refDir := writeEvidence(t, map[string][]byte{"PK": vars["PK"], "KEK": vars["KEK"], "db": vars["db"], "dbx": vars["dbx"]}, nil, "01")
	res, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, ReferenceDir: refDir, MaxStates: 5000})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "no_match" || !strings.Contains(res.Message, "already equal the snapshot") {
		t.Fatalf("expected the already-equal message, got %s: %s", res.Status, res.Message)
	}
}

// M1: an expected KEK hash with no KEK files in the archive does not abort the
// solve; when the KEK already matches, the result says so.
func TestFragmentEmptyArchiveVariable(t *testing.T) {
	updates, _, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates) // dbx only, no kek folder
	vars := fakeBaseVars()
	evDir := writeEvidence(t, vars, nil, "01")
	kekHex := eventHex("KEK", vars["KEK"])
	frag := kekHex[:4] + "..." + kekHex[len(kekHex)-4:]
	res, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, Expected: map[string]string{"kek": frag}, MaxStates: 20000})
	if err != nil {
		t.Fatalf("expected a result, not an error: %v", err)
	}
	if res.Status != "partial" || len(res.Matches) != 1 {
		t.Fatalf("KEK already matching should give a zero-step partial match: %s (%s)", res.Status, res.Message)
	}
	sol := res.Matches[0].Variables["KEK"]
	if sol == nil || len(sol.Steps) != 0 {
		t.Fatalf("expected zero-step KEK solution, got %+v", sol)
	}
	// A different expected KEK digest with no KEK files: no_match, not an error.
	res2, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, Expected: map[string]string{"kek": "dead...beef"}, MaxStates: 2000})
	if err != nil {
		t.Fatal(err)
	}
	if res2.Status != "no_match" || !strings.Contains(res2.Message, "no KEK update files") {
		t.Fatalf("expected no_match mentioning missing kek files, got %s: %s", res2.Status, res2.Message)
	}
}

// M4: a file that carries a pinned name but not the pinned bytes is skipped at
// load time with a warning.
func TestPinnedMismatchSkippedAtLoad(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "dbx")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	raw := fakeUpdateBytes(shaList(fakeRecord(0x61, 1)))
	if err := os.WriteFile(filepath.Join(sub, "fwupd-DBXUpdate-20220812.x64.bin"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	arch, err := LoadArchive(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(arch.ByVar["dbx"]) != 0 {
		t.Fatalf("a file with a pinned name and wrong bytes must be skipped")
	}
	joined := strings.Join(arch.Warnings, "\n")
	if !strings.Contains(joined, "pinned SHA-256") {
		t.Fatalf("expected a pinned-hash warning, got %v", arch.Warnings)
	}
}

// M6: a solve result whose sequence is empty cannot become a kit.
func TestZeroStepKitRefused(t *testing.T) {
	updates, _, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	evDir := writeEvidence(t, vars, nil, "01")
	start := vars["dbx"]
	sol := &VarSolution{
		Variable: "dbx", StartSize: len(start), StartSHA256: sha256Hex(start),
		EndSize: len(start), EndSHA256: sha256Hex(start), EndEventSHA256: eventHex("dbx", start),
		Steps: []StepRecord{}, AlreadySatisfied: true,
	}
	res := &SolveResult{
		Schema: 1, Tool: "test", Status: "partial", Message: "already there",
		Matches: []*Match{{Variables: map[string]*VarSolution{"dbx": sol}, Evidence: []string{"fragment"}}},
	}
	body, _ := json.Marshal(res)
	work := t.TempDir()
	solvePath := filepath.Join(work, "solve.json")
	if err := os.WriteFile(solvePath, body, 0o644); err != nil {
		t.Fatal(err)
	}
	kitDir := filepath.Join(work, "kit")
	if _, err := BuildKit(solvePath, evDir, archiveDir, kitDir, 0); err == nil || !strings.Contains(err.Error(), "already equal the target") {
		t.Fatalf("zero-step kit should be refused, got %v", err)
	}
	if _, statErr := os.Stat(kitDir); statErr == nil {
		t.Fatalf("a refused kit build must not leave the folder behind")
	}
}

// A failed kit build cleans up so a retry into the same folder is accepted.
func TestFailedKitLeavesNoFolderBehind(t *testing.T) {
	updates, _, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	evDir := writeEvidence(t, vars, nil, "01")
	work := t.TempDir()
	// A solve.json claiming a step that is not in the archive.
	sol := &VarSolution{
		Variable: "dbx", StartSize: len(vars["dbx"]), StartSHA256: sha256Hex(vars["dbx"]),
		EndSize: 999, EndSHA256: strings.Repeat("0", 64), EndEventSHA256: "",
		Steps: []StepRecord{{File: "missing.bin", Path: "dbx/missing.bin", SizeAfter: 999, SHA256After: strings.Repeat("0", 64)}},
	}
	res := &SolveResult{Schema: 1, Tool: "test", Status: "partial", Message: "x",
		Matches: []*Match{{Variables: map[string]*VarSolution{"dbx": sol}, Evidence: []string{"fragment"}}}}
	body, _ := json.Marshal(res)
	solvePath := filepath.Join(work, "solve.json")
	_ = os.WriteFile(solvePath, body, 0o644)
	kitDir := filepath.Join(work, "kit")
	if _, err := BuildKit(solvePath, evDir, archiveDir, kitDir, 0); err == nil {
		t.Fatalf("expected the kit build to fail")
	}
	if _, statErr := os.Stat(kitDir); statErr == nil {
		t.Fatalf("failed kit build left %s behind", kitDir)
	}
}

// The sealed search gives the expected answer and reports progress lines.
func TestSealedSearchProgressAndAnswer(t *testing.T) {
	updates, pol, pcr7 := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	bl := &BitlockerReport{Schema: 1, Tool: "test", Volumes: []Volume{{Disk: 0, Partition: 3, Protectors: []Protector{{Type: 0x0100, TypeName: "TPM", HasTPM: true, Policy: &PolicyJSON{
		AuthPolicy: hexOf(pol.AuthPolicy), PCRDigest: hexOf(pol.PCRDigest), PCRBitmap: hexOf(pol.PCRBitmap), PCRs: []int{7, 11}, PolicyShapeOK: true,
	}}}}}}
	evDir := writeEvidence(t, vars, bl, "01")
	res, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, MaxStates: 20000})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "exact" {
		t.Fatalf("status %s: %s", res.Status, res.Message)
	}
	if res.Matches[0].ComputedPCR7 != hexOf(pcr7[:]) {
		t.Fatalf("computed PCR7 differs")
	}
	// Drive the progress callback directly: with ten independent updates the
	// depth-3 pass explores past the 200-state report point before the limit.
	bigUpdates := map[string][][]byte{}
	for i := 0; i < 10; i++ {
		bigUpdates["dbx"] = append(bigUpdates["dbx"], shaList(fakeRecord(0x77, uint32(100+i))))
	}
	bigDir := writeFakeArchive(t, bigUpdates)
	arch, aerr := LoadArchive(bigDir)
	if aerr != nil {
		t.Fatal(aerr)
	}
	ev, eerr := LoadEvidence(evDir)
	if eerr != nil {
		t.Fatal(eerr)
	}
	wrongPol := &SealedPolicy{PCRDigest: append([]byte{}, pol.PCRDigest...), PCRBitmap: pol.PCRBitmap}
	wrongPol.PCRDigest[0] ^= 0xFF
	lines := 0
	so := arch.searchSealed(ev, sealedTarget{Policy: wrongPol, Source: "test"}, 450, 0, nil, nil, func(int) { lines++ })
	if so.match != nil || !so.limitHit || lines == 0 {
		t.Fatalf("expected a limited no-match search with progress lines, got match=%v limitHit=%v lines=%d", so.match != nil, so.limitHit, lines)
	}
	// With a wrong policy digest: no match, not a crash, and a limit hit is incomplete.
	pol2 := &SealedPolicy{AuthPolicy: pol.AuthPolicy, PCRDigest: append([]byte{}, pol.PCRDigest...), PCRBitmap: pol.PCRBitmap}
	pol2.PCRDigest[0] ^= 0xFF
	bl2 := &BitlockerReport{Schema: 1, Tool: "test", Volumes: []Volume{{Disk: 0, Partition: 3, Protectors: []Protector{{Type: 0x0100, TypeName: "TPM", HasTPM: true, Policy: &PolicyJSON{
		AuthPolicy: hexOf(pol2.AuthPolicy), PCRDigest: hexOf(pol2.PCRDigest), PCRBitmap: hexOf(pol2.PCRBitmap), PCRs: []int{7, 11}, PolicyShapeOK: true,
	}}}}}}
	evDir2 := writeEvidence(t, vars, bl2, "01")
	res2, err := Solve(SolveOptions{EvidenceDir: evDir2, ArchiveDir: archiveDir, MaxStates: 25})
	if err != nil {
		t.Fatal(err)
	}
	if res2.Status != "incomplete" {
		t.Fatalf("a limited sealed search with no match should be incomplete, got %s (%s)", res2.Status, res2.Message)
	}
}

var _ = sha256.Sum256

// makeSealedPolicy builds a sealed policy (PCR 7 + 11) for a given final dbx
// state, with db entry authorityIndex as the single boot authority.
func makeSealedPolicy(t *testing.T, vars map[string][]byte, target []byte, authorityIndex int) *SealedPolicy {
	t.Helper()
	dbObj := mustParse(vars["db"])
	auth := dbObj.Lists[0].Records[authorityIndex]
	afterDB := PrefixAfterDB([]byte{1}, vars["PK"], vars["KEK"], vars["db"])
	base := AfterDBXAndSeparator(afterDB, target)
	pcr7 := ExtendPCR(base, AuthorityDigest(auth))
	pol := &SealedPolicy{PCRBitmap: []byte{0x80, 0x08}}
	buf := make([]byte, 64)
	copy(buf[:32], pcr7[:])
	sum := sha256.Sum256(buf)
	pol.PCRDigest = sum[:]
	pol.AuthPolicy = pol.ExpectedPolicy()
	return pol
}

func policyBlob(vols ...Volume) *BitlockerReport {
	return &BitlockerReport{Schema: 1, Tool: "test", Volumes: vols}
}

func tpmVolume(disk, part int, letters []string, pol *SealedPolicy) Volume {
	return Volume{Disk: disk, Partition: part, DriveLetters: letters, Protectors: []Protector{{Type: 0x0100, TypeName: "TPM", HasTPM: true, Policy: &PolicyJSON{
		AuthPolicy: hexOf(pol.AuthPolicy), PCRDigest: hexOf(pol.PCRDigest), PCRBitmap: hexOf(pol.PCRBitmap), PCRs: pol.PCRs(), PolicyShapeOK: true,
	}}}}
}

func applySynth(t *testing.T, start []byte, payloads ...[]byte) []byte {
	t.Helper()
	cur := start
	present := PresentKeys(mustParse(cur))
	for _, p := range payloads {
		next, keys, _, err := SimulateAppend(cur, mustParse(p), present)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range keys {
			present[k] = struct{}{}
		}
		cur = next
	}
	return cur
}

// Verification finding 1: a fragment match that contradicts the testable sealed
// digest must be rejected (never returned as partial / kit-able).
func TestFragmentMatchContradictingSealedDigestRejected(t *testing.T) {
	updates, pol, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	bl := policyBlob(tpmVolume(0, 3, nil, pol))
	evDir := writeEvidence(t, vars, bl, "01")
	// A reachable state that is NOT the sealed one (only uA applied).
	other := applySynth(t, vars["dbx"], updates["dbx"][3])
	otherHex := eventHex("dbx", other)
	frag := otherHex[:4] + "..." + otherHex[len(otherHex)-4:]
	res, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, Expected: map[string]string{"dbx": frag}, MaxStates: 20000})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "no_match" {
		t.Fatalf("a fragment match contradicting the sealed digest must not be partial/exact; got %s (%s)", res.Status, res.Message)
	}
	if len(res.Matches) != 0 {
		t.Fatalf("no match should be offered, got %d", len(res.Matches))
	}
	if !strings.Contains(res.Message, "rejected") {
		t.Fatalf("expected the message to explain the rejection, got %q", res.Message)
	}
	joined := strings.Join(res.Warnings, " | ")
	if !strings.Contains(joined, "sealed PCR digest") {
		t.Fatalf("expected a warning about the sealed digest conflict, got %v", res.Warnings)
	}
}

// Verification finding 6: a snapshot is accepted when the only sealed policy
// cannot be tested (unsupported PCR selection), with a warning.
func TestSnapshotWithUntestablePolicyAccepted(t *testing.T) {
	updates, pol, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	target := applySynth(t, vars["dbx"], updates["dbx"][3], updates["dbx"][2], updates["dbx"][0])
	badBitmap := &SealedPolicy{AuthPolicy: pol.AuthPolicy, PCRDigest: pol.PCRDigest, PCRBitmap: []byte{0x80, 0x01}} // PCR 7 + PCR 8
	bl := policyBlob(tpmVolume(0, 3, nil, badBitmap))
	evDir := writeEvidence(t, vars, bl, "01")
	refDir := writeEvidence(t, map[string][]byte{"PK": vars["PK"], "KEK": vars["KEK"], "db": vars["db"], "dbx": target}, nil, "01")
	res, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, ReferenceDir: refDir, MaxStates: 20000})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "exact" || len(res.Matches) != 1 {
		t.Fatalf("untestable policy should not reject the snapshot: %s (%s)", res.Status, res.Message)
	}
	found := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "not checked against the snapshot") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a not-checked warning, got %v", res.Warnings)
	}
}

// W1: only an OS volume has a TPM protector, so a mismatch on a volume with any
// drive letter contradicts the snapshot when no other policy matches.
func TestSecondaryVolumePolicyContradictsToo(t *testing.T) {
	updates, _, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	target := applySynth(t, vars["dbx"], updates["dbx"][3], updates["dbx"][2], updates["dbx"][0])
	// The policy on disk 1 (drive D:) seals a different reachable state.
	sealedState := applySynth(t, vars["dbx"], updates["dbx"][3])
	bl := policyBlob(tpmVolume(1, 2, []string{`D:\`}, makeSealedPolicy(t, vars, sealedState, 1)))
	evDir := writeEvidence(t, vars, bl, "01")
	refDir := writeEvidence(t, map[string][]byte{"PK": vars["PK"], "KEK": vars["KEK"], "db": vars["db"], "dbx": target}, nil, "01")
	res, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, ReferenceDir: refDir, MaxStates: 20000})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "exact" || len(res.Matches) != 1 {
		t.Fatalf("the sealed search should still answer: %s (%s)", res.Status, res.Message)
	}
	m := res.Matches[0]
	if containsString(m.Evidence, "reference") || m.Variables["dbx"].EndSHA256 != sha256Hex(sealedState) {
		t.Fatalf("the contradicted snapshot was used: evidence=%v", m.Evidence)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "snapshot was set aside") {
		t.Fatalf("expected a set-aside warning, got %v", res.Warnings)
	}
}

// Verification finding 4: an unreadable SecureBoot variable is modelled as on
// (0x01) and only the unreadable warning appears.
func TestUnreadableSecureBootAssumedOn(t *testing.T) {
	updates, pol, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	evDir := writeEvidence(t, vars, policyBlob(tpmVolume(0, 3, nil, pol)), "01")
	// Mark SecureBoot as unreadable in collect.json.
	info, err := LoadEvidence(evDir)
	if err != nil {
		t.Fatal(err)
	}
	ci := *info.Info
	ci.SecureBootPresent = false
	ci.SecureBootEnabled = false
	ci.SecureBootHex = ""
	body, _ := json.MarshalIndent(&ci, "", "  ")
	if err := os.WriteFile(filepath.Join(evDir, "collect.json"), body, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, MaxStates: 20000})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "exact" {
		t.Fatalf("unreadable SecureBoot should be assumed 0x01: %s (%s)", res.Status, res.Message)
	}
	for _, w := range res.Warnings {
		if strings.Contains(w, "Secure Boot is OFF") {
			t.Fatalf("the OFF warning must not appear for an unreadable variable: %v", res.Warnings)
		}
	}
	found := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "could not be read") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected the unreadable warning, got %v", res.Warnings)
	}
}

// Verification finding 5: a stale snapshot whose rebuild relies on an inferred
// prefix is set aside; the sealed digest search still gives the exact answer.
func TestStaleSnapshotWithHypothesisSetAside(t *testing.T) {
	base := fakeBaseVars()
	dbxStart := base["dbx"] // list of records seed 1,2 (owner 0x30)
	d := base["dbx"]
	_ = d
	// A "full" cumulative update whose list starts with the two existing
	// records and adds six more; a historical prefix of 4 records adds two.
	recs := [][]byte{fakeRecord(0x30, 1), fakeRecord(0x30, 2)}
	for i := uint32(3); i <= 8; i++ {
		recs = append(recs, fakeRecord(0x30, i))
	}
	fullPayload := shaList(recs...)
	dir := t.TempDir()
	sub := filepath.Join(dir, "dbx")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "fwupd-DBXUpdate-20220999.x64.bin"), fakeUpdateBytes(fullPayload), 0o644); err != nil {
		t.Fatal(err)
	}
	vars := base
	target := applySynth(t, dbxStart, fullPayload)         // the signed full update
	stale := applySynth(t, dbxStart, shaList(recs[:4]...)) // the historical 4-record prefix
	if bytes.Equal(target, stale) {
		t.Fatalf("stale and target must differ")
	}
	pol := makeSealedPolicy(t, vars, target, 1)
	evDir := writeEvidence(t, vars, policyBlob(tpmVolume(0, 3, nil, pol)), "01")
	refDir := writeEvidence(t, map[string][]byte{"PK": vars["PK"], "KEK": vars["KEK"], "db": vars["db"], "dbx": stale}, nil, "01")
	// Explicit hypothesis makes the stale snapshot reachable (via inference).
	res, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: dir, ReferenceDir: refDir, MaxStates: 20000,
		Hypotheses: []ExplicitHypothesis{{Source: "DBXUpdate-20220999.x64.bin", Entries: 4}}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "exact" {
		t.Fatalf("stale hypothesis snapshot must be set aside for the sealed answer, got %s (%s)", res.Status, res.Message)
	}
	m := res.Matches[0]
	if !containsString(m.Evidence, "fullDigest") || containsString(m.Evidence, "reference") {
		t.Fatalf("expected the sealed-digest answer, evidence=%v", m.Evidence)
	}
	if m.Variables["dbx"].UsesHypothesis {
		t.Fatalf("the exact answer must not use an inferred prefix")
	}
}

// Verification finding 2: BuildKit allows a KEK step whatever its signer anchor
// (KEK updates are signed by the platform key).
func TestBuildKitAllowsKEKStepWithAnyAnchor(t *testing.T) {
	updates, _, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	// Add a synthetic KEK update signed by an "OEM PK CA".
	pkiKey := newTestPKI(t, "Test KEK CA 2011", "Signer 2011")
	pkiPK := newTestPKI(t, "OEM PK CA", "OEM PK Signer")
	kekRaw := kekWithCert(t, pkiKey.ca)
	kekPayload := shaList(fakeRecord(0x50, 2))
	kekDir := filepath.Join(archiveDir, "kek")
	if err := os.MkdirAll(kekDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kekDir, "kek-update.bin"), fakeUpdateWithSignature(kekPayload, pkiPK.minimalSignedData(t)), 0o644); err != nil {
		t.Fatal(err)
	}
	kekTarget := applySynth(t, kekRaw, kekPayload)
	vars := fakeBaseVars()
	vars["KEK"] = kekRaw
	// Target dbx via archive (uA,uB,uD) and target KEK via the KEK update.
	targetDBX := applySynth(t, vars["dbx"], updates["dbx"][3], updates["dbx"][2], updates["dbx"][0])
	pol := makeSealedPolicy(t, map[string][]byte{"PK": vars["PK"], "KEK": kekTarget, "db": vars["db"]}, targetDBX, 1)
	// makeSealedPolicy needs KEK; build final vars map with the KEK target.
	_ = pol
	evDir := writeEvidence(t, vars, nil, "01")
	refVars := map[string][]byte{"PK": vars["PK"], "KEK": kekTarget, "db": vars["db"], "dbx": targetDBX}
	refDir := writeEvidence(t, refVars, nil, "01")
	res, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, ReferenceDir: refDir, MaxStates: 20000})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "exact" {
		t.Fatalf("snapshot solve failed: %s (%s)", res.Status, res.Message)
	}
	if _, ok := res.Matches[0].Variables["KEK"]; !ok {
		t.Fatalf("expected a KEK solution in the match")
	}
	work := t.TempDir()
	solvePath := filepath.Join(work, "solve.json")
	if err := WriteJSON(solvePath, res); err != nil {
		t.Fatal(err)
	}
	kitDir := filepath.Join(work, "kit")
	plan, err := BuildKit(solvePath, evDir, archiveDir, kitDir, 0)
	if err != nil {
		t.Fatalf("BuildKit refused a KEK step: %v", err)
	}
	hasKEK := false
	for _, kv := range plan.Variables {
		if kv.Variable == "KEK" && len(kv.Steps) == 1 {
			hasKEK = true
		}
	}
	if !hasKEK {
		t.Fatalf("plan has no KEK step: %+v", plan.Variables)
	}
}

// Verification finding 3: an update signed under a KEK certificate that a
// planned KEK update adds is kept by FilterForKEK.
func TestFilterForKEKConsidersPlannedKEKUpdates(t *testing.T) {
	pki11 := newTestPKI(t, "Test KEK CA 2011", "Signer 2011")
	pki23 := newTestPKI(t, "Test KEK 2K CA 2023", "Signer 2023")
	pkiPK := newTestPKI(t, "OEM PK CA", "OEM PK Signer")
	kekRaw := kekWithCert(t, pki11.ca)

	makeArchive := func(withKEKUpdate bool) string {
		dir := t.TempDir()
		sub := filepath.Join(dir, "dbx")
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sub, "x-2023.bin"), fakeUpdateWithSignature(shaList(fakeRecord(0x70, 1)), pki23.minimalSignedData(t)), 0o644); err != nil {
			t.Fatal(err)
		}
		if withKEKUpdate {
			// KEK update payload: an X.509 list adding the 2023 CA certificate.
			rec := append(append([]byte{}, make([]byte, 16)...), pki23.ca.Raw...)
			pl := (List{Kind: guidX509, Width: len(rec), Records: [][]byte{rec}}).Encode(nil)
			kdir := filepath.Join(dir, "kek")
			if err := os.MkdirAll(kdir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(kdir, "kek-add-2023.bin"), fakeUpdateWithSignature(pl, pkiPK.minimalSignedData(t)), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	// Without a reachable KEK update the 2023-signed dbx update is dropped.
	arch1, err := LoadArchive(makeArchive(false))
	if err != nil {
		t.Fatal(err)
	}
	f1, w1 := arch1.FilterForKEK(kekRaw)
	if len(f1.ByVar["dbx"]) != 0 || len(w1) != 1 {
		t.Fatalf("without a KEK update the 2023-signed dbx should be dropped with a warning: kept=%d warnings=%v", len(f1.ByVar["dbx"]), w1)
	}
	// With the KEK update in the archive the certificate is reachable, so the
	// 2023-signed dbx update is kept.
	arch2, err := LoadArchive(makeArchive(true))
	if err != nil {
		t.Fatal(err)
	}
	f2, w2 := arch2.FilterForKEK(kekRaw)
	if len(f2.ByVar["dbx"]) != 1 || len(w2) != 0 {
		t.Fatalf("with a reachable KEK update the 2023-signed dbx should be kept: kept=%d warnings=%v", len(f2.ByVar["dbx"]), w2)
	}
}
