// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// ---------- synthetic fixtures (no Microsoft files, no real machine data) ----------

func fakeRecord(owner byte, seed uint32) []byte {
	out := make([]byte, 48)
	for i := 0; i < 16; i++ {
		out[i] = owner
	}
	sum := sha256.Sum256([]byte{owner, byte(seed), byte(seed >> 8), byte(seed >> 16), byte(seed >> 24)})
	copy(out[16:], sum[:])
	return out
}

func shaList(records ...[]byte) []byte {
	l := List{Kind: guidSha256, Width: 48, Records: records}
	return l.Encode(records)
}

func fakeUpdateBytes(payload []byte) []byte {
	// EFI_VARIABLE_AUTHENTICATION_2: EFI_TIME, length, revision 0x200, type 0xEF1, PKCS7 GUID, signature bytes
	stamp := make([]byte, 16)
	binary.LittleEndian.PutUint16(stamp[0:], 2024)
	stamp[2], stamp[3] = 5, 6
	sig := make([]byte, 32) // opaque placeholder; structure is all the solver checks
	out := make([]byte, 0, 16+4+4+16+len(sig)+len(payload))
	out = append(out, stamp...)
	out = binary.LittleEndian.AppendUint32(out, uint32(24+len(sig)))
	out = binary.LittleEndian.AppendUint16(out, 0x0200)
	out = binary.LittleEndian.AppendUint16(out, 0x0EF1)
	out = append(out, guidPkcs7[:]...)
	out = append(out, sig...)
	out = append(out, payload...)
	return out
}

func writeFakeArchive(t *testing.T, updates map[string][][]byte) string {
	t.Helper()
	dir := t.TempDir()
	for v, payloads := range updates {
		sub := filepath.Join(dir, v)
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		for i, p := range payloads {
			name := filepath.Join(sub, "u"+string(rune('a'+i))+".bin")
			if err := os.WriteFile(name, fakeUpdateBytes(p), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	return dir
}

func writeEvidence(t *testing.T, vars map[string][]byte, bl *BitlockerReport, secureBootHex string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "export"), 0o755); err != nil {
		t.Fatal(err)
	}
	info := CollectInfo{
		Schema: 1, Tool: "test", Kind: "collect", CollectedAt: "2026-01-01T00:00:00Z", Host: "TESTPC",
		Architecture: "x64", SecureBootPresent: true, SecureBootEnabled: secureBootHex == "01", SecureBootHex: secureBootHex,
		SetupModePresent: true, SetupModeValue: 0, Variables: map[string]*VarSummary{},
	}
	for name, data := range vars {
		if err := os.WriteFile(filepath.Join(dir, "export", name), data, 0o644); err != nil {
			t.Fatal(err)
		}
		info.Variables[name] = &VarSummary{Present: true, Bytes: len(data), SHA256: sha256Hex(data)}
	}
	body, _ := json.MarshalIndent(&info, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "collect.json"), body, 0o644); err != nil {
		t.Fatal(err)
	}
	if bl != nil {
		if err := WriteBitlockerReport(filepath.Join(dir, "bitlocker.json"), bl); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func fakeBaseVars() map[string][]byte {
	return map[string][]byte{
		"PK":  shaList(fakeRecord(0x10, 1)),
		"KEK": shaList(fakeRecord(0x11, 1)),
		"db":  shaList(fakeRecord(0x20, 1), fakeRecord(0x20, 2)),
		"dbx": shaList(fakeRecord(0x30, 1), fakeRecord(0x30, 2)),
	}
}

// ---------- EFI database tests ----------

func TestParseDatabaseAndAppend(t *testing.T) {
	r1, r2, r3 := fakeRecord(0x30, 1), fakeRecord(0x30, 2), fakeRecord(0x30, 3)
	dbRaw := shaList(r1, r2)
	db, err := ParseDatabase(dbRaw)
	if err != nil {
		t.Fatal(err)
	}
	if len(db.Lists) != 1 || db.TotalEntries() != 2 || db.Lists[0].KindName() != "sha256" {
		t.Fatalf("unexpected parse: %+v", db.Counts())
	}
	if err := db.Supported(); err != nil {
		t.Fatal(err)
	}
	present := PresentKeys(db)
	payload, err := ParseDatabase(shaList(r1, r2, r3))
	if err != nil {
		t.Fatal(err)
	}
	next, keys, counts, err := SimulateAppend(dbRaw, payload, present)
	if err != nil {
		t.Fatal(err)
	}
	if len(counts) != 1 || counts[0] != 1 || len(keys) != 1 {
		t.Fatalf("expected one new entry, got counts=%v keys=%d", counts, len(keys))
	}
	want := append(append([]byte{}, dbRaw...), shaList(r3)...)
	if !bytes.Equal(next, want) {
		t.Fatalf("append result is not current + one new list")
	}
	// Re-applying the same payload changes nothing.
	again, _, counts2, _ := SimulateAppend(next, payload, PresentKeys(mustParse(next)))
	if len(again) != len(next) || counts2 != nil {
		t.Fatalf("re-applying an update must add nothing")
	}
	// Duplicate records inside one payload are detected.
	if !RejectsDuplicateRecords(mustParse(shaList(r1, r1))) {
		t.Fatalf("duplicate payload record not detected")
	}
	// Malformed data is rejected.
	if _, err := ParseDatabase([]byte{1, 2, 3}); err == nil {
		t.Fatalf("truncated database accepted")
	}
}

func TestEventDigestVector(t *testing.T) {
	// Independent vectors (python hashlib) for the UEFI_VARIABLE_DATA structure.
	got := eventHex("dbx", []byte{1, 2, 3})
	want := "ef449ca32976db5984373e4aae5902e3eb73a4227b8a8c5e662f519fc8e6a934"
	if got != want {
		// compute actual for a clearer failure message
		t.Fatalf("event digest mismatch: got %s want %s", got, want)
	}
	sep := SeparatorDigest()
	if hex.EncodeToString(sep[:]) != "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119" {
		t.Fatalf("separator digest is wrong: %x", sep)
	}
}

// ---------- TPM policy tests ----------

func buildTpmPayload(authPolicy, pcrDigest []byte, bitmap []byte) []byte {
	private := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	pub := make([]byte, 0, 64)
	pub = binary.BigEndian.AppendUint16(pub, 0x0001) // TPM_ALG_RSA
	pub = binary.BigEndian.AppendUint16(pub, 0x000B) // SHA256
	pub = append(pub, 0, 0, 0, 0)                    // object attributes
	pub = binary.BigEndian.AppendUint16(pub, uint16(len(authPolicy)))
	pub = append(pub, authPolicy...)
	pub = append(pub, 0xAA, 0xBB) // opaque parameters
	out := make([]byte, 0, 128)
	out = binary.BigEndian.AppendUint16(out, uint16(len(private)))
	out = append(out, private...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(pub)))
	out = append(out, pub...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(pcrDigest)))
	out = append(out, pcrDigest...)
	out = append(out, byte(len(bitmap)))
	out = append(out, bitmap...)
	return out
}

func sealedPolicyFor(t *testing.T, pcr7 [32]byte, pcr11Zero bool, bitmap []byte) *SealedPolicy {
	t.Helper()
	var digest [32]byte
	if pcr11Zero {
		buf := make([]byte, 64)
		copy(buf[:32], pcr7[:])
		digest = sha256.Sum256(buf)
	} else {
		digest = sha256.Sum256(pcr7[:])
	}
	pol := &SealedPolicy{PCRDigest: digest[:], PCRBitmap: bitmap}
	pol.AuthPolicy = pol.ExpectedPolicy()
	raw := buildTpmPayload(pol.AuthPolicy, pol.PCRDigest, pol.PCRBitmap)
	parsed, err := ParseTpmEncoded(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.PolicyShapeOK {
		t.Fatalf("constructed policy should be self-consistent")
	}
	if !parsed.Matches(pcr7) {
		t.Fatalf("policy should match the pcr7 it was built from")
	}
	return parsed
}

func TestTpmPolicyPCR7And11(t *testing.T) {
	pcr7 := sha256.Sum256([]byte("some pcr7 value"))
	pol := sealedPolicyFor(t, pcr7, true, []byte{0x80, 0x08})
	if got := pol.PCRs(); len(got) != 2 || got[0] != 7 || got[1] != 11 {
		t.Fatalf("PCRs = %v", got)
	}
	other := sha256.Sum256([]byte("other"))
	if pol.Matches(other) {
		t.Fatalf("policy matched a different PCR 7")
	}
	// PCR 7 only selection.
	pol7 := sealedPolicyFor(t, pcr7, false, []byte{0x80})
	if err := pol7.SupportedSelection(); err != nil {
		t.Fatal(err)
	}
	if !pol7.Matches(pcr7) || pol7.Matches(other) {
		t.Fatalf("PCR7-only matching is wrong")
	}
	// Unsupported selection is refused.
	bad := &SealedPolicy{PCRDigest: make([]byte, 32), PCRBitmap: []byte{0x80, 0x01}}
	if bad.SupportedSelection() == nil {
		t.Fatalf("PCR12 selection should be unsupported")
	}
	if _, err := ParseTpmEncoded([]byte{0, 1}); err == nil {
		t.Fatalf("short payload accepted")
	}
}

// ---------- BitLocker FVE metadata parse test ----------

func buildFveVolume(policy *SealedPolicy) []byte {
	sector := 512
	vol := make([]byte, 0x4000)
	copy(vol[3:], fveSignature)
	copy(vol[0:3], []byte{0xEB, 0x58, 0x90})
	metaOff := uint64(0x1000)
	binary.LittleEndian.PutUint64(vol[176:], metaOff)
	block := vol[metaOff:]
	copy(block[0:], fveSignature)
	binary.LittleEndian.PutUint16(block[10:], 2)
	// metadata header at +64
	meta := block[64:]
	// nested TPM_ENCODED property: 8-byte header + 4-byte unknown + payload
	tpmProp := make([]byte, 0, 128)
	payload := buildTpmPayload(policy.AuthPolicy, policy.PCRDigest, policy.PCRBitmap)
	tpmProp = binary.LittleEndian.AppendUint16(tpmProp, uint16(12+len(payload)))
	tpmProp = binary.LittleEndian.AppendUint16(tpmProp, 0)
	tpmProp = binary.LittleEndian.AppendUint16(tpmProp, 0x0006)
	tpmProp = binary.LittleEndian.AppendUint16(tpmProp, 0)
	tpmProp = append(tpmProp, 0, 0, 0, 0)
	tpmProp = append(tpmProp, payload...)
	// description property: entry type 0, value type 2
	desc := []byte("T\x00P\x00M\x00\x00\x00")
	descProp := make([]byte, 0, 16)
	descProp = binary.LittleEndian.AppendUint16(descProp, uint16(8+len(desc)))
	descProp = binary.LittleEndian.AppendUint16(descProp, 0)
	descProp = binary.LittleEndian.AppendUint16(descProp, 0x0002)
	descProp = binary.LittleEndian.AppendUint16(descProp, 0)
	descProp = append(descProp, desc...)
	vmkData := make([]byte, 28)
	vmkData[0] = 0xAA // key id
	binary.LittleEndian.PutUint16(vmkData[26:], 0x0100)
	vmkData = append(vmkData, tpmProp...)
	vmkData = append(vmkData, descProp...)
	vmk := binary.LittleEndian.AppendUint16(nil, uint16(8+len(vmkData)))
	vmk = binary.LittleEndian.AppendUint16(vmk, 0x0002)
	vmk = binary.LittleEndian.AppendUint16(vmk, 0x0008)
	vmk = binary.LittleEndian.AppendUint16(vmk, 1)
	vmk = append(vmk, vmkData...)
	// top-level description entry (entry type 7, value type 2)
	label := []byte("T\x00e\x00s\x00t\x00V\x00o\x00l\x00\x00\x00")
	top := binary.LittleEndian.AppendUint16(nil, uint16(8+len(label)))
	top = binary.LittleEndian.AppendUint16(top, 0x0007)
	top = binary.LittleEndian.AppendUint16(top, 0x0002)
	top = binary.LittleEndian.AppendUint16(top, 1)
	top = append(top, label...)
	entries := append(append([]byte{}, top...), vmk...)
	metaSize := 48 + len(entries)
	binary.LittleEndian.PutUint32(meta[0:], uint32(metaSize))
	binary.LittleEndian.PutUint32(meta[4:], 1)
	binary.LittleEndian.PutUint32(meta[8:], 48)
	binary.LittleEndian.PutUint32(meta[12:], uint32(metaSize))
	binary.LittleEndian.PutUint32(meta[36:], 0x8005) // XTS-AES-256
	copy(meta[48:], entries)
	_ = sector
	return vol
}

// alignedReaderAt fails on any read that is not sector-aligned, as the Windows
// physical-disk driver does.
type alignedReaderAt struct {
	r      io.ReaderAt
	sector int64
}

func (a alignedReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off%a.sector != 0 || int64(len(p))%a.sector != 0 {
		return 0, fmt.Errorf("unaligned disk read: offset %d length %d (sector %d)", off, len(p), a.sector)
	}
	return a.r.ReadAt(p, off)
}

func TestParseFveVolume(t *testing.T) {
	pcr7 := sha256.Sum256([]byte("sealed pcr7"))
	pol := sealedPolicyFor(t, pcr7, true, []byte{0x80, 0x08})
	vol := buildFveVolume(pol)
	p := partitionInfo{disk: 0, index: 2, offset: 0, size: uint64(len(vol))}
	// ScanBitlocker must only issue sector-aligned reads; 512 and 4096 both work.
	for _, sector := range []uint64{512, 4096} {
		dr := diskReader{r: alignedReaderAt{r: bytes.NewReader(vol), sector: int64(sector)}, sector: sector}
		va := parseFveVolume(dr, p, vol[:512])
		if va.Error != "" || len(va.Protectors) != 1 || va.Protectors[0].Policy == nil {
			t.Fatalf("sector %d: aligned read failed: error=%q protectors=%d", sector, va.Error, len(va.Protectors))
		}
	}
	v := parseFveVolume(diskReader{r: bytes.NewReader(vol), sector: 512}, p, vol[:512])
	if v.Error != "" {
		t.Fatalf("volume error: %s", v.Error)
	}
	if v.Description != "TestVol" || v.EncryptionMethod != 0x8005 || len(v.Protectors) != 1 {
		t.Fatalf("unexpected volume: %+v", v)
	}
	proto := v.Protectors[0]
	if !proto.HasTPM || proto.TypeName != "TPM" || proto.Policy == nil {
		t.Fatalf("TPM protector not found: %+v", proto)
	}
	if proto.Policy.PCRDigest != hex.EncodeToString(pol.PCRDigest) || len(proto.Policy.PCRs) != 2 || !proto.Policy.PolicyShapeOK {
		t.Fatalf("policy parse wrong: %+v", proto.Policy)
	}
}

// ---------- solver tests ----------

func synthUpdates() (map[string][][]byte, *SealedPolicy, [32]byte) {
	uA := shaList(fakeRecord(0x30, 10), fakeRecord(0x30, 11))                       // two new entries
	uB := shaList(fakeRecord(0x30, 10), fakeRecord(0x30, 11), fakeRecord(0x30, 12)) // extends A
	uC := shaList(fakeRecord(0x30, 20))                                             // unrelated
	uD := shaList(fakeRecord(0x30, 10), fakeRecord(0x30, 11), fakeRecord(0x30, 12), fakeRecord(0x30, 13), fakeRecord(0x30, 14))
	updates := map[string][][]byte{"dbx": {uD, uC, uB, uA}}
	vars := fakeBaseVars()
	cur := vars["dbx"]
	present := PresentKeys(mustParse(cur))
	for _, p := range [][]byte{uA, uB, uD} {
		next, keys, _, err := SimulateAppend(cur, mustParse(p), present)
		if err != nil {
			panic(err)
		}
		for _, k := range keys {
			present[k] = struct{}{}
		}
		cur = next
	}
	target := cur
	// sealed policy over the target dbx, with db entry 2 as the single boot authority
	dbObj := mustParse(vars["db"])
	auth := dbObj.Lists[0].Records[1]
	afterDB := PrefixAfterDB([]byte{1}, vars["PK"], vars["KEK"], vars["db"])
	base := AfterDBXAndSeparator(afterDB, target)
	pcr7 := ExtendPCR(base, AuthorityDigest(auth))
	pol := &SealedPolicy{PCRDigest: nil, PCRBitmap: []byte{0x80, 0x08}}
	buf := make([]byte, 64)
	copy(buf[:32], pcr7[:])
	sum := sha256.Sum256(buf)
	pol.PCRDigest = sum[:]
	pol.AuthPolicy = pol.ExpectedPolicy()
	return updates, pol, pcr7
}

func TestSolveSealedDigestExact(t *testing.T) {
	updates, pol, pcr7 := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	bl := &BitlockerReport{Schema: 1, Tool: "test", Volumes: []Volume{{
		Disk: 0, Partition: 3, Protectors: []Protector{{Type: 0x0100, TypeName: "TPM", HasTPM: true, Policy: &PolicyJSON{
			AuthPolicy: hexOf(pol.AuthPolicy), PCRDigest: hexOf(pol.PCRDigest), PCRBitmap: hexOf(pol.PCRBitmap), PCRs: []int{7, 11}, PolicyShapeOK: true,
		}}},
	}}}
	evDir := writeEvidence(t, vars, bl, "01")
	res, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, MaxStates: 20000})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "exact" {
		t.Fatalf("status = %s (%s)", res.Status, res.Message)
	}
	if len(res.Matches) != 1 || len(res.Matches[0].Evidence) == 0 || res.Matches[0].Evidence[0] != "fullDigest" {
		t.Fatalf("unexpected match evidence: %+v", res.Matches)
	}
	sol := res.Matches[0].Variables["dbx"]
	if sol == nil || len(sol.Steps) != 3 {
		t.Fatalf("expected a 3-step dbx solution, got %+v", sol)
	}
	if sol.EndSize != len(mustApplySynthetic(t, archiveDir, vars["dbx"], sol)) {
		t.Fatalf("solution end size mismatch")
	}
	if res.Matches[0].ComputedPCR7 != hex.EncodeToString(pcr7[:]) {
		t.Fatalf("computed pcr7 differs: %s", res.Matches[0].ComputedPCR7)
	}
	// The reported authority digest must be the chosen db entry.
	auth := mustParse(vars["db"]).Lists[0].Records[1]
	authDigest := AuthorityDigest(auth)
	if len(res.Matches[0].Authorities) != 1 || res.Matches[0].Authorities[0] != hex.EncodeToString(authDigest[:4]) {
		t.Fatalf("authorities = %v", res.Matches[0].Authorities)
	}
}

func mustApplySynthetic(t *testing.T, archiveDir string, start []byte, sol *VarSolution) []byte {
	t.Helper()
	cur := start
	present := PresentKeys(mustParse(cur))
	for _, st := range sol.Steps {
		raw, err := os.ReadFile(filepath.Join(archiveDir, "dbx", st.File))
		if err != nil {
			t.Fatal(err)
		}
		env, err := SplitUpdate(raw)
		if err != nil {
			t.Fatal(err)
		}
		next, keys, _, err := SimulateAppend(cur, env.Database, present)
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

func TestSolveFragmentAndReference(t *testing.T) {
	updates, _, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	// Build the target state with the archive-independent simulation.
	cur := vars["dbx"]
	present := PresentKeys(mustParse(cur))
	for _, p := range [][]byte{updates["dbx"][3], updates["dbx"][2], updates["dbx"][0]} { // A, B, D
		next, keys, _, _ := SimulateAppend(cur, mustParse(p), present)
		for _, k := range keys {
			present[k] = struct{}{}
		}
		cur = next
	}
	target := cur
	full := eventHex("dbx", target)
	frag := full[:4] + "..." + full[len(full)-4:]
	evDir := writeEvidence(t, vars, nil, "01")
	obsFull := eventHex("dbx", vars["dbx"])
	res, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, Expected: map[string]string{"dbx": frag}, Observed: map[string]string{"dbx": obsFull[:4] + "..." + obsFull[len(obsFull)-4:]}, MaxStates: 20000})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "partial" || len(res.Matches) != 1 || len(res.Matches[0].Variables["dbx"].Steps) != 3 {
		t.Fatalf("fragment solve: status=%s msg=%s matches=%d", res.Status, res.Message, len(res.Matches))
	}
	// Observed fragment that contradicts the export is an error.
	_, err = Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, Expected: map[string]string{"dbx": frag}, Observed: map[string]string{"dbx": "0000...0000"}, MaxStates: 20000})
	if err == nil {
		t.Fatalf("contradicting observed fragment should fail")
	}
	// No match: a fragment that belongs to no reachable state.
	_, err = Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, Expected: map[string]string{"dbx": "dead...beef"}, MaxStates: 3000})
	if err != nil {
		t.Fatal(err)
	}
	// Reference snapshot (exact bytes).
	refDir := writeEvidence(t, map[string][]byte{"PK": vars["PK"], "KEK": vars["KEK"], "db": vars["db"], "dbx": target}, nil, "01")
	res, err = Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, ReferenceDir: refDir, MaxStates: 20000})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "exact" || len(res.Matches) != 1 || res.Matches[0].Evidence[0] != "reference" {
		t.Fatalf("reference solve: %s (%s)", res.Status, res.Message)
	}
	if len(res.Matches[0].Variables["dbx"].Steps) != 3 {
		t.Fatalf("reference steps: %+v", res.Matches[0].Variables["dbx"].Steps)
	}
}

func TestSolveNoEvidenceMessage(t *testing.T) {
	updates, _, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	evDir := writeEvidence(t, fakeBaseVars(), nil, "01")
	res, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, MaxStates: 2000})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "error" || res.Message == "" {
		t.Fatalf("expected an explanatory error status, got %s", res.Status)
	}
}

// ---------- kit tests ----------

func TestBuildKit(t *testing.T) {
	updates, pol, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	bl := &BitlockerReport{Schema: 1, Tool: "test", Volumes: []Volume{{Disk: 0, Partition: 3, Protectors: []Protector{{Type: 0x0100, TypeName: "TPM", HasTPM: true, Policy: &PolicyJSON{
		AuthPolicy: hexOf(pol.AuthPolicy), PCRDigest: hexOf(pol.PCRDigest), PCRBitmap: hexOf(pol.PCRBitmap), PCRs: []int{7, 11}, PolicyShapeOK: true,
	}}}}}}
	evDir := writeEvidence(t, vars, bl, "01")
	outDir := t.TempDir()
	res, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, MaxStates: 20000})
	if err != nil || res.Status != "exact" {
		t.Fatalf("solve failed: %v %+v", err, res.Status)
	}
	if err := WriteJSON(filepath.Join(outDir, "solve.json"), res); err != nil {
		t.Fatal(err)
	}
	kitDir := filepath.Join(t.TempDir(), "kit")
	plan, err := BuildKit(filepath.Join(outDir, "solve.json"), evDir, archiveDir, kitDir, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Variables) != 1 || len(plan.Variables[0].Steps) != 3 || plan.Expect["PK"].Bytes == 0 {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	for _, name := range []string{"plan.json", "apply.cmd", "verify.cmd", "order.txt", "sbx.exe", "start-dbx.bin", "target-dbx.bin", "expect-PK.bin"} {
		if _, err := os.Stat(filepath.Join(kitDir, name)); err != nil {
			t.Fatalf("kit is missing %s: %v", name, err)
		}
	}
	// The kit's own files must re-simulate to the target state.
	kv := plan.Variables[0]
	target, _ := os.ReadFile(filepath.Join(kitDir, kv.TargetFile))
	stages, err := kitStages(kitDir, kv, target)
	if err != nil {
		t.Fatal(err)
	}
	if len(stages) != 4 || sha256Hex(stages[3]) != kv.TargetSHA256 {
		t.Fatalf("kit stages wrong: %d", len(stages))
	}
	// Building into a non-empty folder is refused.
	if _, err := BuildKit(filepath.Join(outDir, "solve.json"), evDir, archiveDir, kitDir, 0); err == nil {
		t.Fatalf("non-empty kit folder accepted")
	}
	// A tampered step file fails the integrity check.
	stepFile := filepath.Join(kitDir, kv.Steps[0].File)
	raw, _ := os.ReadFile(stepFile)
	raw[len(raw)-1] ^= 0xFF
	_ = os.WriteFile(stepFile, raw, 0o644)
	if _, err := kitStages(kitDir, kv, target); err == nil {
		t.Fatalf("tampered kit file passed the integrity check")
	}
}

// ---------- hypothesis + ordering tests ----------

func TestReleaseDateAndHypothesis(t *testing.T) {
	if d := releaseDateOf("fwupd-DBXUpdate-20220812.x64.bin"); d.Format("2006-01-02") != "2022-08-12" {
		t.Fatalf("date = %v", d)
	}
	if d := releaseDateOf("win-dbxupdate2024-1138feb9.bin"); d.Year() != 2024 {
		t.Fatalf("fallback date = %v", d)
	}
	spec, err := ParseHypothesisSpec("DBXUpdate-20220812.x64.bin:33")
	if err != nil || spec.Entries != 33 {
		t.Fatalf("spec = %+v err=%v", spec, err)
	}
	if _, err := ParseHypothesisSpec("nonsense"); err == nil {
		t.Fatalf("bad spec accepted")
	}
	// Build a small archive with one update whose list has 10 records; a
	// truncated prefix must not duplicate the signed payload.
	recs := make([][]byte, 10)
	for i := range recs {
		recs[i] = fakeRecord(0x40, uint32(i))
	}
	dir := writeFakeArchive(t, map[string][][]byte{"dbx": {shaList(recs...)}})
	arch, err := LoadArchive(dir)
	if err != nil {
		t.Fatal(err)
	}
	// File name has no date-sized history, so ask for an explicit hypothesis.
	arch.ByVar["dbx"][0].Base = "DBXUpdate-20220812.x64.bin"
	hs := BuildHypotheses(arch, "dbx", []ExplicitHypothesis{{Source: "DBXUpdate-20220812.x64.bin", Entries: 4}}, true)
	if len(hs) != 1 || !hs[0].Hypothesis || hs[0].HypEntries != 4 || len(hs[0].Env.Database.Lists[0].Records) != 4 {
		t.Fatalf("hypotheses = %+v", hs)
	}
	if hs[0].HypothesisNote() == "" {
		t.Fatalf("missing hypothesis note")
	}
}

func TestNormaliseFragment(t *testing.T) {
	cases := map[string]string{
		"abcd...ef01":    "abcd...ef01",
		"ABCD\u2026EF01": "abcd...ef01",
		"ABCDEF01":       "abcd...ef01",
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}
	for in, want := range cases {
		got, err := NormaliseFragment(in)
		if err != nil || got != want {
			t.Fatalf("NormaliseFragment(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "xyz", "abc...def", "abcd...ef0g"} {
		if _, err := NormaliseFragment(bad); err == nil {
			t.Fatalf("bad fragment %q accepted", bad)
		}
	}
	if !fragmentMatches("abcd...ef01", "abcd00000000000000000000000000000000000000000000000000000000ef01") {
		t.Fatalf("fragment match failed")
	}
	if fragmentMatches("abcd...ef01", "abcd00000000000000000000000000000000000000000000000000000000ef02") {
		t.Fatalf("fragment mismatch not detected")
	}
}

var _ = time.Now

func TestReferenceAndSealedTogetherAreExact(t *testing.T) {
	updates, pol, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	cur := vars["dbx"]
	present := PresentKeys(mustParse(cur))
	for _, p := range [][]byte{updates["dbx"][3], updates["dbx"][2], updates["dbx"][0]} {
		next, keys, _, _ := SimulateAppend(cur, mustParse(p), present)
		for _, k := range keys {
			present[k] = struct{}{}
		}
		cur = next
	}
	target := cur
	bl := &BitlockerReport{Schema: 1, Tool: "test", Volumes: []Volume{{Disk: 0, Partition: 3, Protectors: []Protector{{Type: 0x0100, TypeName: "TPM", HasTPM: true, Policy: &PolicyJSON{
		AuthPolicy: hexOf(pol.AuthPolicy), PCRDigest: hexOf(pol.PCRDigest), PCRBitmap: hexOf(pol.PCRBitmap), PCRs: []int{7, 11}, PolicyShapeOK: true,
	}}}}}}
	evDir := writeEvidence(t, vars, bl, "01")
	refDir := writeEvidence(t, map[string][]byte{"PK": vars["PK"], "KEK": vars["KEK"], "db": vars["db"], "dbx": target}, nil, "01")
	res, err := Solve(SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, ReferenceDir: refDir, MaxStates: 20000})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "exact" {
		t.Fatalf("snapshot + sealed digest should be exact, got %s (%s)", res.Status, res.Message)
	}
	m := res.Matches[0]
	hasRef, hasFull := false, false
	for _, e := range m.Evidence {
		if e == "reference" {
			hasRef = true
		}
		if e == "fullDigest" {
			hasFull = true
		}
	}
	if !hasRef || !hasFull || m.ComputedPCR7 == "" {
		t.Fatalf("expected reference + fullDigest evidence, got %v pcr7=%q", m.Evidence, m.ComputedPCR7)
	}
}

func TestReferenceSolvesKEKVariable(t *testing.T) {
	// A KEK update in the archive's kek folder, reached from a snapshot target.
	start := shaList(fakeRecord(0x50, 1))
	target := append(append([]byte{}, start...), shaList(fakeRecord(0x50, 2))...)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "kek"), 0o755); err != nil {
		t.Fatal(err)
	}
	raw := fakeUpdateBytes(shaList(fakeRecord(0x50, 1), fakeRecord(0x50, 2)))
	if err := os.WriteFile(filepath.Join(dir, "kek", "kek-update.bin"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	arch, err := LoadArchive(dir)
	if err != nil {
		t.Fatal(err)
	}
	res, err := arch.searchReference("KEK", start, target, 1000, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.solutions) != 1 || res.solutions[0].Variable != "KEK" || res.solutions[0].EndEventSHA256 == "" || len(res.solutions[0].Steps) != 1 {
		t.Fatalf("KEK reference solution wrong: %+v", res.solutions)
	}
	end, err := arch.replaySteps("KEK", start, res.solutions[0])
	if err != nil || !bytes.Equal(end, target) {
		t.Fatalf("KEK replay failed: %v", err)
	}
}

func TestExplicitHypothesisAcceptsFwupdName(t *testing.T) {
	recs := make([][]byte, 10)
	for i := range recs {
		recs[i] = fakeRecord(0x40, uint32(i))
	}
	dir := writeFakeArchive(t, map[string][][]byte{"dbx": {shaList(recs...)}})
	if err := os.Rename(filepath.Join(dir, "dbx", "ua.bin"), filepath.Join(dir, "dbx", "fwupd-DBXUpdate-20220999.x64.bin")); err != nil {
		t.Fatal(err)
	}
	arch, err := LoadArchive(dir)
	if err != nil {
		t.Fatal(err)
	}
	hs := BuildHypotheses(arch, "dbx", []ExplicitHypothesis{
		{Source: "DBXUpdate-20220999.x64.bin", Entries: 4},
		{Source: "fwupd-DBXUpdate-20220999.x64.bin", Entries: 4},
	}, true)
	if len(hs) != 1 || hs[0].HypEntries != 4 {
		t.Fatalf("hypothesis name matching failed: %d hypotheses", len(hs))
	}
}
