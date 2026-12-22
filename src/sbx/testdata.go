// SPDX-License-Identifier: MIT
package main

// Hidden command `sbx testdata --out DIR`: writes a deterministic synthetic
// fixture (evidence folders and an update archive) for the script tests in
// tests\scripts and the golden tests. Every byte is made here: no Microsoft
// file and no data from a real PC. The updates carry a 32-byte placeholder
// signature, so the engine loads them with "not checkable" warnings.

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

// FixtureInfo is fixture.json at the root of a generated fixture. Paths are
// relative to that root.
type FixtureInfo struct {
	Schema         int    `json:"schema"`
	Evidence       string `json:"evidence"`
	SealedEvidence string `json:"sealedEvidence"`
	Archive        string `json:"archive"`
	DbxFragment    string `json:"dbxFragment"`
	DbxFull        string `json:"dbxFull"`
	ObservedDbx    string `json:"observedDbxFragment"`
	DbxSteps       int    `json:"dbxSteps"`
}

// tdRecord is a synthetic 48-byte EFI_SIGNATURE_DATA: a 16-byte owner filled
// with owner and a SHA-256 derived from owner and seed.
func tdRecord(owner byte, seed uint32) []byte {
	out := make([]byte, 48)
	for i := 0; i < 16; i++ {
		out[i] = owner
	}
	sum := sha256.Sum256([]byte{owner, byte(seed), byte(seed >> 8), byte(seed >> 16), byte(seed >> 24)})
	copy(out[16:], sum[:])
	return out
}

// tdShaList is one EFI_SIGNATURE_LIST of SHA-256 records.
func tdShaList(records ...[]byte) []byte {
	l := List{Kind: guidSha256, Width: 48, Records: records}
	return l.Encode(records)
}

// tdAuth2 wraps payload in an EFI_VARIABLE_AUTHENTICATION_2 header with the
// given date and a 32-byte all-zero placeholder signature.
func tdAuth2(year uint16, month, day byte, payload []byte) []byte {
	stamp := make([]byte, 16)
	binary.LittleEndian.PutUint16(stamp[0:], year)
	stamp[2], stamp[3] = month, day
	sig := make([]byte, 32)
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

// tdAppend simulates firmware appending each payload in turn.
func tdAppend(start []byte, payloads ...[]byte) ([]byte, error) {
	cur := start
	db, err := ParseDatabase(cur)
	if err != nil {
		return nil, err
	}
	present := PresentKeys(db)
	for _, p := range payloads {
		pdb, err := ParseDatabase(p)
		if err != nil {
			return nil, err
		}
		next, keys, _, err := SimulateAppend(cur, pdb, present)
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			present[k] = struct{}{}
		}
		cur = next
	}
	return cur, nil
}

// fixtureSet is the in-memory form of a fixture.
type fixtureSet struct {
	Vars      map[string][]byte
	Archive   map[string][]byte // relative path (dbx\u1.bin) -> file bytes
	TargetDbx []byte
	Sealed    *SealedPolicy
}

const (
	tdSMBIOSUUID = "5E1F0C2A-0000-4000-8000-000000000001"
)

// buildFixtureSet computes the synthetic machine state and archive.
//
//	start dbx = records 0x30/1, 0x30/2
//	archive dbx\2024-u1.bin adds 0x31/1..3; dbx\2025-u2.bin adds 0x32/1..2;
//	db\2024-db1.bin adds one db entry.
//	target dbx = start + u1 + u2 (in that order).
func buildFixtureSet() (*fixtureSet, error) {
	vars := map[string][]byte{
		"PK":  tdShaList(tdRecord(0x10, 1)),
		"KEK": tdShaList(tdRecord(0x11, 1)),
		"db":  tdShaList(tdRecord(0x20, 1), tdRecord(0x20, 2)),
		"dbx": tdShaList(tdRecord(0x30, 1), tdRecord(0x30, 2)),
	}
	u1 := tdShaList(tdRecord(0x31, 1), tdRecord(0x31, 2), tdRecord(0x31, 3))
	u2 := tdShaList(tdRecord(0x32, 1), tdRecord(0x32, 2))
	d1 := tdShaList(tdRecord(0x21, 1))
	target, err := tdAppend(vars["dbx"], u1, u2)
	if err != nil {
		return nil, err
	}
	// Sealed policy over PCRs 7 and 11 for the target dbx, with db entry 2 as
	// the one boot authority (as the solver models it).
	dbObj, err := ParseDatabase(vars["db"])
	if err != nil {
		return nil, err
	}
	auth := dbObj.Lists[0].Records[1]
	afterDB := PrefixAfterDB([]byte{1}, vars["PK"], vars["KEK"], vars["db"])
	pcr7 := ExtendPCR(AfterDBXAndSeparator(afterDB, target), AuthorityDigest(auth))
	buf := make([]byte, 64)
	copy(buf[:32], pcr7[:])
	sum := sha256.Sum256(buf)
	pol := &SealedPolicy{PCRDigest: sum[:], PCRBitmap: []byte{0x80, 0x08}}
	pol.AuthPolicy = pol.ExpectedPolicy()
	return &fixtureSet{
		Vars: vars,
		Archive: map[string][]byte{
			filepath.Join("dbx", "2024-u1.bin"): tdAuth2(2024, 5, 6, u1),
			filepath.Join("dbx", "2025-u2.bin"): tdAuth2(2025, 2, 11, u2),
			filepath.Join("db", "2024-db1.bin"): tdAuth2(2024, 8, 13, d1),
		},
		TargetDbx: target,
		Sealed:    pol,
	}, nil
}

// writeFixtureEvidence writes one evidence folder: collect.json (schema 2),
// export\<var> and, when bl is not nil, bitlocker.json.
func writeFixtureEvidence(dir string, vars map[string][]byte, bl *BitlockerReport) error {
	if err := os.MkdirAll(filepath.Join(dir, "export"), 0o755); err != nil {
		return err
	}
	sys := SMBIOSInfo{
		BIOSVendor: "Synthetic", BIOSVersion: "1.0.0", BIOSReleaseDate: "01/01/2026",
		Manufacturer: "Synthetic", Product: "Fixture PC", Serial: "SYN0001", UUID: tdSMBIOSUUID,
	}
	info := CollectInfo{
		Schema: 2, Tool: "sbx testdata", Kind: "collect", CollectedAt: "2026-01-01T00:00:00Z",
		Host: "MININT-FIXTURE", WinRE: true, Architecture: "x64", System: sys,
		MachineID:         machineIDFromSMBIOS(sys),
		SecureBootPresent: true, SecureBootEnabled: true, SecureBootHex: "01",
		SetupModePresent: true, SetupModeValue: 0,
		Variables: map[string]*VarSummary{},
	}
	for _, name := range secureBootVars {
		data, ok := vars[name]
		if !ok {
			info.Variables[name] = &VarSummary{Present: false}
			continue
		}
		if err := writeFileAtomic(filepath.Join(dir, "export", name), data); err != nil {
			return err
		}
		sum := SummariseVariable(name, data)
		sum.File = filepath.ToSlash(filepath.Join("export", name))
		info.Variables[name] = sum
	}
	if bl != nil {
		info.Bitlocker = &BitlockerSummary{Volumes: len(bl.Volumes), TPMProtectors: len(bl.Volumes), WithPolicy: len(bl.Volumes)}
		if err := WriteBitlockerReport(filepath.Join(dir, "bitlocker.json"), bl); err != nil {
			return err
		}
	}
	return writeJSONAtomic(filepath.Join(dir, "collect.json"), &info)
}

// buildFixture writes the fixture under outDir, which must be new or empty:
//
//	evidence\         collect.json + export, no bitlocker.json (screen hashes needed)
//	evidence-sealed\  the same plus bitlocker.json with a sealed PCR 7+11 policy
//	archive\dbx, archive\db
//	fixture.json
func buildFixture(outDir string) (*FixtureInfo, error) {
	if entries, err := os.ReadDir(outDir); err == nil && len(entries) > 0 {
		return nil, fmt.Errorf("%s is not empty", outDir)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	fs, err := buildFixtureSet()
	if err != nil {
		return nil, err
	}
	for rel, data := range fs.Archive {
		p := filepath.Join(outDir, "archive", rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return nil, err
		}
		if err := writeFileAtomic(p, data); err != nil {
			return nil, err
		}
	}
	if err := writeFixtureEvidence(filepath.Join(outDir, "evidence"), fs.Vars, nil); err != nil {
		return nil, err
	}
	pol := fs.Sealed
	bl := &BitlockerReport{Schema: 1, Tool: "sbx testdata", ScannedAt: "2026-01-01T00:00:00Z", Disks: 1, Volumes: []Volume{{
		Disk: 0, Partition: 3, Offset: 1048576, Size: 1 << 34, DriveLetters: []string{"C"},
		Protectors: []Protector{{Type: 0x0100, TypeName: "TPM", HasTPM: true, Policy: &PolicyJSON{
			AuthPolicy: hexOf(pol.AuthPolicy), PCRDigest: hexOf(pol.PCRDigest), PCRBitmap: hexOf(pol.PCRBitmap),
			PCRs: pol.PCRs(), PolicyShapeOK: true,
		}}},
	}}}
	if err := writeFixtureEvidence(filepath.Join(outDir, "evidence-sealed"), fs.Vars, bl); err != nil {
		return nil, err
	}
	full := eventHex("dbx", fs.TargetDbx)
	obs := eventHex("dbx", fs.Vars["dbx"])
	if full == "" || obs == "" {
		return nil, errors.New("could not compute the dbx event digest")
	}
	fi := &FixtureInfo{
		Schema:         1,
		Evidence:       "evidence",
		SealedEvidence: "evidence-sealed",
		Archive:        "archive",
		DbxFragment:    full[:4] + "..." + full[len(full)-4:],
		DbxFull:        full,
		ObservedDbx:    obs[:4] + "..." + obs[len(obs)-4:],
		DbxSteps:       2,
	}
	if err := writeJSONAtomic(filepath.Join(outDir, "fixture.json"), fi); err != nil {
		return nil, err
	}
	return fi, nil
}

// cmdTestdata is the hidden `sbx testdata --out DIR` command.
func cmdTestdata(args []string) int {
	fs := flag.NewFlagSet("testdata", flag.ContinueOnError)
	out := fs.String("out", "", "new or empty folder for the synthetic fixture")
	if !parseFlags(fs, args) {
		return 1
	}
	if *out == "" {
		fmt.Fprintln(os.Stderr, "ERROR: --out is required")
		return 1
	}
	abs, err := filepath.Abs(*out)
	if err == nil {
		*out = abs
	}
	fi, err := buildFixture(*out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		return 1
	}
	fmt.Printf("TESTDATA: %s\n", *out)
	fmt.Printf("TESTDATA_DBX: %s (%s)\n", fi.DbxFragment, fi.DbxFull)
	return 0
}
