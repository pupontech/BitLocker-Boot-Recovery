// SPDX-License-Identifier: MIT
package main

// Native Go fuzz targets for the parsers that read untrusted bytes (W9).
// Property for every target: no panic and no huge allocation on any input.
// ParseDatabase also has a round-trip property. The seed corpus runs as part
// of the normal `go test`; run one target with, for example:
//   go test -run '^$' -fuzz FuzzParseDatabase -fuzztime 30s .
// FuzzCheckAuth2 lives in authverify_test.go.

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"testing"
)

// fuzzMaxInput caps every fuzz input so one iteration stays fast.
const fuzzMaxInput = 64 << 10

// fuzzSealedPolicy is the synthetic PCR 7 + 11 policy of synthUpdates.
func fuzzSealedPolicy() *SealedPolicy {
	_, pol, _ := synthUpdates()
	return pol
}

// fuzzSignedUpdates returns signed Auth2 updates built with the authverify test
// helpers: one plain, one with signed attributes, a ContentInfo wrapper and a
// subject key identifier.
func fuzzSignedUpdates(f *testing.F) (updates [][]byte, kekCert *x509.Certificate) {
	if fuzzSigned.kek == nil {
		kek := newRSAID(f, "Fuzz KEK", nil, 0)
		signer := newRSAID(f, "Fuzz Signer", kek, 0)
		payload := shaList(fakeRecord(0x44, 1))
		fuzzSigned.updates = [][]byte{
			signAuth2(f, signer, "dbx", payload, signOptions{}),
			signAuth2(f, signer, "db", payload, signOptions{signedAttrs: true, wrapped: true, keyID: true}),
		}
		fuzzSigned.kek = kek.cert
	}
	return fuzzSigned.updates, fuzzSigned.kek
}

// fuzzSigned caches the signed seeds: RSA key generation is the slow part of
// the seed corpus. Fuzz targets run one after another, so no lock is needed.
var fuzzSigned struct {
	updates [][]byte
	kek     *x509.Certificate
}

// x509List is a one-entry X.509 signature list (owner GUID zero), as
// kekWithCert builds without needing a *testing.T.
func x509List(cert *x509.Certificate) []byte {
	rec := append(make([]byte, 16), cert.Raw...)
	return List{Kind: guidX509, Width: len(rec), Records: [][]byte{rec}}.Encode(nil)
}

func FuzzParseDatabase(f *testing.F) {
	r1, r2, r3 := fakeRecord(0x30, 1), fakeRecord(0x30, 2), fakeRecord(0x30, 3)
	two := shaList(r1, r2)
	f.Add(two)
	f.Add(shaList(r3))
	f.Add(append(append([]byte{}, two...), shaList(r3)...))
	f.Add(fakeBaseVars()["PK"])
	_, kekCert := fuzzSignedUpdates(f)
	f.Add(x509List(kekCert))
	f.Add(append(x509List(kekCert), two...))
	f.Add(two[:27])                 // truncated header
	f.Add(two[:len(two)-1])         // truncated record
	f.Add(append(two, 0))           // trailing byte
	f.Add([]byte{})                 // empty
	bad := append([]byte{}, two...) // width zero
	binary.LittleEndian.PutUint32(bad[24:], 0)
	f.Add(bad)
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > fuzzMaxInput {
			t.Skip()
		}
		db, err := ParseDatabase(data)
		if err != nil {
			return
		}
		_ = db.Counts()
		_ = db.TotalEntries()
		if db.Supported() != nil {
			return
		}
		var re []byte
		for _, l := range db.Lists {
			re = append(re, l.Encode(l.Records)...)
		}
		if !bytes.Equal(re, data) {
			t.Fatalf("re-encoding %d lists gives %d bytes, input was %d", len(db.Lists), len(re), len(data))
		}
		again, err := ParseDatabase(re)
		if err != nil {
			t.Fatalf("re-encoded database does not parse: %v", err)
		}
		a, b := db.Counts(), again.Counts()
		if len(a) != len(b) {
			t.Fatalf("list count changed: %v -> %v", a, b)
		}
		for i := range a {
			if a[i] != b[i] {
				t.Fatalf("entry counts changed: %v -> %v", a, b)
			}
		}
	})
}

func FuzzSplitUpdate(f *testing.F) {
	updates, _, _ := synthUpdates()
	for _, p := range updates["dbx"] {
		f.Add(fakeUpdateBytes(p))
	}
	signed, _ := fuzzSignedUpdates(f)
	for _, u := range signed {
		f.Add(u)
	}
	u := fakeUpdateBytes(shaList(fakeRecord(0x30, 1)))
	f.Add(u[:40])
	f.Add(u[:len(u)-1])
	short := append([]byte{}, u...)
	binary.LittleEndian.PutUint32(short[16:], 0xFFFFFFF0) // length past the end
	f.Add(short)
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > fuzzMaxInput {
			t.Skip()
		}
		env, err := SplitUpdate(data)
		if err != nil {
			return
		}
		if env.Database == nil {
			t.Fatal("SplitUpdate returned no database and no error")
		}
		again, err := ParseDatabase(env.Payload)
		if err != nil {
			t.Fatalf("envelope payload does not re-parse: %v", err)
		}
		if again.TotalEntries() != env.Database.TotalEntries() {
			t.Fatalf("entry count changed on re-parse")
		}
		_, _ = ParseSignerIssuer(env.Signature)
	})
}

func FuzzParseSignerIssuer(f *testing.F) {
	signed, _ := fuzzSignedUpdates(f)
	for _, u := range signed {
		env, err := SplitUpdate(u)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(env.Signature)
		f.Add(env.Signature[:len(env.Signature)/2])
	}
	f.Add([]byte{0x30, 0x80})
	f.Add([]byte{0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > fuzzMaxInput {
			t.Skip()
		}
		_, _ = ParseSignerIssuer(data)
	})
}

func FuzzParseFveEntries(f *testing.F) {
	vol := buildFveVolume(fuzzSealedPolicy())
	meta := vol[0x1000+64:]
	size := int(binary.LittleEndian.Uint32(meta[0:]))
	entries := meta[48:size]
	f.Add(entries)
	f.Add(entries[:len(entries)/2])
	f.Add(entries[8:])
	f.Add([]byte{8, 0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > fuzzMaxInput {
			t.Skip()
		}
		var v Volume
		_ = parseFveEntries(data, &v)
	})
}

func FuzzParseTpmEncoded(f *testing.F) {
	pol := fuzzSealedPolicy()
	full := buildTpmPayload(pol.AuthPolicy, pol.PCRDigest, pol.PCRBitmap)
	f.Add(full)
	f.Add(buildTpmPayload(pol.AuthPolicy, pol.PCRDigest, []byte{0x80}))
	f.Add(buildTpmPayload(pol.AuthPolicy, pol.PCRDigest, []byte{0x80, 0x01}))
	f.Add(full[:len(full)-1])
	f.Add([]byte{0, 1})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > fuzzMaxInput {
			t.Skip()
		}
		p, err := ParseTpmEncoded(data)
		if err != nil || p == nil {
			return
		}
		_ = p.SupportedSelection()
		_ = p.PCRs()
		_ = p.Matches([32]byte{})
		_ = p.Matches(sha256.Sum256(data))
	})
}

func FuzzPartitionsOf(f *testing.F) {
	mbr := make([]byte, 400*512)
	putBootRecord(mbr, 0, mbrEntry{0x07, 10, 20}, mbrEntry{0x05, 100, 300})
	putBootRecord(mbr, 100, mbrEntry{0x07, 2, 40}, mbrEntry{0x05, 50, 60})
	putBootRecord(mbr, 150, mbrEntry{0x07, 3, 30})
	f.Add(mbr[:fuzzMaxInput], uint8(0))
	gpt := make([]byte, 8*512)
	putBootRecord(gpt, 0, mbrEntry{0xEE, 1, 100})
	copy(gpt[512:], "EFI PART")
	binary.LittleEndian.PutUint64(gpt[512+72:], 2)   // entry LBA
	binary.LittleEndian.PutUint32(gpt[512+80:], 4)   // entries
	binary.LittleEndian.PutUint32(gpt[512+84:], 128) // entry size
	e := gpt[1024:]
	e[0] = 1
	binary.LittleEndian.PutUint64(e[32:], 34)
	binary.LittleEndian.PutUint64(e[40:], 99)
	f.Add(gpt, uint8(0))
	f.Add(gpt, uint8(1))
	f.Add([]byte{}, uint8(0))
	f.Fuzz(func(t *testing.T, data []byte, mode uint8) {
		if len(data) > fuzzMaxInput {
			data = data[:fuzzMaxInput]
		}
		sector := uint64(512)
		if mode&1 == 1 {
			sector = 4096
		}
		disk := data
		if len(disk) < 1024 {
			disk = make([]byte, 1024)
			copy(disk, data)
		}
		dr := diskReader{r: bytes.NewReader(disk), sector: sector}
		parts, err := partitionsOf(dr)
		if err == nil && len(parts) > 4096+128 {
			t.Fatalf("%d partitions from %d bytes", len(parts), len(disk))
		}
	})
}

// fuzzTcgLog is a minimal crypto-agile event log: the Spec ID header event with
// one SHA-256 bank, then one event per digest given.
func fuzzTcgLog(digests ...[32]byte) []byte {
	spec := make([]byte, 0, 64)
	spec = append(spec, []byte("Spec ID Event03\x00")...)
	spec = binary.LittleEndian.AppendUint32(spec, 0)    // platform class
	spec = append(spec, 0, 2, 0, 2)                     // version 2.0, uintn size 2
	spec = binary.LittleEndian.AppendUint32(spec, 1)    // one algorithm
	spec = binary.LittleEndian.AppendUint16(spec, 0x0B) // SHA-256
	spec = binary.LittleEndian.AppendUint16(spec, 32)
	spec = append(spec, 0) // vendor info size
	out := make([]byte, 0, 256)
	out = binary.LittleEndian.AppendUint32(out, 0) // PCR
	out = binary.LittleEndian.AppendUint32(out, 3) // EV_NO_ACTION
	out = append(out, make([]byte, 20)...)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(spec)))
	out = append(out, spec...)
	for i, d := range digests {
		out = binary.LittleEndian.AppendUint32(out, 7)
		out = binary.LittleEndian.AppendUint32(out, 0x80000001) // EV_EFI_VARIABLE_DRIVER_CONFIG
		out = binary.LittleEndian.AppendUint32(out, 1)
		out = binary.LittleEndian.AppendUint16(out, 0x0B)
		out = append(out, d[:]...)
		data := []byte{byte(i), 1, 2, 3}
		out = binary.LittleEndian.AppendUint32(out, uint32(len(data)))
		out = append(out, data...)
	}
	return out
}

func FuzzParseLog(f *testing.F) {
	one := fuzzTcgLog(sha256.Sum256([]byte("a")))
	if ev, err := ParseLog(one); err != nil || len(ev) != 1 {
		f.Fatalf("seed log does not parse: %d events, %v", len(ev), err)
	}
	f.Add(one)
	f.Add(fuzzTcgLog(sha256.Sum256([]byte("a")), sha256.Sum256([]byte("b")), SeparatorDigest()))
	f.Add(fuzzTcgLog())
	f.Add(one[:len(one)-3])
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > fuzzMaxInput {
			t.Skip()
		}
		events, err := ParseLog(data)
		if err == nil && len(events) > len(data)/12+1 {
			t.Fatalf("%d events from %d bytes", len(events), len(data))
		}
	})
}

// fuzzSMBIOSTable is a raw SMBIOS firmware table (8-byte header) with a type 1
// structure carrying two strings, a type 2 with none, and the end marker.
func fuzzSMBIOSTable() []byte {
	var data []byte
	data = append(data, 1, 8, 1, 0, 1, 2, 0, 0) // type 1, len 8, handle 1, strings 1 and 2
	data = append(data, []byte("Vendor\x00Model\x00\x00")...)
	data = append(data, 2, 4, 2, 0, 0, 0) // type 2, no strings
	data = append(data, 127, 4, 3, 0, 0, 0)
	head := []byte{0, 3, 4, 0}
	head = binary.LittleEndian.AppendUint32(head, uint32(len(data)))
	return append(head, data...)
}

func FuzzParseSMBIOS(f *testing.F) {
	table := fuzzSMBIOSTable()
	if s := parseSMBIOS(table); len(s) != 3 || s[0].str(2) != "Model" {
		f.Fatalf("seed table parse: %+v", s)
	}
	f.Add(table)
	f.Add(table[:len(table)-4])
	f.Add([]byte{0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > fuzzMaxInput {
			t.Skip()
		}
		for _, s := range parseSMBIOS(data) {
			for i := byte(0); i < 6; i++ {
				_ = s.str(i)
			}
			_ = s.str(255)
		}
	})
}

func FuzzNormaliseFragment(f *testing.F) {
	for _, s := range []string{
		"abcd...ef01", "ABCD\u2026EF01", "ABCDEF01",
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"", "xyz", "abc...def", "abcd...ef0g", " abcd ... ef01 ", "\u2026\u2026",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > fuzzMaxInput {
			t.Skip()
		}
		got, err := NormaliseFragment(s)
		if err != nil {
			return
		}
		again, err := NormaliseFragment(got)
		if err != nil || again != got {
			t.Fatalf("NormaliseFragment is not idempotent: %q -> %q -> %q (%v)", s, got, again, err)
		}
	})
}
