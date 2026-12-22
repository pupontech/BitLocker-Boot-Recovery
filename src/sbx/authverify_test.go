// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// rsaID is a certificate with its private key.
type rsaID struct {
	cert *x509.Certificate
	key  *rsa.PrivateKey
}

var testSerial int64 = 100

// newRSAID makes a certificate issued by parent, or self-signed when parent is nil.
// The validity period is in the past on purpose: firmware ignores it.
func newRSAID(t testing.TB, cn string, parent *rsaID, alg x509.SignatureAlgorithm) *rsaID {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	testSerial++
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(testSerial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Date(2010, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2011, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA:                  true,
		BasicConstraintsValid: true,
		SubjectKeyId:          big.NewInt(testSerial).Bytes(),
		SignatureAlgorithm:    alg,
	}
	issuer, issuerKey := tmpl, key
	if parent != nil {
		issuer, issuerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &rsaID{cert, key}
}

type signOptions struct {
	attrs       uint32 // 0 = 0x67
	signedAttrs bool
	keyID       bool // name the signer by subjectKeyIdentifier
	wrapped     bool // ContentInfo around the SignedData
	digestOID   asn1.ObjectIdentifier
	extraCerts  []*x509.Certificate
}

func derAlg(t testing.TB, oid asn1.ObjectIdentifier) []byte {
	t.Helper()
	return derOf(t, pkix.AlgorithmIdentifier{Algorithm: oid, Parameters: asn1.NullRawValue})
}

func derOf(t testing.TB, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// signAuth2 builds a really signed Auth2 update for a variable.
func signAuth2(t testing.TB, id *rsaID, variable string, payload []byte, o signOptions) []byte {
	t.Helper()
	if o.attrs == 0 {
		o.attrs = 0x67
	}
	if o.digestOID == nil {
		o.digestOID = oidSHA256
	}
	var stamp [16]byte
	binary.LittleEndian.PutUint16(stamp[0:], 2024)
	stamp[2], stamp[3] = 5, 6
	// Built here by hand, not with auth2SignedContent, so the test does not
	// repeat a mistake of the code under test.
	guid := guidSecurity
	if variable == "KEK" || variable == "PK" {
		guid = guidGlobal
	}
	var content []byte
	for _, c := range []byte(variable) {
		content = append(content, c, 0)
	}
	content = append(content, guid[:]...)
	content = append(content, byte(o.attrs), 0, 0, 0)
	content = append(content, stamp[:]...)
	content = append(content, payload...)
	digest := sha256.Sum256(content)

	oidData := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	var attrField []byte
	if o.signedAttrs {
		ctype := derWrap(0x30, append(derOf(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}), derWrap(0x31, derOf(t, oidData))...))
		mdigest := derWrap(0x30, append(derOf(t, oidAttrMessageHash), derWrap(0x31, derWrap(0x04, digest[:]))...))
		body := append(append([]byte{}, ctype...), mdigest...)
		attrField = derWrap(0xa0, body)
		digest = sha256.Sum256(derWrap(0x31, body))
	}
	sig, err := rsa.SignPKCS1v15(rand.Reader, id.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sid := derWrap(0x30, append(append([]byte{}, id.cert.RawIssuer...), derOf(t, id.cert.SerialNumber)...))
	if o.keyID {
		sid = derWrap(0x80, id.cert.SubjectKeyId)
	}
	signerInfo := derWrap(0x30, bytes.Join([][]byte{derOf(t, 1), sid, derAlg(t, o.digestOID), attrField, derAlg(t, oidRSAEncryption), derWrap(0x04, sig)}, nil))
	certs := append([]byte{}, id.cert.Raw...)
	for _, c := range o.extraCerts {
		certs = append(certs, c.Raw...)
	}
	sd := derWrap(0x30, bytes.Join([][]byte{
		derOf(t, 1), derWrap(0x31, derAlg(t, o.digestOID)), derWrap(0x30, derOf(t, oidData)), derWrap(0xa0, certs), derWrap(0x31, signerInfo),
	}, nil))
	if o.wrapped {
		sd = derWrap(0x30, append(derOf(t, oidCMSSignedData), derWrap(0xa0, sd)...))
	}
	out := append([]byte{}, stamp[:]...)
	out = binary.LittleEndian.AppendUint32(out, uint32(24+len(sd)))
	out = append(out, 0x00, 0x02, 0xF1, 0x0E)
	out = append(out, guidPkcs7[:]...)
	out = append(out, sd...)
	return append(out, payload...)
}

func certDatabase(certs ...*x509.Certificate) []byte {
	var out []byte
	for i, c := range certs {
		rec := append(bytes.Repeat([]byte{byte(i + 1)}, 16), c.Raw...)
		out = append(out, List{Kind: guidX509, Width: len(rec), Records: [][]byte{rec}}.Encode(nil)...)
	}
	return out
}

func mustCheck(t testing.TB, raw []byte, trust ...*x509.Certificate) *AuthCheck {
	t.Helper()
	c, err := CheckAuth2(raw, trust)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCheckAuth2Synthetic(t *testing.T) {
	kek := newRSAID(t, "Test KEK", nil, 0)
	signer := newRSAID(t, "Test Signer", kek, 0)
	// Same name as the real KEK, different key: must not be accepted by name.
	impostor := newRSAID(t, "Test KEK", nil, 0)
	payload := shaList(fakeRecord(0x40, 1), fakeRecord(0x40, 2))

	for _, o := range []signOptions{
		{}, {signedAttrs: true}, {keyID: true}, {wrapped: true}, {signedAttrs: true, keyID: true, wrapped: true}, {attrs: 0x27}, {attrs: 0x27, signedAttrs: true},
	} {
		t.Run(fmt.Sprintf("attrs=%x,signedAttrs=%v,keyID=%v,wrapped=%v", o.attrs, o.signedAttrs, o.keyID, o.wrapped), func(t *testing.T) {
			wantAttrs := o.attrs
			if wantAttrs == 0 {
				wantAttrs = 0x67
			}
			for _, variable := range []string{"dbx", "db", "KEK", "PK"} {
				c := mustCheck(t, signAuth2(t, signer, variable, payload, o), kek.cert)
				if c.SignedFor != variable || c.Attributes != wantAttrs || !c.Checkable || !c.SigOK || c.ChainsTo != sha256Hex(kek.cert.Raw) || c.Reason != "" {
					t.Fatalf("good %s update: %+v", variable, c)
				}
				if c.Signer != "Test Signer" || c.Issuer != "Test KEK" {
					t.Fatalf("names: %+v", c)
				}
			}
			good := signAuth2(t, signer, "dbx", payload, o)

			if c := mustCheck(t, good); !c.SigOK || c.SignedFor != "dbx" || c.ChainsTo != "" || c.ChainCheckable {
				t.Fatalf("no trust list: %+v", c)
			}
			// The payload's last byte, and a byte of the timestamp.
			for name, at := range map[string]int{"payload": len(good) - 1, "timestamp": 3} {
				bad := append([]byte{}, good...)
				bad[at] ^= 1
				if c := mustCheck(t, bad, kek.cert); !c.Checkable || c.SigOK || c.SignedFor != "" || c.Reason == "" {
					t.Fatalf("altered %s: %+v", name, c)
				}
			}
			if c := mustCheck(t, good, impostor.cert); !c.SigOK || c.ChainsTo != "" || !c.Checkable || !c.ChainCheckable || !strings.Contains(c.Reason, "does not lead to") {
				t.Fatalf("KEK with the same name and another key: %+v", c)
			}
		})
	}

	t.Run("damaged signature value", func(t *testing.T) {
		// The digest still matches through the attribute; the RSA value does not.
		raw := signAuth2(t, signer, "dbx", payload, signOptions{signedAttrs: true})
		raw[len(raw)-len(payload)-1] ^= 1
		if c := mustCheck(t, raw, kek.cert); !c.Checkable || c.SigOK || c.SignedFor != "dbx" || !strings.Contains(c.Reason, "RSA signature") {
			t.Fatalf("%+v", c)
		}
	})
	t.Run("signer is itself the trusted certificate", func(t *testing.T) {
		if c := mustCheck(t, signAuth2(t, kek, "dbx", payload, signOptions{}), kek.cert); c.ChainsTo != sha256Hex(kek.cert.Raw) {
			t.Fatalf("%+v", c)
		}
	})
	t.Run("chain through an intermediate", func(t *testing.T) {
		mid := newRSAID(t, "Middle", kek, 0)
		leaf := newRSAID(t, "Leaf", mid, 0)
		if c := mustCheck(t, signAuth2(t, leaf, "dbx", payload, signOptions{extraCerts: []*x509.Certificate{mid.cert}}), kek.cert); c.ChainsTo != sha256Hex(kek.cert.Raw) {
			t.Fatalf("with the intermediate: %+v", c)
		}
		if c := mustCheck(t, signAuth2(t, leaf, "dbx", payload, signOptions{}), kek.cert); c.ChainsTo != "" || !c.SigOK {
			t.Fatalf("without the intermediate: %+v", c)
		}
	})
	t.Run("SHA-1 digest is not checkable", func(t *testing.T) {
		sha1OID := asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
		if c := mustCheck(t, signAuth2(t, signer, "dbx", payload, signOptions{digestOID: sha1OID}), kek.cert); c.Checkable || c.SigOK || c.Signer != "Test Signer" || c.Reason == "" {
			t.Fatalf("SHA-1 digest: %+v", c)
		}
	})
	t.Run("SHA-1 certificate link is checked", func(t *testing.T) {
		// Certificate.CheckSignature accepts SHA-1, as firmware does.
		old := newRSAID(t, "Old Signer", kek, x509.SHA1WithRSA)
		if c := mustCheck(t, signAuth2(t, old, "dbx", payload, signOptions{}), kek.cert); !c.Checkable || c.ChainsTo != sha256Hex(kek.cert.Raw) {
			t.Fatalf("%+v", c)
		}
	})
	t.Run("MD5 certificate link is not checkable", func(t *testing.T) {
		// Relabel sha256WithRSA (...1.1.11) as md5WithRSA (...1.1.4); Go refuses MD5.
		oid := derOf(t, oidSHA256WithRSA)
		md5 := append([]byte{}, oid...)
		md5[len(md5)-1] = 4
		cert, err := x509.ParseCertificate(bytes.ReplaceAll(signer.cert.Raw, oid, md5))
		if err != nil {
			t.Fatal(err)
		}
		c := mustCheck(t, signAuth2(t, &rsaID{cert, signer.key}, "dbx", payload, signOptions{}), kek.cert)
		if c.Checkable || c.ChainCheckable || !c.SigOK || c.SignedFor != "dbx" || c.ChainsTo != "" || !strings.Contains(c.Reason, "MD5") {
			t.Fatalf("%+v", c)
		}
	})
	t.Run("not SignedData", func(t *testing.T) {
		if c := mustCheck(t, fakeUpdateBytes(payload), kek.cert); c.Checkable || c.Reason == "" {
			t.Fatalf("%+v", c)
		}
		if _, err := CheckAuth2([]byte("not an update"), nil); err == nil {
			t.Fatal("garbage accepted")
		}
	})
}

func TestCheckAuth2RealFiles(t *testing.T) {
	if _, err := os.Stat("../../archive/dbx/fwupd-DBXUpdate-20220812.x64.bin"); err != nil {
		t.Skip("local update archive not built")
	}
	for _, variable := range []string{"dbx", "db"} {
		files, _ := filepath.Glob(filepath.Join("../../archive", variable, "*.bin"))
		for _, f := range files {
			raw, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			c := mustCheck(t, raw)
			t.Logf("%s/%s: %+v", variable, filepath.Base(f), *c)
			// Files copied from this PC's Windows folder vary; only log those.
			if strings.HasPrefix(filepath.Base(f), "fwupd-") && (!c.Checkable || !c.SigOK || c.SignedFor != variable) {
				t.Errorf("%s: %+v", f, *c)
			}
		}
	}
}

func TestTrustCertificates(t *testing.T) {
	a := newRSAID(t, "A", nil, 0).cert
	b := newRSAID(t, "B", nil, 0).cert
	// One list with a padded record, one plain list, one hash list in between.
	padded := append(append(make([]byte, 16), a.Raw...), 0, 0, 0)
	raw := List{Kind: guidX509, Width: len(padded), Records: [][]byte{padded}}.Encode(nil)
	raw = append(raw, shaList(fakeRecord(1, 1))...)
	raw = append(raw, certDatabase(b)...)
	got := TrustCertificates(raw)
	if len(got) != 2 || !got[0].Equal(a) || !got[1].Equal(b) {
		t.Fatalf("got %d certificates", len(got))
	}
	if _, unusable := readTrustDatabase(raw); unusable != 1 {
		t.Fatalf("unusable = %d", unusable)
	}
	if TrustCertificates(nil) != nil || TrustCertificates([]byte("junk")) != nil {
		t.Fatal("junk gave certificates")
	}
}

func TestArchiveDropsFileSignedForOtherVariable(t *testing.T) {
	signer := newRSAID(t, "Signer", nil, 0)
	dir := t.TempDir()
	write := func(folder, name string, raw []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(dir, folder), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, folder, name), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	payload := func(seed uint32) []byte { return shaList(fakeRecord(0x41, seed)) }
	write("dbx", "good.bin", signAuth2(t, signer, "dbx", payload(1), signOptions{}))
	write("dbx", "for-db.bin", signAuth2(t, signer, "db", payload(2), signOptions{}))
	broken := signAuth2(t, signer, "dbx", payload(3), signOptions{signedAttrs: true})
	broken[len(broken)-len(payload(3))-1] ^= 1
	write("dbx", "broken.bin", broken)
	altered := signAuth2(t, signer, "dbx", payload(4), signOptions{})
	altered[len(altered)-1] ^= 1
	write("dbx", "altered.bin", altered)
	write("dbx", "opaque.bin", fakeUpdateBytes(payload(5)))
	write("kek", "kek.bin", signAuth2(t, signer, "KEK", payload(6), signOptions{}))

	arch, err := LoadArchive(dir)
	if err != nil {
		t.Fatal(err)
	}
	arch.ApplyAuthRules()
	var kept []string
	for _, u := range arch.ByVar["dbx"] {
		kept = append(kept, u.Base)
	}
	if strings.Join(kept, " ") != "altered.bin good.bin opaque.bin" || len(arch.ByVar["kek"]) != 1 {
		t.Fatalf("kept %v, kek %d; warnings %v", kept, len(arch.ByVar["kek"]), arch.Warnings)
	}
	if arch.Lookup["dbx/for-db.bin"] != nil || arch.AuthFor("for-db.bin") != nil {
		t.Fatal("a dropped file is still reachable")
	}
	joined := strings.Join(arch.Warnings, "\n")
	for _, want := range []string{
		"dbx/for-db.bin: skipped: signed for db, not dbx",
		"dbx/broken.bin: skipped: signature does not verify",
		"dbx/altered.bin: signature mismatch",
		"dbx/opaque.bin: signature not checkable",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("no warning %q in:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "good.bin") || strings.Contains(joined, "kek.bin") {
		t.Errorf("a good file has a warning:\n%s", joined)
	}
	if c := arch.AuthFor("dbx/good.bin"); c == nil || !c.SigOK || arch.AuthFor("good.bin") == nil {
		t.Fatalf("AuthFor: %+v", c)
	}
}

type kitVarSpec struct {
	variable string
	start    []byte
	steps    [][]byte
}

// writeSignedKit writes a kit folder whose plan.json is consistent with its files.
func writeSignedKit(t *testing.T, expect map[string][]byte, specs ...kitVarSpec) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	plan := &KitPlan{Schema: 1, Tool: "test", SolveStatus: "exact", Expect: map[string]KitExpect{}}
	for name, raw := range expect {
		file := "expect-" + name + ".bin"
		write(file, raw)
		plan.Expect[name] = KitExpect{File: file, SHA256: sha256Hex(raw), Bytes: len(raw)}
	}
	n := 0
	for _, s := range specs {
		kv := KitVar{Variable: s.variable, FirmwareName: firmwareNameFor(s.variable), StartFile: "start-" + s.variable + ".bin", StartSHA256: sha256Hex(s.start), StartSize: len(s.start), TargetFile: "target-" + s.variable + ".bin"}
		write(kv.StartFile, s.start)
		cur := s.start
		for _, raw := range s.steps {
			env, err := SplitUpdate(raw)
			if err != nil {
				t.Fatal(err)
			}
			cur = applySynth(t, cur, env.Payload)
			n++
			st := KitStep{Index: n, File: fmt.Sprintf("%02d-step.bin", n), SourceSHA256: sha256Hex(raw), SizeAfter: len(cur), SHA256After: sha256Hex(cur)}
			write(st.File, raw)
			kv.Steps = append(kv.Steps, st)
		}
		kv.TargetSHA256, kv.TargetSize = sha256Hex(cur), len(cur)
		write(kv.TargetFile, cur)
		plan.Variables = append(plan.Variables, kv)
	}
	if err := WriteJSON(filepath.Join(dir, "plan.json"), plan); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestKitCheckDetectsSwappedStep(t *testing.T) {
	pk := newRSAID(t, "Test PK", nil, 0)
	kek := newRSAID(t, "Test KEK", nil, 0)
	newKEK := newRSAID(t, "Test KEK 2", nil, 0)
	signer := newRSAID(t, "Signer", kek, 0)
	newSigner := newRSAID(t, "Signer 2", newKEK, 0)
	pkRaw, kekRaw := certDatabase(pk.cert), certDatabase(kek.cert)
	start := shaList(fakeRecord(0x42, 1))
	sign := func(id *rsaID, variable string, seed uint32) []byte {
		return signAuth2(t, id, variable, shaList(fakeRecord(0x42, seed)), signOptions{})
	}
	expect := func(t *testing.T, dir, trustFrom string, code int, parts ...string) {
		t.Helper()
		got, msg := RunKitCheck(dir, trustFrom)
		if got != code {
			t.Fatalf("exit %d, want %d: %s", got, code, msg)
		}
		for _, p := range parts {
			if !strings.Contains(msg, p) {
				t.Fatalf("%q not in %q", p, msg)
			}
		}
	}
	keys := map[string][]byte{"PK": pkRaw, "KEK": kekRaw}
	one, two := sign(signer, "dbx", 2), sign(signer, "dbx", 3)

	t.Run("good", func(t *testing.T) {
		dir := writeSignedKit(t, keys, kitVarSpec{"db", start, [][]byte{sign(signer, "db", 9)}}, kitVarSpec{"dbx", start, [][]byte{one, two}})
		if code, msg := RunKitCheck(dir, ""); code != 0 || msg != "kit-check OK: 3 steps verified" {
			t.Fatalf("%d %q", code, msg)
		}
	})
	t.Run("two step files swapped", func(t *testing.T) {
		dir := writeSignedKit(t, keys, kitVarSpec{"dbx", start, [][]byte{one, two}})
		_ = os.WriteFile(filepath.Join(dir, "01-step.bin"), two, 0o644)
		_ = os.WriteFile(filepath.Join(dir, "02-step.bin"), one, 0o644)
		expect(t, dir, "", 2, "01-step.bin")
	})
	// From here on plan.json agrees with the files, so only signatures can tell.
	t.Run("step signed for db written to dbx", func(t *testing.T) {
		dir := writeSignedKit(t, keys, kitVarSpec{"dbx", start, [][]byte{one, sign(signer, "db", 4)}})
		expect(t, dir, "", 2, "step 2 (02-step.bin)", "signed for db")
	})
	t.Run("altered payload", func(t *testing.T) {
		bad := append([]byte{}, one...)
		bad[len(bad)-1] ^= 1
		expect(t, writeSignedKit(t, keys, kitVarSpec{"dbx", start, [][]byte{bad}}), "", 2, "step 1", "does not cover")
	})
	t.Run("signer not under the KEK", func(t *testing.T) {
		dir := writeSignedKit(t, keys, kitVarSpec{"dbx", start, [][]byte{one, sign(newSigner, "dbx", 4)}})
		expect(t, dir, "", 2, "step 2", "PC's KEK")
		// An evidence folder whose KEK has both certificates accepts it.
		from := t.TempDir()
		_ = os.MkdirAll(filepath.Join(from, "export"), 0o755)
		_ = os.WriteFile(filepath.Join(from, "export", "KEK"), certDatabase(kek.cert, newKEK.cert), 0o644)
		expect(t, dir, from, 0, "2 steps verified")
	})
	t.Run("KEK step makes its signer acceptable", func(t *testing.T) {
		kekStep := func(id *rsaID) []byte {
			return signAuth2(t, id, "KEK", certDatabase(newKEK.cert), signOptions{})
		}
		dbx := kitVarSpec{"dbx", start, [][]byte{one, sign(newSigner, "dbx", 4)}}
		only := map[string][]byte{"PK": pkRaw}
		expect(t, writeSignedKit(t, only, kitVarSpec{"KEK", kekRaw, [][]byte{kekStep(pk)}}, dbx), "", 0, "3 steps verified")
		expect(t, writeSignedKit(t, only, kitVarSpec{"KEK", kekRaw, [][]byte{kekStep(kek)}}, dbx), "", 2, "step 1", "PC's PK")
	})
	t.Run("missing trust and uncheckable steps only warn", func(t *testing.T) {
		expect(t, writeSignedKit(t, nil, kitVarSpec{"dbx", start, [][]byte{one}}), "", 0, "1 steps verified", "no readable KEK")
		fake := fakeUpdateBytes(shaList(fakeRecord(0x42, 5)))
		expect(t, writeSignedKit(t, keys, kitVarSpec{"dbx", start, [][]byte{one, fake}}), "", 0, "1 steps verified, 1 not checkable")
	})
	t.Run("attributes other than apply uses are refused", func(t *testing.T) {
		raw := signAuth2(t, signer, "dbx", shaList(fakeRecord(0x42, 6)), signOptions{attrs: 0x27})
		expect(t, writeSignedKit(t, keys, kitVarSpec{"dbx", start, [][]byte{raw}}), "", 2, "attributes 0x27")
	})
	t.Run("altered expect-KEK.bin", func(t *testing.T) {
		dir := writeSignedKit(t, keys, kitVarSpec{"dbx", start, [][]byte{one}})
		_ = os.WriteFile(filepath.Join(dir, "expect-KEK.bin"), certDatabase(newKEK.cert), 0o644)
		expect(t, dir, "", 2, "expect-KEK.bin")
	})
}

// The refresh records what the signature proves in manifest.json.
func TestManifestRecordsSignature(t *testing.T) {
	signer := newRSAID(t, "Signer", nil, 0)
	from, out := t.TempDir(), t.TempDir()
	_ = os.WriteFile(filepath.Join(from, "dbx-a.bin"), signAuth2(t, signer, "dbx", shaList(fakeRecord(0x43, 1)), signOptions{}), 0o644)
	_ = os.WriteFile(filepath.Join(from, "dbx-b.bin"), fakeUpdateBytes(shaList(fakeRecord(0x43, 2))), 0o644)
	m, err := RefreshArchive(ArchiveOptions{OutDir: out, WindowsDir: "-", FromDir: from, NoNetwork: true})
	if err != nil {
		t.Fatal(err)
	}
	if m.Schema != 2 || len(m.Files) != 2 {
		t.Fatalf("schema %d, %d files", m.Schema, len(m.Files))
	}
	if f := m.Files[0]; !f.SigVerified || f.Trust != "signature" || f.SignedFor != "dbx" || f.Attributes != 0x67 || f.Signer != "Signer" {
		t.Fatalf("%+v", f)
	}
	if f := m.Files[1]; f.SigVerified || f.Trust != "structure" || f.SignedFor != "" {
		t.Fatalf("%+v", f)
	}
}

func FuzzCheckAuth2(f *testing.F) {
	kek := newRSAID(f, "KEK", nil, 0)
	signer := newRSAID(f, "Signer", kek, 0)
	payload := shaList(fakeRecord(0x44, 1))
	f.Add(signAuth2(f, signer, "dbx", payload, signOptions{}))
	f.Add(signAuth2(f, signer, "db", payload, signOptions{signedAttrs: true, wrapped: true, keyID: true}))
	f.Add(fakeUpdateBytes(payload))
	f.Fuzz(func(t *testing.T, raw []byte) {
		c, err := CheckAuth2(raw, []*x509.Certificate{kek.cert})
		if err == nil && c.SigOK && c.SignedFor == "" {
			t.Fatalf("verified for no variable: %+v", c)
		}
	})
}
