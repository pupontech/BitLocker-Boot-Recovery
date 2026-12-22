// SPDX-License-Identifier: MIT
package main

// Signature check of EFI_VARIABLE_AUTHENTICATION_2 updates.
//
// An update is a 16-byte EFI_TIME, a WIN_CERTIFICATE_UEFI_GUID holding a
// PKCS#7 SignedData, and the payload (signature lists). The signature does not
// cover the file as it sits on disk. It covers
//
//	variable name (UTF-16LE, no terminator) | vendor GUID | attributes (u32 LE)
//	| timestamp (16 bytes) | payload
//
// so the variable and attributes an update was signed for are not stored in the
// file, but they can be proven by finding the combination that matches.
//
// What a result means:
//   - SigOK says the bytes were signed by the certificate carried in the file.
//     Anyone can make such a file with their own certificate.
//   - ChainsTo says that certificate leads to one the caller trusts. Only this
//     ties the update to a key the PC has.
//
// Links are checked by public key, never by name. Validity dates and key usage
// are ignored, as firmware ignores them.

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"unicode/utf16"
)

const (
	varAttrAuthNoAppend = 0x27 // NV | BS | RT | TIME_BASED_AUTH
	minRSABits          = 1024 // crypto/rsa refuses smaller keys
	maxCMSCerts         = 32
	maxCMSSigners       = 8
)

var (
	oidSHA256          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidRSAEncryption   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidSHA256WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidAttrMessageHash = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
)

// AuthCheck is what the signature of one update proves.
type AuthCheck struct {
	SignedFor  string // "dbx", "db", "KEK", "PK"; "" when no candidate matched
	Attributes uint32 // attributes the update was signed for (0 when SignedFor is "")
	Signer     string // subject common name of the signing certificate
	Issuer     string // issuer common name of the signing certificate
	SigOK      bool   // the RSA signature verifies under the signer certificate, over content for SignedFor
	ChainsTo   string // SHA-256 of the trust certificate the signer leads to, or ""

	// Checkable is false when this code cannot decide (an unsupported algorithm,
	// an unreadable SignedData). That is not a failure; the other fields hold
	// whatever could still be established.
	Checkable bool
	// ChainCheckable is true when a trust list was given and every link that
	// could matter was checked, so that an empty ChainsTo is a real "no".
	ChainCheckable bool
	Reason         string // why it is not checkable, or what failed; "" when all is well
}

// signedData is the part of a PKCS#7 SignedData this tool uses.
type signedData struct {
	certs           []*x509.Certificate
	unreadableCerts int
	signers         []signerInfo
}

type signerInfo struct {
	issuerRaw  []byte // issuerAndSerialNumber form
	serial     *big.Int
	keyID      []byte // subjectKeyIdentifier form
	digestAlg  asn1.ObjectIdentifier
	signedAttr []byte // DER of the attributes as SET OF; nil when absent
	sigAlg     asn1.ObjectIdentifier
	signature  []byte
	err        error // fields after the signer identifier were unreadable
}

func isSequence(v asn1.RawValue) bool {
	return v.Class == asn1.ClassUniversal && v.Tag == asn1.TagSequence && v.IsCompound
}

// parseSignedData reads a bare SignedData or one wrapped in a ContentInfo.
// Bytes after the outer structure are tolerated.
func parseSignedData(sig []byte) (*signedData, error) {
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(sig, &outer); err != nil {
		return nil, err
	}
	if !isSequence(outer) {
		return nil, errors.New("signature is not an ASN.1 sequence")
	}
	body := outer.Bytes
	// ContentInfo { contentType OID, content [0] EXPLICIT SignedData }
	var oid asn1.ObjectIdentifier
	if afterOID, err := asn1.Unmarshal(body, &oid); err == nil && oid.Equal(oidCMSSignedData) {
		var wrapper, inner asn1.RawValue
		if _, err := asn1.Unmarshal(afterOID, &wrapper); err != nil || wrapper.Class != asn1.ClassContextSpecific || wrapper.Tag != 0 {
			return nil, errors.New("ContentInfo does not wrap SignedData")
		}
		if _, err := asn1.Unmarshal(wrapper.Bytes, &inner); err != nil || !isSequence(inner) {
			return nil, errors.New("SignedData is not a sequence")
		}
		body = inner.Bytes
	}
	// SignedData: version, digestAlgorithms, encapContentInfo, [0] certs, [1] crls, signerInfos
	var version int
	rest, err := asn1.Unmarshal(body, &version)
	if err != nil {
		return nil, errors.New("SignedData version unreadable")
	}
	var field asn1.RawValue
	if rest, err = asn1.Unmarshal(rest, &field); err != nil {
		return nil, errors.New("digestAlgorithms unreadable")
	}
	if rest, err = asn1.Unmarshal(rest, &field); err != nil {
		return nil, errors.New("encapContentInfo unreadable")
	}
	sd := &signedData{}
	var signerInfos []byte
	haveSigners := false
	for len(rest) > 0 {
		var next asn1.RawValue
		if rest, err = asn1.Unmarshal(rest, &next); err != nil {
			return nil, errors.New("SignedData fields unreadable")
		}
		switch {
		case next.Class == asn1.ClassContextSpecific && next.Tag == 0:
			if err := sd.readCerts(next.Bytes); err != nil {
				return nil, err
			}
		case next.Class == asn1.ClassUniversal && next.Tag == asn1.TagSet:
			signerInfos = next.Bytes
			haveSigners = true
		}
	}
	if !haveSigners {
		return nil, errors.New("SignedData has no signerInfos")
	}
	for len(signerInfos) > 0 {
		var raw asn1.RawValue
		if signerInfos, err = asn1.Unmarshal(signerInfos, &raw); err != nil {
			return nil, errors.New("signerInfos unreadable")
		}
		if len(sd.signers) >= maxCMSSigners {
			return nil, errors.New("SignedData has too many signers")
		}
		sd.signers = append(sd.signers, parseSignerInfo(raw.Bytes))
	}
	if len(sd.signers) == 0 {
		return nil, errors.New("SignedData has no signerInfos")
	}
	return sd, nil
}

func (sd *signedData) readCerts(der []byte) error {
	for len(der) > 0 {
		var raw asn1.RawValue
		var err error
		if der, err = asn1.Unmarshal(der, &raw); err != nil {
			sd.unreadableCerts++
			return nil
		}
		if len(sd.certs)+sd.unreadableCerts >= maxCMSCerts {
			return errors.New("SignedData carries too many certificates")
		}
		c, err := x509.ParseCertificate(raw.FullBytes)
		if err != nil {
			sd.unreadableCerts++
			continue
		}
		sd.certs = append(sd.certs, c)
	}
	return nil
}

// parseSignerInfo reads: version, sid, digestAlgorithm, [0] signedAttrs
// OPTIONAL, signatureAlgorithm, signature, [1] unsignedAttrs OPTIONAL.
func parseSignerInfo(body []byte) signerInfo {
	var si signerInfo
	fail := func(what string) signerInfo {
		si.err = errors.New("SignerInfo " + what + " unreadable")
		return si
	}
	var version int
	rest, err := asn1.Unmarshal(body, &version)
	if err != nil {
		return fail("version")
	}
	var sid asn1.RawValue
	if rest, err = asn1.Unmarshal(rest, &sid); err != nil {
		return fail("signer identifier")
	}
	switch {
	case sid.Class == asn1.ClassContextSpecific && sid.Tag == 0:
		si.keyID = sid.Bytes
	case isSequence(sid):
		var issuer asn1.RawValue
		var serial *big.Int
		afterIssuer, err := asn1.Unmarshal(sid.Bytes, &issuer)
		if err != nil {
			return fail("issuer")
		}
		if _, err := asn1.Unmarshal(afterIssuer, &serial); err != nil {
			return fail("serial number")
		}
		si.issuerRaw, si.serial = issuer.FullBytes, serial
	default:
		return fail("signer identifier")
	}
	var alg pkix.AlgorithmIdentifier
	if rest, err = asn1.Unmarshal(rest, &alg); err != nil {
		return fail("digest algorithm")
	}
	si.digestAlg = alg.Algorithm
	var next asn1.RawValue
	if _, err = asn1.Unmarshal(rest, &next); err != nil {
		return fail("signature algorithm")
	}
	if next.Class == asn1.ClassContextSpecific && next.Tag == 0 {
		// The signature covers the attributes tagged as SET OF, not as [0].
		si.signedAttr = append([]byte{0x31}, next.FullBytes[1:]...)
		rest = rest[len(next.FullBytes):]
	}
	alg = pkix.AlgorithmIdentifier{}
	if rest, err = asn1.Unmarshal(rest, &alg); err != nil {
		return fail("signature algorithm")
	}
	si.sigAlg = alg.Algorithm
	if _, err = asn1.Unmarshal(rest, &si.signature); err != nil {
		return fail("signature value")
	}
	return si
}

// signerCert finds the certificate a SignerInfo names, or nil.
func (si signerInfo) signerCert(certs []*x509.Certificate) *x509.Certificate {
	for _, c := range certs {
		if len(si.keyID) > 0 && bytes.Equal(c.SubjectKeyId, si.keyID) {
			return c
		}
		if si.serial != nil && bytes.Equal(c.RawIssuer, si.issuerRaw) && c.SerialNumber.Cmp(si.serial) == 0 {
			return c
		}
	}
	return nil
}

// messageDigest returns the messageDigest signed attribute. The contentType
// attribute is covered by the signature but its value is not judged: firmware
// does not look at it either.
func (si signerInfo) messageDigest() ([]byte, error) {
	var set asn1.RawValue
	if _, err := asn1.Unmarshal(si.signedAttr, &set); err != nil {
		return nil, errors.New("signed attributes unreadable")
	}
	var digest []byte
	for rest := set.Bytes; len(rest) > 0; {
		var attr struct {
			Type   asn1.ObjectIdentifier
			Values asn1.RawValue
		}
		var err error
		if rest, err = asn1.Unmarshal(rest, &attr); err != nil {
			return nil, errors.New("signed attributes unreadable")
		}
		if !attr.Type.Equal(oidAttrMessageHash) {
			continue
		}
		if digest != nil {
			return nil, errors.New("the messageDigest attribute is repeated")
		}
		var value []byte
		if tail, err := asn1.Unmarshal(attr.Values.Bytes, &value); err != nil || len(tail) > 0 || len(value) == 0 {
			return nil, errors.New("the messageDigest attribute is unreadable")
		}
		digest = value
	}
	if digest == nil {
		return nil, errors.New("the signed attributes have no messageDigest")
	}
	return digest, nil
}

// authCandidate is one (variable, attributes) pair an update can be signed for.
type authCandidate struct {
	variable string
	attrs    uint32
	digest   [32]byte
}

// auth2SignedContent is the byte string an Auth2 signature covers.
func auth2SignedContent(variable string, attrs uint32, stamp [16]byte, payload []byte) ([]byte, error) {
	guid, err := VariableGUID(variable)
	if err != nil {
		return nil, err
	}
	var out []byte
	for _, unit := range utf16.Encode([]rune(variable)) {
		out = binary.LittleEndian.AppendUint16(out, unit)
	}
	out = append(out, guid[:]...)
	out = binary.LittleEndian.AppendUint32(out, attrs)
	out = append(out, stamp[:]...)
	return append(out, payload...), nil
}

func authCandidates(env *Envelope) ([]authCandidate, error) {
	var out []authCandidate
	for _, variable := range []string{"dbx", "db", "KEK", "PK"} {
		for _, attrs := range []uint32{varAttrAuthAppend, varAttrAuthNoAppend} {
			content, err := auth2SignedContent(variable, attrs, env.Stamp, env.Payload)
			if err != nil {
				return nil, err
			}
			out = append(out, authCandidate{variable, attrs, sha256.Sum256(content)})
		}
	}
	return out, nil
}

// CheckAuth2 checks the signature of one update. trust holds the certificates
// the signer must lead to (KEK for db and dbx, PK for KEK); with no trust list
// only the signature itself is checked. The error is for input that is not an
// Auth2 update at all; every signature problem is reported in the AuthCheck.
func CheckAuth2(raw []byte, trust []*x509.Certificate) (*AuthCheck, error) {
	env, err := SplitUpdate(raw)
	if err != nil {
		return nil, err
	}
	sd, err := parseSignedData(env.Signature)
	if err != nil {
		return &AuthCheck{Reason: "the signature is not a readable PKCS#7 SignedData: " + err.Error()}, nil
	}
	candidates, err := authCandidates(env)
	if err != nil {
		return nil, err
	}
	// Firmware needs every signer to pass, so report the first that does not.
	var first *AuthCheck
	for _, si := range sd.signers {
		c := checkSigner(sd, si, candidates, trust)
		if !c.Checkable || !c.SigOK || (len(trust) > 0 && c.ChainsTo == "") {
			return c, nil
		}
		if first == nil {
			first = c
		} else if c.SignedFor != first.SignedFor || c.Attributes != first.Attributes {
			c.SigOK = false
			c.Reason = "the signers do not agree on the variable the update is for"
			return c, nil
		}
	}
	return first, nil
}

func checkSigner(sd *signedData, si signerInfo, candidates []authCandidate, trust []*x509.Certificate) *AuthCheck {
	res := &AuthCheck{}
	notCheckable := func(format string, args ...any) *AuthCheck {
		res.Checkable = false
		res.Reason = fmt.Sprintf(format, args...)
		return res
	}
	signer := si.signerCert(sd.certs)
	if signer == nil {
		signer = si.signerCert(trust)
	}
	if signer != nil {
		res.Signer = strings.TrimSpace(signer.Subject.CommonName)
		res.Issuer = strings.TrimSpace(signer.Issuer.CommonName)
	}
	if si.err != nil {
		return notCheckable("%v", si.err)
	}
	if signer == nil {
		return notCheckable("the signer certificate is missing or unreadable")
	}
	if !si.digestAlg.Equal(oidSHA256) {
		return notCheckable("unsupported digest algorithm %s", si.digestAlg)
	}
	if !si.sigAlg.Equal(oidRSAEncryption) && !si.sigAlg.Equal(oidSHA256WithRSA) {
		return notCheckable("unsupported signature algorithm %s", si.sigAlg)
	}
	key, ok := signer.PublicKey.(*rsa.PublicKey)
	if !ok {
		return notCheckable("the signer key is not RSA")
	}
	if key.N.BitLen() < minRSABits {
		return notCheckable("the signer key is only %d bits", key.N.BitLen())
	}
	res.Checkable = true

	verify := func(digest [32]byte) bool {
		return rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], si.signature) == nil
	}
	if si.signedAttr == nil {
		for _, c := range candidates {
			if verify(c.digest) {
				res.SignedFor, res.Attributes, res.SigOK = c.variable, c.attrs, true
				break
			}
		}
	} else {
		want, err := si.messageDigest()
		if err != nil {
			res.Reason = err.Error()
			return res
		}
		for _, c := range candidates {
			if bytes.Equal(want, c.digest[:]) {
				res.SignedFor, res.Attributes = c.variable, c.attrs
				break
			}
		}
		res.SigOK = res.SignedFor != "" && verify(sha256.Sum256(si.signedAttr))
	}
	switch {
	case res.SignedFor == "":
		res.Reason = "the signature does not cover this content for dbx, db, KEK or PK"
	case !res.SigOK:
		res.Reason = "the RSA signature does not verify under the signer certificate"
	}
	if len(trust) == 0 {
		return res
	}
	anchor, gap := chainToTrust(signer, sd.certs, trust)
	res.ChainCheckable = anchor != nil || (gap == "" && sd.unreadableCerts == 0)
	switch {
	case anchor != nil:
		res.ChainsTo = sha256Hex(anchor.Raw)
	case !res.SigOK:
		// The signature problem is already the reason.
	case gap != "":
		return notCheckable("%s", gap)
	case sd.unreadableCerts > 0:
		return notCheckable("a certificate in the signature is unreadable, so the chain cannot be followed")
	default:
		res.Reason = fmt.Sprintf("the signer %q (issued by %q) does not lead to a trusted certificate", res.Signer, res.Issuer)
	}
	return res
}

// chainToTrust walks from the signer to a trust certificate through the given
// intermediates. It returns the trust certificate reached, or nil plus a note
// when a link existed that Go cannot check (for example an MD5 signature; SHA-1
// links are checked, CheckSignature allows them).
func chainToTrust(signer *x509.Certificate, pool, trust []*x509.Certificate) (*x509.Certificate, string) {
	gap := ""
	seen := map[string]bool{string(signer.Raw): true}
	queue := []*x509.Certificate{signer}
	for len(queue) > 0 {
		child := queue[0]
		queue = queue[1:]
		for _, t := range trust {
			if bytes.Equal(t.Raw, child.Raw) || bytes.Equal(t.RawSubjectPublicKeyInfo, child.RawSubjectPublicKeyInfo) {
				return t, ""
			}
		}
		issuedBy := func(parent *x509.Certificate) bool {
			err := parent.CheckSignature(child.SignatureAlgorithm, child.RawTBSCertificate, child.Signature)
			var insecure x509.InsecureAlgorithmError
			// The names only decide whether an uncheckable link is worth a note.
			if (errors.As(err, &insecure) || errors.Is(err, x509.ErrUnsupportedAlgorithm)) &&
				bytes.Equal(parent.RawSubject, child.RawIssuer) && !bytes.Equal(parent.Raw, child.Raw) {
				gap = fmt.Sprintf("the certificate %q is signed with %s, which cannot be checked", child.Subject.CommonName, child.SignatureAlgorithm)
			}
			return err == nil
		}
		for _, t := range trust {
			if issuedBy(t) {
				return t, ""
			}
		}
		for _, p := range pool {
			if !seen[string(p.Raw)] && issuedBy(p) {
				seen[string(p.Raw)] = true
				queue = append(queue, p)
			}
		}
	}
	return nil, gap
}

// readTrustDatabase returns the X.509 certificates of a signature database and
// the number of entries that could not be used (bare keys, hashes, certificates
// Go cannot parse, or 1 for a database that does not parse at all).
func readTrustDatabase(dbRaw []byte) (certs []*x509.Certificate, unusable int) {
	if len(dbRaw) == 0 {
		return nil, 0
	}
	db, err := ParseDatabase(dbRaw)
	if err != nil {
		return nil, 1
	}
	for _, l := range db.Lists {
		for _, r := range l.Records {
			var der asn1.RawValue
			if l.Kind != guidX509 || len(r) <= 16 {
				unusable++
				continue
			}
			// The outer length decides where the certificate ends; some
			// databases pad the record.
			if _, err := asn1.Unmarshal(r[16:], &der); err != nil {
				unusable++
				continue
			}
			c, err := x509.ParseCertificate(der.FullBytes)
			if err != nil {
				unusable++
				continue
			}
			certs = append(certs, c)
		}
	}
	return certs, unusable
}

// TrustCertificates returns the X.509 certificates of a KEK or PK variable.
func TrustCertificates(dbRaw []byte) []*x509.Certificate {
	certs, _ := readTrustDatabase(dbRaw)
	return certs
}
