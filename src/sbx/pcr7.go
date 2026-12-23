// SPDX-License-Identifier: MIT
package main

// PCR 7: how UEFI firmware measures the Secure Boot policy, and how BitLocker's
// TPM protector commits to the PCR values it was sealed against.
//
// A normal Secure Boot boot extends PCR 7 with these events, in order:
//
//   EV_EFI_VARIABLE_DRIVER_CONFIG  SecureBoot, PK, KEK, db, dbx
//   EV_SEPARATOR                   4 zero bytes
//   EV_EFI_VARIABLE_AUTHORITY      db: one event per db entry that verified a loaded image
//
// Every variable event digest is SHA-256 over the UEFI_VARIABLE_DATA structure:
// vendor GUID (EFI byte order), the UTF-16 name length in code units (u64 LE),
// the data length in bytes (u64 LE), the name in UTF-16LE without terminator,
// and the unmodified variable bytes.

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/maphash"
	"unicode/utf16"
)

var (
	stateSeed1 = maphash.MakeSeed()
	stateSeed2 = maphash.MakeSeed()
)

// stateKey is a 128-bit fingerprint of a variable's bytes for the visited set.
// It is two independent seeded maphash values (fast, non-cryptographic); a
// collision over the hundreds of thousands of search states is negligible.
func stateKey(b []byte) [2]uint64 {
	return [2]uint64{maphash.Bytes(stateSeed1, b), maphash.Bytes(stateSeed2, b)}
}

// VariableEventData builds the UEFI_VARIABLE_DATA structure firmware measures.
func VariableEventData(guid [16]byte, name string, data []byte) []byte {
	units := utf16.Encode([]rune(name))
	out := make([]byte, 0, 16+16+len(units)*2+len(data))
	out = append(out, guid[:]...)
	out = binary.LittleEndian.AppendUint64(out, uint64(len(units)))
	out = binary.LittleEndian.AppendUint64(out, uint64(len(data)))
	for _, u := range units {
		out = binary.LittleEndian.AppendUint16(out, u)
	}
	out = append(out, data...)
	return out
}

// EventDigestVar is the SHA-256 event digest for one Secure Boot variable event.
func EventDigestVar(name string, data []byte) ([32]byte, error) {
	var zero [32]byte
	guid, err := VariableGUID(name)
	if err != nil {
		return zero, err
	}
	return sha256.Sum256(VariableEventData(guid, name, data)), nil
}

// MustEventDigest is EventDigestVar for names whose GUID is known.
func MustEventDigest(name string, data []byte) [32]byte {
	d, err := EventDigestVar(name, data)
	if err != nil {
		panic(err)
	}
	return d
}

// ExtendPCR performs one TPM extend: new = SHA256(old || digest).
func ExtendPCR(pcr, digest [32]byte) [32]byte {
	buf := make([]byte, 64)
	copy(buf[:32], pcr[:])
	copy(buf[32:], digest[:])
	return sha256.Sum256(buf)
}

// ExtendAll folds a sequence of event digests into a PCR value starting at start.
func ExtendAll(start [32]byte, digests ...[32]byte) [32]byte {
	v := start
	for _, d := range digests {
		v = ExtendPCR(v, d)
	}
	return v
}

// SeparatorDigest is the measurement of the EV_SEPARATOR event (data is four zero bytes).
func SeparatorDigest() [32]byte {
	return sha256.Sum256([]byte{0, 0, 0, 0})
}

// PrefixAfterDB returns the PCR 7 value after SecureBoot, PK, KEK and db events.
// secureBoot is the SecureBoot variable's data (usually the single byte 0x01).
func PrefixAfterDB(secureBoot, pk, kek, db []byte) [32]byte {
	var zero [32]byte
	return ExtendAll(zero,
		MustEventDigest("SecureBoot", secureBoot),
		MustEventDigest("PK", pk),
		MustEventDigest("KEK", kek),
		MustEventDigest("db", db),
	)
}

// AfterDBXAndSeparator returns the PCR 7 value after the dbx event and the separator.
func AfterDBXAndSeparator(afterDB [32]byte, dbx []byte) [32]byte {
	return ExtendAll(afterDB, MustEventDigest("dbx", dbx), SeparatorDigest())
}

// AuthorityDigest is the measurement of one EV_EFI_VARIABLE_AUTHORITY event: the
// db entry (owner GUID plus certificate or hash) that verified a loaded image.
func AuthorityDigest(dbRecord []byte) [32]byte {
	return MustEventDigest("db", dbRecord)
}

// AuthoritySeqs builds every ordered sequence (with repeats) of authority
// digests of length 0..maxLen from a db database. Entries with identical
// digests collapse to one choice. The packed form is used to compare
// sequences quickly; each sequence is 32*len bytes.
func AuthoritySeqs(db *Database, maxLen int) [][]byte {
	seen := map[[32]byte]struct{}{}
	unique := make([][32]byte, 0, 8)
	for _, l := range db.Lists {
		for _, r := range l.Records {
			d := AuthorityDigest(r)
			if _, ok := seen[d]; !ok {
				seen[d] = struct{}{}
				unique = append(unique, d)
			}
		}
	}
	out := make([][]byte, 0, 64)
	current := make([]byte, 0, 32*maxLen)
	var walk func(depth int)
	walk = func(depth int) {
		out = append(out, append([]byte(nil), current...))
		if depth == maxLen {
			return
		}
		for _, u := range unique {
			old := len(current)
			current = append(current, u[:]...)
			walk(depth + 1)
			current = current[:old]
		}
	}
	walk(0)
	return out
}

// MaxAuthorityLen picks a sensible authority search depth for a db of n entries.
func MaxAuthorityLen(n int) int {
	switch {
	case n <= 0:
		return 0
	case n <= 8:
		return 3
	case n <= 16:
		return 2
	default:
		return 1
	}
}

// SealedPolicy is the PCR policy read from a BitLocker TPM_ENCODED key protector.
type SealedPolicy struct {
	AuthPolicy    []byte // the sealed object's authPolicy (32 bytes)
	PCRDigest     []byte // digest of the selected PCR values the TPM will accept
	PCRBitmap     []byte
	PrivateBytes  int
	PublicBytes   int
	Private       []byte // TPM2B_PRIVATE as stored, size field included (TPM-encrypted)
	Public        []byte // TPM2B_PUBLIC as stored, size field included
	PolicyShapeOK bool   // the stored digest and selection reproduce authPolicy
	sel           int8   // cached PCR selection kind (0 = not computed yet)
}

const (
	selUnsupported int8 = -1
	selPCR7Only    int8 = 1
	selPCR7And11   int8 = 2
)

// selection classifies the policy's PCR bitmap once: 1 = PCR 7 only, 2 = PCRs 7
// and 11, -1 = anything else (unsupported).
func (p *SealedPolicy) selection() int8 {
	if p.sel != 0 {
		return p.sel
	}
	pcrs := p.PCRs()
	switch {
	case len(pcrs) == 1 && pcrs[0] == 7:
		p.sel = selPCR7Only
	case len(pcrs) == 2 && pcrs[0] == 7 && pcrs[1] == 11:
		p.sel = selPCR7And11
	default:
		p.sel = selUnsupported
	}
	return p.sel
}

// PCRs lists the PCR indices the policy selects.
func (p *SealedPolicy) PCRs() []int {
	var out []int
	for i, b := range p.PCRBitmap {
		for bit := 0; bit < 8; bit++ {
			if b>>uint(bit)&1 == 1 {
				out = append(out, 8*i+bit)
			}
		}
	}
	return out
}

// ExpectedPolicy recomputes authPolicy as PolicyAuthValue then PolicyPCR, the
// shape Windows uses for a TPM-only protector. Same formula as
// bitlocker-dbx-rollback (validated there on a real BitLocker volume).
func (p *SealedPolicy) ExpectedPolicy() []byte {
	selection := make([]byte, 0, 7+len(p.PCRBitmap))
	selection = binary.BigEndian.AppendUint32(selection, 1)
	selection = binary.BigEndian.AppendUint16(selection, 0x000B)
	selection = append(selection, byte(len(p.PCRBitmap)))
	selection = append(selection, p.PCRBitmap...)
	first := make([]byte, 0, 36)
	first = append(first, make([]byte, 32)...)
	first = binary.BigEndian.AppendUint32(first, 0x0000016B) // TPM_CC_PolicyAuthValue
	afterAuth := sha256.Sum256(first)
	second := make([]byte, 0, 32+4+len(selection)+len(p.PCRDigest))
	second = append(second, afterAuth[:]...)
	second = binary.BigEndian.AppendUint32(second, 0x0000017F) // TPM_CC_PolicyPCR
	second = append(second, selection...)
	second = append(second, p.PCRDigest...)
	sum := sha256.Sum256(second)
	return sum[:]
}

// SupportedSelection reports whether this tool can test a PCR 7 against the policy.
// BitLocker TPM-only protectors seal to PCR 7 (and 11, which is zero on a normal boot).
func (p *SealedPolicy) SupportedSelection() error {
	if p.selection() >= 0 {
		return nil
	}
	return fmt.Errorf("TPM policy selects PCRs %v; only PCR 7 and PCR 7+11 are supported", p.PCRs())
}

// Matches tests whether a candidate PCR 7 value (with PCR 11 zero on a normal
// boot) reproduces the sealed PCR digest. It is the inner loop of the sealed
// search, so it allocates nothing.
func (p *SealedPolicy) Matches(pcr7 [32]byte) bool {
	switch p.selection() {
	case selPCR7Only:
		sum := sha256.Sum256(pcr7[:])
		return bytesEqual(sum[:], p.PCRDigest)
	case selPCR7And11:
		var buf [64]byte
		copy(buf[:32], pcr7[:])
		sum := sha256.Sum256(buf[:])
		return bytesEqual(sum[:], p.PCRDigest)
	}
	return false
}

// ParseTpmEncoded reads the payload of an FVE TPM_ENCODED key protector:
// TPM2B_PRIVATE, TPM2B_PUBLIC, then the PolicyPCR digest and the PCR bitmap.
// Layout matches bitlocker-dbx-rollback's parse_tpm_encoded.
func ParseTpmEncoded(payload []byte) (*SealedPolicy, error) {
	offset := 0
	if len(payload) < 4 {
		return nil, fmt.Errorf("TPM protector payload too short (%d bytes)", len(payload))
	}
	privSize := int(binary.BigEndian.Uint16(payload[offset:]))
	offset += 2
	if offset+privSize+2 > len(payload) {
		return nil, fmt.Errorf("TPM protector private blob overruns the payload")
	}
	offset += privSize
	private := append([]byte(nil), payload[:offset]...)
	pubSize := int(binary.BigEndian.Uint16(payload[offset:]))
	offset += 2
	if offset+pubSize > len(payload) || pubSize < 12 {
		return nil, fmt.Errorf("TPM protector public blob is invalid")
	}
	pub := payload[offset : offset+pubSize]
	public := append([]byte(nil), payload[offset-2:offset+pubSize]...)
	offset += pubSize
	policySize := int(binary.BigEndian.Uint16(pub[8:]))
	if 10+policySize > len(pub) || policySize != 32 {
		return nil, fmt.Errorf("TPM protector authPolicy is not 32 bytes")
	}
	authPolicy := append([]byte(nil), pub[10:10+policySize]...)
	if offset+2 > len(payload) {
		return nil, fmt.Errorf("TPM protector has no PCR digest")
	}
	digestSize := int(binary.BigEndian.Uint16(payload[offset:]))
	offset += 2
	if offset+digestSize > len(payload) || digestSize != 32 {
		return nil, fmt.Errorf("TPM protector PCR digest is not 32 bytes")
	}
	pcrDigest := append([]byte(nil), payload[offset:offset+digestSize]...)
	offset += digestSize
	if offset >= len(payload) {
		return nil, fmt.Errorf("TPM protector has no PCR bitmap")
	}
	bitmapSize := int(payload[offset])
	offset++
	if bitmapSize == 0 || offset+bitmapSize > len(payload) {
		return nil, fmt.Errorf("TPM protector PCR bitmap is invalid")
	}
	bitmap := append([]byte(nil), payload[offset:offset+bitmapSize]...)
	p := &SealedPolicy{
		AuthPolicy:   authPolicy,
		PCRDigest:    pcrDigest,
		PCRBitmap:    bitmap,
		PrivateBytes: privSize,
		PublicBytes:  pubSize,
		Private:      private,
		Public:       public,
	}
	p.PolicyShapeOK = bytesEqual(p.ExpectedPolicy(), p.AuthPolicy)
	return p, nil
}

func hexOf(b []byte) string { return hex.EncodeToString(b) }

// authStep is one node of the boot-authority sequence tree used by the sealed
// digest search. Node 0 is the empty sequence (no authority events). Every
// other node appends one authority digest to its parent (parent < index).
type authStep struct {
	parent int32
	digest [32]byte
	depth  int8
}

// AuthorityTree builds the tree of every ordered authority sequence (with
// repeats) of length 0..maxLen from a db database, breadth first so parents
// come before their children. Nodes with identical digests collapse to one.
func AuthorityTree(db *Database, maxLen int) []authStep {
	seen := map[[32]byte]struct{}{}
	unique := make([][32]byte, 0, 8)
	for _, l := range db.Lists {
		for _, r := range l.Records {
			d := AuthorityDigest(r)
			if _, ok := seen[d]; !ok {
				seen[d] = struct{}{}
				unique = append(unique, d)
			}
		}
	}
	out := make([]authStep, 1, 1+len(unique)*maxLen)
	out[0] = authStep{parent: -1, depth: 0}
	levelStart, levelEnd := 0, 1
	for d := 1; d <= maxLen; d++ {
		for i := levelStart; i < levelEnd; i++ {
			for _, u := range unique {
				out = append(out, authStep{parent: int32(i), digest: u, depth: int8(d)})
			}
		}
		levelStart, levelEnd = levelEnd, len(out)
	}
	return out
}

// authorityLabels reconstructs the authority digests (8 hex digits each) of a
// tree node, in order.
func authorityLabels(tree []authStep, node int) []string {
	var labels []string
	for j := node; j > 0; j = int(tree[j].parent) {
		labels = append(labels, hex.EncodeToString(tree[j].digest[:4]))
	}
	for i, k := 0, len(labels)-1; i < k; i, k = i+1, k-1 {
		labels[i], labels[k] = labels[k], labels[i]
	}
	return labels
}
