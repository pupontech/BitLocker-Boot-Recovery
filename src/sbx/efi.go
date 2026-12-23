// SPDX-License-Identifier: MIT
package main

// UEFI Secure Boot signature databases: parse, serialise, and simulate the
// authenticated append operation firmware performs on KEK, db and dbx.
//
// The append model follows EDK2's AuthVariableLib: entries already present
// anywhere in the variable (same signature type and same record bytes including
// the owner GUID) are dropped, and every payload list that still has at least
// one new entry is appended as one new EFI_SIGNATURE_LIST. That is why a dbx
// updated over years holds one list per applied update, and why replaying the
// same signed updates in the same order rebuilds it byte for byte.

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	maxDatabaseBytes = 2 * 1024 * 1024
	maxLists         = 2048
	maxEntries       = 32768
)

// GUIDs in EFI byte order (mixed endian: first three fields little endian).
var (
	guidGlobal   = mustGUID("8be4df61-93ca-11d2-aa0d-00e098032b8c")
	guidSecurity = mustGUID("d719b2cb-3d3a-4596-a3bc-dad00e67656f")
	guidSha256   = mustGUID("c1c41626-504c-4092-aca9-41f936934328")
	guidX509     = mustGUID("a5c059a1-94e4-4aa7-87b5-ab155c2bf072")
	guidPkcs7    = mustGUID("4aafd29d-68df-49ee-8aa9-347d375665a7")
)

func mustGUID(text string) [16]byte {
	g, err := parseGUID(text)
	if err != nil {
		panic(err)
	}
	return g
}

// parseGUID reads the usual 8-4-4-4-12 text form into EFI byte order.
func parseGUID(text string) ([16]byte, error) {
	var out [16]byte
	t := strings.Trim(strings.TrimSpace(text), "{}")
	parts := strings.Split(t, "-")
	if len(parts) != 5 {
		return out, fmt.Errorf("not a GUID: %q", text)
	}
	raw, err := hex.DecodeString(strings.Join(parts, ""))
	if err != nil || len(raw) != 16 {
		return out, fmt.Errorf("not a GUID: %q", text)
	}
	// Text order is big endian for the first three fields; EFI stores them little endian.
	out[0], out[1], out[2], out[3] = raw[3], raw[2], raw[1], raw[0]
	out[4], out[5] = raw[5], raw[4]
	out[6], out[7] = raw[7], raw[6]
	copy(out[8:], raw[8:])
	return out, nil
}

func guidText(g [16]byte) string {
	return fmt.Sprintf("%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6],
		g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15])
}

// VariableGUID gives the vendor GUID firmware uses for a Secure Boot variable.
func VariableGUID(name string) ([16]byte, error) {
	switch name {
	case "PK", "KEK", "SecureBoot", "SetupMode", "PKDefault", "KEKDefault", "dbDefault", "dbxDefault", "dbtDefault":
		return guidGlobal, nil
	case "db", "dbx", "dbt", "dbr":
		return guidSecurity, nil
	}
	return [16]byte{}, fmt.Errorf("unknown Secure Boot variable %q", name)
}

// List is one EFI_SIGNATURE_LIST.
type List struct {
	Kind    [16]byte
	Header  []byte
	Width   int
	Records [][]byte
}

// KindName is a short label for reports.
func (l List) KindName() string {
	switch l.Kind {
	case guidSha256:
		return "sha256"
	case guidX509:
		return "x509"
	}
	return "other"
}

// Encode serialises a list exactly as firmware stores it.
func (l List) Encode(records [][]byte) []byte {
	if records == nil {
		records = l.Records
	}
	size := 28 + len(l.Header) + l.Width*len(records)
	out := make([]byte, 0, size)
	out = append(out, l.Kind[:]...)
	out = binary.LittleEndian.AppendUint32(out, uint32(size))
	out = binary.LittleEndian.AppendUint32(out, uint32(len(l.Header)))
	out = binary.LittleEndian.AppendUint32(out, uint32(l.Width))
	out = append(out, l.Header...)
	for _, r := range records {
		out = append(out, r...)
	}
	return out
}

// encodeList serialises specific records as one list with the list's header.
func encodeList(l List, records [][]byte) []byte {
	size := 28 + len(l.Header) + l.Width*len(records)
	out := make([]byte, 0, size)
	out = append(out, l.Kind[:]...)
	out = binary.LittleEndian.AppendUint32(out, uint32(size))
	out = binary.LittleEndian.AppendUint32(out, uint32(len(l.Header)))
	out = binary.LittleEndian.AppendUint32(out, uint32(l.Width))
	out = append(out, l.Header...)
	for _, r := range records {
		out = append(out, r...)
	}
	return out
}

// Database is a parsed signature database (the raw variable bytes plus lists).
type Database struct {
	Raw   []byte
	Lists []List
}

// Counts returns the entry count of every list, in order.
func (d *Database) Counts() []int {
	out := make([]int, len(d.Lists))
	for i, l := range d.Lists {
		out[i] = len(l.Records)
	}
	return out
}

// TotalEntries sums the entries of every list.
func (d *Database) TotalEntries() int {
	n := 0
	for _, l := range d.Lists {
		n += len(l.Records)
	}
	return n
}

// ParseDatabase validates the whole stream before any record is trusted.
func ParseDatabase(raw []byte) (*Database, error) {
	if len(raw) == 0 {
		return nil, errors.New("empty signature database")
	}
	if len(raw) > maxDatabaseBytes {
		return nil, fmt.Errorf("signature database is larger than %d bytes", maxDatabaseBytes)
	}
	var lists []List
	offset, total := 0, 0
	for offset < len(raw) {
		if len(raw)-offset < 28 {
			return nil, fmt.Errorf("truncated signature list header at offset %d", offset)
		}
		var kind [16]byte
		copy(kind[:], raw[offset:offset+16])
		size := int(binary.LittleEndian.Uint32(raw[offset+16:]))
		headerSize := int(binary.LittleEndian.Uint32(raw[offset+20:]))
		width := int(binary.LittleEndian.Uint32(raw[offset+24:]))
		end := offset + size
		payload := size - 28 - headerSize
		if size < 28+headerSize || end > len(raw) || width <= 0 || payload%width != 0 {
			return nil, fmt.Errorf("bad signature list at offset %d", offset)
		}
		if len(lists) >= maxLists {
			return nil, errors.New("too many signature lists")
		}
		total += payload / width
		if total > maxEntries {
			return nil, errors.New("too many signature entries")
		}
		begin := offset + 28 + headerSize
		records := make([][]byte, 0, payload/width)
		for p := begin; p < end; p += width {
			records = append(records, raw[p:p+width])
		}
		header := append([]byte(nil), raw[offset+28:offset+28+headerSize]...)
		lists = append(lists, List{Kind: kind, Header: header, Width: width, Records: records})
		offset = end
	}
	return &Database{Raw: append([]byte(nil), raw...), Lists: lists}, nil
}

// parseStartDatabase is ParseDatabase for the bytes a search starts from. An
// absent or empty dbx is a database with no lists (the first append creates
// it); every other variable must parse.
func parseStartDatabase(variable string, raw []byte) (*Database, error) {
	if len(raw) == 0 && strings.EqualFold(variable, "dbx") {
		return &Database{}, nil
	}
	return ParseDatabase(raw)
}

// Supported reports whether every list is a plain SHA-256 or X.509 list, the
// two kinds this model knows how to extend.
func (d *Database) Supported() error {
	for i, l := range d.Lists {
		if len(l.Records) == 0 {
			return fmt.Errorf("signature list %d is empty", i)
		}
		switch l.Kind {
		case guidSha256:
			if len(l.Header) != 0 || l.Width != 48 {
				return fmt.Errorf("signature list %d is not a plain SHA-256 list", i)
			}
		case guidX509:
			if len(l.Header) != 0 {
				return fmt.Errorf("signature list %d is not a plain X.509 list", i)
			}
		default:
			return fmt.Errorf("signature list %d has an unsupported type %s", i, guidText(l.Kind))
		}
	}
	return nil
}

// Envelope is one decoded EFI_VARIABLE_AUTHENTICATION_2 signed update.
type Envelope struct {
	Stamp     [16]byte // EFI_TIME of the signature
	Signature []byte   // PKCS#7 blob
	Database  *Database
	Payload   []byte
}

// SplitUpdate decodes a time-based authenticated UEFI update without assuming trust.
func SplitUpdate(raw []byte) (*Envelope, error) {
	if len(raw) <= 40 || len(raw) > maxDatabaseBytes {
		return nil, fmt.Errorf("not an authenticated UEFI update (%d bytes)", len(raw))
	}
	var stamp [16]byte
	copy(stamp[:], raw[0:16])
	length := int(binary.LittleEndian.Uint32(raw[16:20]))
	revision := binary.LittleEndian.Uint16(raw[20:22])
	certType := binary.LittleEndian.Uint16(raw[22:24])
	var guid [16]byte
	copy(guid[:], raw[24:40])
	if revision != 0x0200 || certType != 0x0EF1 || guid != guidPkcs7 {
		return nil, errors.New("not an Auth2 PKCS#7 header (revision 0x200, type 0xEF1)")
	}
	end := 16 + length
	if length <= 24 || end >= len(raw) {
		return nil, errors.New("bad Auth2 header length")
	}
	payload := raw[end:]
	db, err := ParseDatabase(payload)
	if err != nil {
		return nil, err
	}
	return &Envelope{
		Stamp:     stamp,
		Signature: append([]byte(nil), raw[40:end]...),
		Database:  db,
		Payload:   payload,
	}, nil
}

// AuthStamp converts the EFI_TIME at the start of an update to a time (UTC).
func AuthStamp(stamp [16]byte) time.Time {
	year := int(binary.LittleEndian.Uint16(stamp[0:2]))
	month := time.Month(stamp[2])
	day := int(stamp[3])
	hour, minute, sec := int(stamp[4]), int(stamp[5]), int(stamp[6])
	if year < 1990 || year > 2200 || month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || sec > 60 {
		return time.Time{}
	}
	return time.Date(year, month, day, hour, minute, sec, 0, time.UTC)
}

// AppendLog describes what appending one update did to a variable.
type AppendLog struct {
	Updated  bool
	Added    [][]byte // encoded lists appended, in order
	AddedCnt []int    // entry count per appended list
	Keys     []string // record keys added (for rollback in the search)
}

// RecordKey identifies a record by signature type and full record bytes.
func RecordKey(kind [16]byte, record []byte) string {
	return string(kind[:]) + string(record)
}

// AppendMode selects how firmware stores newly appended signature entries.
type AppendMode string

const (
	// AppendModeTrailing is EDK2's default: each append adds a new
	// EFI_SIGNATURE_LIST at the end of the variable.
	AppendModeTrailing AppendMode = ""
	// AppendModeCoalesce models firmware (such as VMware UEFI and some OEM
	// stacks) that coalesces new SHA-256 entries in-order onto the end of the
	// first existing SHA-256 EFI_SIGNATURE_LIST, updating SignatureListSize in
	// place rather than adding a new 28-byte header at the tail.
	AppendModeCoalesce AppendMode = "coalesce"
)

// findFirstSha256List locates the first plain 48-byte SHA-256 signature list in
// raw and returns its offset and list size. ok is false when none exists.
func findFirstSha256List(raw []byte) (off, size int, ok bool) {
	pos := 0
	for pos+28 <= len(raw) {
		var kind [16]byte
		copy(kind[:], raw[pos:pos+16])
		lsize := int(binary.LittleEndian.Uint32(raw[pos+16 : pos+20]))
		hsize := int(binary.LittleEndian.Uint32(raw[pos+20 : pos+24]))
		ssize := int(binary.LittleEndian.Uint32(raw[pos+24 : pos+28]))
		if lsize < 28+hsize || pos+lsize > len(raw) || ssize <= 0 {
			return 0, 0, false
		}
		if kind == guidSha256 && hsize == 0 && ssize == 48 {
			return pos, lsize, true
		}
		pos += lsize
	}
	return 0, 0, false
}

// applyNovelList appends novel records of list l onto cur according to mode.
func applyNovelList(cur []byte, l List, novel [][]byte, mode AppendMode) []byte {
	if mode == AppendModeCoalesce && l.Kind == guidSha256 && len(l.Header) == 0 && l.Width == 48 {
		if off, lsize, ok := findFirstSha256List(cur); ok {
			addBytes := len(novel) * 48
			out := make([]byte, 0, len(cur)+addBytes)
			out = append(out, cur[:off+lsize]...)
			for _, r := range novel {
				out = append(out, r...)
			}
			out = append(out, cur[off+lsize:]...)
			binary.LittleEndian.PutUint32(out[off+16:off+20], uint32(lsize+addBytes))
			return out
		}
	}
	enc := encodeList(l, novel)
	out := make([]byte, 0, len(cur)+len(enc))
	out = append(out, cur...)
	out = append(out, enc...)
	return out
}

// coalesceCanReach reports whether cur could still grow into target under
// AppendModeCoalesce. Both variables must have valid list framing, len(cur) <=
// len(target), and when cur starts with a SHA-256 list its records must be a
// prefix of target's first SHA-256 list while the bytes after that list match
// a prefix of target's trailing bytes.
func coalesceCanReach(cur, target []byte) bool {
	if len(cur) > len(target) {
		return false
	}
	if bytes.Equal(cur, target) {
		return true
	}
	cOff, cSize, cOk := findFirstSha256List(cur)
	tOff, tSize, tOk := findFirstSha256List(target)
	if !cOk {
		return bytes.HasPrefix(target, cur)
	}
	if !tOk || cOff != tOff || cSize > tSize {
		return false
	}
	if !bytes.Equal(cur[:cOff], target[:tOff]) {
		return false
	}
	if !bytes.Equal(cur[cOff+28:cOff+cSize], target[tOff+28:tOff+cSize]) {
		return false
	}
	return bytes.HasPrefix(target[tOff+tSize:], cur[cOff+cSize:])
}

// SimulateAppend computes the variable bytes after firmware appends payload.
// present is the set of record keys already in the variable; it is not modified.
// When the update adds nothing, next is the input slice unchanged.
func SimulateAppend(current []byte, payload *Database, present map[string]struct{}) (next []byte, keys []string, counts []int, err error) {
	return SimulateAppendWithMode(current, payload, present, AppendModeTrailing)
}

// SimulateAppendWithMode is SimulateAppend using the given firmware append mode.
func SimulateAppendWithMode(current []byte, payload *Database, present map[string]struct{}, mode AppendMode) (next []byte, keys []string, counts []int, err error) {
	var addedKeys map[string]struct{}
	out := current
	changed := false
	for _, l := range payload.Lists {
		if l.Kind != guidSha256 && l.Kind != guidX509 {
			return nil, nil, nil, fmt.Errorf("unsupported signature list type %s", guidText(l.Kind))
		}
		var novel [][]byte
		for _, r := range l.Records {
			k := RecordKey(l.Kind, r)
			if _, ok := present[k]; ok {
				continue
			}
			if addedKeys != nil {
				if _, dup := addedKeys[k]; dup {
					continue
				}
			}
			if novel == nil {
				novel = make([][]byte, 0, 8)
			}
			novel = append(novel, r)
			if addedKeys == nil {
				addedKeys = make(map[string]struct{}, 8)
			}
			addedKeys[k] = struct{}{}
		}
		if len(novel) == 0 {
			continue
		}
		out = applyNovelList(out, l, novel, mode)
		counts = append(counts, len(novel))
		changed = true
	}
	if !changed {
		return current, nil, nil, nil
	}
	keys = make([]string, 0, len(addedKeys))
	for k := range addedKeys {
		keys = append(keys, k)
	}
	return out, keys, counts, nil
}

// PrepareKeys precomputes the record key strings of every list so the search
// does not allocate a key per record per transition.
func PrepareKeys(db *Database) [][]string {
	out := make([][]string, len(db.Lists))
	for i, l := range db.Lists {
		ks := make([]string, len(l.Records))
		for j, r := range l.Records {
			ks[j] = RecordKey(l.Kind, r)
		}
		out[i] = ks
	}
	return out
}

// SimulateAppendUpdate is SimulateAppend using the keys precomputed on the update.
func SimulateAppendUpdate(current []byte, u *Update, present map[string]struct{}) ([]byte, []string, []int, error) {
	return SimulateAppendUpdateWithMode(current, u, present, AppendModeTrailing)
}

// SimulateAppendUpdateWithMode is SimulateAppendUpdate using the given firmware append mode.
func SimulateAppendUpdateWithMode(current []byte, u *Update, present map[string]struct{}, mode AppendMode) ([]byte, []string, []int, error) {
	lists := u.Env.Database.Lists
	if len(u.keyLists) != len(lists) {
		u.keyLists = PrepareKeys(u.Env.Database)
	}
	if mode == AppendModeCoalesce {
		out := current
		var added []string
		var counts []int
		changed := false
		for li, l := range lists {
			ks := u.keyLists[li]
			var novel [][]byte
			for ri, k := range ks {
				if _, ok := present[k]; ok {
					continue
				}
				if novel == nil {
					novel = make([][]byte, 0, 8)
				}
				novel = append(novel, l.Records[ri])
				added = append(added, k)
			}
			if len(novel) == 0 {
				continue
			}
			out = applyNovelList(out, l, novel, mode)
			counts = append(counts, len(novel))
			changed = true
		}
		if !changed {
			return current, nil, nil, nil
		}
		return out, added, counts, nil
	}
	var parts [][]byte
	var added []string
	var counts []int
	total := 0
	for li, l := range lists {
		ks := u.keyLists[li]
		var novel [][]byte
		for ri, k := range ks {
			if _, ok := present[k]; ok {
				continue
			}
			if novel == nil {
				novel = make([][]byte, 0, 8)
			}
			novel = append(novel, l.Records[ri])
			added = append(added, k)
		}
		if len(novel) == 0 {
			continue
		}
		enc := encodeList(l, novel)
		parts = append(parts, enc)
		counts = append(counts, len(novel))
		total += len(enc)
	}
	if len(parts) == 0 {
		return current, nil, nil, nil
	}
	out := make([]byte, 0, len(current)+total)
	out = append(out, current...)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out, added, counts, nil
}

// PresentKeys lists every record key in a database.
func PresentKeys(db *Database) map[string]struct{} {
	set := make(map[string]struct{})
	for _, l := range db.Lists {
		for _, r := range l.Records {
			set[RecordKey(l.Kind, r)] = struct{}{}
		}
	}
	return set
}

// RejectsDuplicateRecords reports whether one update repeats a record inside one payload.
func RejectsDuplicateRecords(payload *Database) bool {
	seen := map[string]struct{}{}
	for _, l := range payload.Lists {
		for _, r := range l.Records {
			k := RecordKey(l.Kind, r)
			if _, dup := seen[k]; dup {
				return true
			}
			seen[k] = struct{}{}
		}
	}
	return false
}

// sha256Hex is a small helper used throughout the reports.
func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// isAllZero reports whether every byte is zero.
func isAllZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// bytesEqual is bytes.Equal with nil-safe semantics.
func bytesEqual(a, b []byte) bool { return bytes.Equal(a, b) }
