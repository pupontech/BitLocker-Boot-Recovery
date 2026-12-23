// SPDX-License-Identifier: MIT
package main

// TCG2 crypto-agile event log parsing (Windows keeps these in
// C:\Windows\Logs\MeasuredBoot\<n>-<m>.log). Used by `snapshot` to prove the
// PCR 7 model against this PC's own boot history, and by tests.

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	evSeparator = 0x00000004
	evNoAction  = 0x00000003
	evVarConfig = 0x80000001
	evVarAuth   = 0x800000E0
	sha256AlgID = 0x000B
)

// LogEvent is one event of a TCG2 log.
type LogEvent struct {
	PCR      uint32
	Type     uint32
	Digest   []byte // SHA-256 digest, nil when the event has no SHA-256 bank entry
	Data     []byte
	Extended bool // false for EV_NO_ACTION and events without a SHA-256 digest
}

// LogVar is one Secure Boot variable measurement found in the log.
type LogVar struct {
	Name        string
	Data        []byte
	Digest      []byte
	Type        uint32
	HashMatches bool // SHA-256(data) equals the recorded digest
}

// BootLog is the parsed summary of one measured boot log.
type BootLog struct {
	Path          string    `json:"path"`
	Modified      time.Time `json:"modified"`
	Size          int       `json:"size"`
	Events        int       `json:"events"`
	PCR7Events    int       `json:"pcr7Events"`
	PCR7Value     string    `json:"pcr7Value"` // replayed SHA-256 PCR 7 value
	Variables     []LogVar  `json:"-"`
	VarChecks     int       `json:"varChecks"`
	VarChecksOK   int       `json:"varChecksOK"`
	Authorities   int       `json:"authorities"`
	Model         string    `json:"model"`            // "match", "mismatch" or "no-vars"
	Reason        string    `json:"reason,omitempty"` // why a mismatch: ";"-separated codes
	SecureBootVal []byte    `json:"-"`
	Dbx           []byte    `json:"-"`
	DbxSHA256     string    `json:"dbxSha256,omitempty"`
	DbxBytes      int       `json:"dbxBytes,omitempty"`
	EntrySHA256   string    `json:"entrySha256,omitempty"` // dbx event digest recorded in the log
}

// ParseLog parses the crypto-agile log, keeping the SHA-256 bank.
func ParseLog(raw []byte) ([]LogEvent, error) {
	if len(raw) < 32+28 {
		return nil, errors.New("log too short")
	}
	headerSize := int(binary.LittleEndian.Uint32(raw[28:32]))
	if headerSize < 28 || 32+headerSize > len(raw) {
		return nil, errors.New("bad spec header size")
	}
	spec := raw[32 : 32+headerSize]
	count := int(binary.LittleEndian.Uint32(spec[24:28]))
	if count < 0 || count > 16 || 28+4*count > len(spec) {
		return nil, errors.New("bad algorithm table")
	}
	sizes := map[uint16]int{}
	for i := 0; i < count; i++ {
		alg := binary.LittleEndian.Uint16(spec[28+4*i:])
		size := int(binary.LittleEndian.Uint16(spec[28+4*i+2:]))
		sizes[alg] = size
	}
	shaSize, ok := sizes[sha256AlgID]
	if !ok || shaSize != 32 {
		return nil, errors.New("log has no SHA-256 bank")
	}
	var events []LogEvent
	offset := 32 + headerSize
	for offset+12 <= len(raw) {
		pcr := binary.LittleEndian.Uint32(raw[offset:])
		typ := binary.LittleEndian.Uint32(raw[offset+4:])
		n := int(binary.LittleEndian.Uint32(raw[offset+8:]))
		if n <= 0 || n > 8 {
			break
		}
		cursor := offset + 12
		var digest []byte
		bad := false
		for i := 0; i < n; i++ {
			if cursor+2 > len(raw) {
				bad = true
				break
			}
			alg := binary.LittleEndian.Uint16(raw[cursor:])
			size, known := sizes[alg]
			if !known || cursor+2+size > len(raw) {
				bad = true
				break
			}
			if alg == sha256AlgID {
				digest = append([]byte(nil), raw[cursor+2:cursor+2+size]...)
			}
			cursor += 2 + size
		}
		if bad || cursor+4 > len(raw) {
			break
		}
		dataSize := int(binary.LittleEndian.Uint32(raw[cursor:]))
		cursor += 4
		if dataSize < 0 || cursor+dataSize > len(raw) {
			break
		}
		data := append([]byte(nil), raw[cursor:cursor+dataSize]...)
		extended := typ != evNoAction && digest != nil
		events = append(events, LogEvent{PCR: pcr, Type: typ, Digest: digest, Data: data, Extended: extended})
		offset = cursor + dataSize
	}
	return events, nil
}

// ParseVariableEvent splits UEFI_VARIABLE_DATA into name and value.
func ParseVariableEvent(data []byte) (guid [16]byte, name string, value []byte, err error) {
	if len(data) < 32 {
		return guid, "", nil, errors.New("variable event too short")
	}
	copy(guid[:], data[:16])
	nameUnits := binary.LittleEndian.Uint64(data[16:24])
	dataLen := binary.LittleEndian.Uint64(data[24:32])
	if nameUnits > 256 || dataLen > 4*1024*1024 {
		return guid, "", nil, errors.New("variable event lengths are implausible")
	}
	nameBytes := int(nameUnits) * 2
	end := 32 + nameBytes + int(dataLen)
	if end > len(data) {
		return guid, "", nil, errors.New("variable event overruns its data")
	}
	units := make([]uint16, nameUnits)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(data[32+2*i:])
	}
	name = string(utf16.Decode(units))
	value = append([]byte(nil), data[32+nameBytes:end]...)
	return guid, name, value, nil
}

// modelVariables are the variable events the PCR 7 model expects, in order.
var modelVariables = []string{"SecureBoot", "PK", "KEK", "db", "dbx"}

// modelReasons lists what keeps a log with variable events outside the model:
// names is the expected variables found, in log order; extra is what else was
// seen on PCR 7; separators counts EV_SEPARATOR. Empty means the model applies.
func modelReasons(names, extra []string, separators int) []string {
	count := map[string]int{}
	for _, n := range names {
		count[n]++
	}
	var out []string
	seen := map[string]bool{}
	add := func(r string) {
		if !seen[r] && len(out) < 16 {
			seen[r] = true
			out = append(out, r)
		}
	}
	for _, e := range extra {
		add(e)
	}
	complete := true
	for _, n := range modelVariables {
		switch {
		case count[n] == 0:
			add("missing-variable=" + n)
			complete = false
		case count[n] > 1:
			add("repeated-variable=" + n)
			complete = false
		}
	}
	if complete && strings.Join(names, ",") != strings.Join(modelVariables, ",") {
		add("variable-order")
	}
	switch {
	case separators == 0:
		add("missing-separator")
	case separators > 1:
		add("repeated-separator")
	}
	return out
}

// AnalyseBootLog parses one log, replays PCR 7 and checks the event model: the
// SecureBoot, PK, KEK, db and dbx events once each in that order, a separator,
// authority events and nothing else, replaying to the log's PCR 7. A log with
// no variable events is "no-vars"; anything else outside the model is
// "mismatch" with the reason.
func AnalyseBootLog(path string) (*BootLog, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	events, err := ParseLog(raw)
	if err != nil {
		return nil, err
	}
	bl := &BootLog{Path: filepath.Base(path), Modified: info.ModTime().UTC(), Size: len(raw), Events: len(events)}
	var pcr7 [32]byte
	var vars []LogVar
	var varDigests [][32]byte
	var authDigests [][32]byte
	var sepDigest [32]byte
	separators, variableEvents := 0, 0
	var names, extra []string
	for _, e := range events {
		if e.PCR != 7 {
			continue
		}
		bl.PCR7Events++
		if !e.Extended {
			continue
		}
		var d [32]byte
		copy(d[:], e.Digest)
		pcr7 = ExtendPCR(pcr7, d)
		switch e.Type {
		case evVarConfig:
			variableEvents++
			guid, name, value, perr := ParseVariableEvent(e.Data)
			if perr != nil {
				extra = append(extra, "unreadable-variable-event")
				continue
			}
			lv := LogVar{Name: name, Data: value, Digest: e.Digest, Type: e.Type}
			sum := sha256.Sum256(e.Data)
			lv.HashMatches = bytesEqual(sum[:], e.Digest)
			bl.VarChecks++
			if lv.HashMatches {
				bl.VarChecksOK++
			}
			vars = append(vars, lv)
			want, gerr := VariableGUID(name)
			if gerr == nil && guid == want && slices.Contains(modelVariables, name) {
				names = append(names, name)
				varDigests = append(varDigests, d)
			} else {
				extra = append(extra, "extra-variable="+kitCleanName(shortHex(name, 32)))
			}
		case evSeparator:
			sepDigest = d
			separators++
		case evVarAuth:
			bl.Authorities++
			authDigests = append(authDigests, d)
		default:
			extra = append(extra, fmt.Sprintf("unexpected-event=0x%08X", e.Type))
		}
	}
	bl.PCR7Value = hexOf(pcr7[:])
	bl.Variables = vars
	for _, v := range vars {
		switch v.Name {
		case "SecureBoot":
			bl.SecureBootVal = v.Data
		case "dbx":
			bl.Dbx = v.Data
			bl.DbxSHA256 = sha256Hex(v.Data)
			bl.DbxBytes = len(v.Data)
			bl.EntrySHA256 = hexOf(v.Digest)
		}
	}
	// Model replay: the variable events in log order, then separator, then authorities.
	if variableEvents == 0 {
		bl.Model = "no-vars"
		return bl, nil
	}
	bl.Model = "mismatch"
	if reasons := modelReasons(names, extra, separators); len(reasons) > 0 {
		bl.Reason = strings.Join(reasons, ";")
		return bl, nil
	}
	var model [32]byte
	model = ExtendAll(model, varDigests...)
	model = ExtendPCR(model, sepDigest)
	model = ExtendAll(model, authDigests...)
	if bytesEqual(model[:], pcr7[:]) {
		bl.Model = "match"
	} else {
		bl.Reason = "event-order"
	}
	return bl, nil
}

// AnalyseBootDir analyses up to limit newest logs in a folder.
func AnalyseBootDir(dir string, limit int) ([]*BootLog, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.EqualFold(filepath.Ext(e.Name()), ".log") {
			names = append(names, filepath.Join(dir, e.Name()))
		}
	}
	sort.Slice(names, func(i, j int) bool {
		ai, _ := os.Stat(names[i])
		aj, _ := os.Stat(names[j])
		if ai == nil || aj == nil {
			return names[i] < names[j]
		}
		return ai.ModTime().After(aj.ModTime())
	})
	if limit > 0 && len(names) > limit {
		names = names[:limit]
	}
	var out []*BootLog
	for _, n := range names {
		bl, err := AnalyseBootLog(n)
		if err != nil {
			out = append(out, &BootLog{Path: filepath.Base(n), Model: "unreadable: " + err.Error()})
			continue
		}
		out = append(out, bl)
	}
	return out, nil
}

// FormatBootLogLine is a one-line human summary.
func FormatBootLogLine(bl *BootLog) string {
	return fmt.Sprintf("%s  pcr7=%s  events=%d  vars=%d/%d  authorities=%d  model=%s",
		bl.Path, shortHex(bl.PCR7Value, 12), bl.PCR7Events, bl.VarChecksOK, bl.VarChecks, bl.Authorities, bl.Model)
}

func shortHex(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
