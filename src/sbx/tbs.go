// SPDX-License-Identifier: MIT
package main

// Read-only access to the TPM through the TPM Base Services (tbs.dll): the
// measured boot log of the current boot, TPM2_PCR_Read of the SHA-256 bank and
// the advisory protector load check (tpmload.go).
// collect records both in collect.json (bootLog) so solve can check the PCR 7
// model on the locked PC itself, and verify compares PCR 7 with the kit's
// prediction.
//
// Nothing here writes to the TPM (the load check makes a transient object and
// flushes it). The Windows implementation (winTbsProbe) is
// only exercised on real hardware (hardware checklist, W10); tests replace
// tbsProbe with a fake. The command building and response parsing are plain
// functions with their own tests.

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TbsProbe reads the current boot's TCG log and single PCR values.
type TbsProbe interface {
	// CurrentBootLog returns the TCG2 (crypto-agile) log of the current boot.
	CurrentBootLog() ([]byte, error)
	// ReadPCR returns the SHA-256 bank value of one PCR (32 bytes).
	ReadPCR(index int) ([]byte, error)
	// LoadSealed loads a sealed object under the storage root key and flushes
	// it again. private and public are the whole TPM2B_PRIVATE and
	// TPM2B_PUBLIC. rc is the TPM response code (0: loaded); err means there is
	// no usable answer. Advisory, untested on physical TPMs.
	LoadSealed(private, public []byte) (rc uint32, err error)
}

// tbsProbe is the TPM access collect and verify use. Tests replace it.
var tbsProbe TbsProbe = winTbsProbe{}

// errTbsUnavailable is returned when tbs.dll or its exports are missing.
var errTbsUnavailable = errors.New("TBS is not available in this environment")

// BootLogInfo is collect.json's bootLog: what the current boot's measured log
// and the TPM say about the PCR 7 model.
type BootLogInfo struct {
	Present bool   `json:"present"`
	File    string `json:"file,omitempty"`
	// Model is "match" (the log's Secure Boot events replay to its PCR 7 and,
	// when PCR 7 was read, to the TPM), "mismatch" or "unknown".
	Model          string   `json:"model,omitempty"`
	Note           string   `json:"note,omitempty"`
	Reason         string   `json:"reason,omitempty"` // why the log is outside the model (see modelReasons)
	DbxEventDigest string   `json:"dbxEventDigest,omitempty"`
	Authorities    []string `json:"authorities,omitempty"` // EV_EFI_VARIABLE_AUTHORITY digests on PCR 7, in log order
	PCR7Replay     string   `json:"pcr7Replay,omitempty"`  // PCR 7 replayed from the log
	PCR7           string   `json:"pcr7,omitempty"`        // PCR 7 as read from the TPM
	PCR11          string   `json:"pcr11,omitempty"`       // PCR 11 as read from the TPM
}

// loggedAuthorityDigests returns the PCR 7 authority event digests of a
// parsed log, in order.
func loggedAuthorityDigests(events []LogEvent) []string {
	var out []string
	for _, e := range events {
		if e.PCR == 7 && e.Extended && e.Type == evVarAuth && len(e.Digest) == 32 {
			out = append(out, hex.EncodeToString(e.Digest))
		}
	}
	return out
}

// summariseBootLog turns AnalyseBootLog's result, the parsed events and the
// PCR values read from the TPM (nil when unavailable) into a BootLogInfo.
func summariseBootLog(bl *BootLog, events []LogEvent, pcr7, pcr11 []byte) *BootLogInfo {
	info := &BootLogInfo{Present: true, Authorities: loggedAuthorityDigests(events), PCR7Replay: bl.PCR7Value}
	if bl.EntrySHA256 != "" {
		info.DbxEventDigest = bl.EntrySHA256
	}
	if len(pcr7) == 32 {
		info.PCR7 = hex.EncodeToString(pcr7)
	}
	if len(pcr11) == 32 {
		info.PCR11 = hex.EncodeToString(pcr11)
	}
	var notes []string
	switch bl.Model {
	case "match":
		info.Model = "match"
		notes = append(notes, "the log's Secure Boot variable, separator and authority events replay to the log's PCR 7")
	case "mismatch":
		info.Model = "mismatch"
		info.Reason = bl.Reason
		note := "the log's PCR 7 has events this solver's model does not include"
		if bl.Reason != "" {
			note += " (" + bl.Reason + ")"
		}
		notes = append(notes, note)
	default:
		info.Model = "unknown"
		notes = append(notes, "the log holds no Secure Boot variable events on PCR 7")
	}
	if info.PCR7 != "" {
		if strings.EqualFold(info.PCR7, bl.PCR7Value) {
			notes = append(notes, "the log replays to the TPM's PCR 7")
		} else {
			info.Model = "mismatch"
			notes = append(notes, "the log does not replay to the TPM's PCR 7 (log "+shortHex(bl.PCR7Value, 16)+", TPM "+shortHex(info.PCR7, 16)+")")
		}
	}
	info.Note = strings.Join(notes, "; ")
	return info
}

// authorityHint parses a bootLog's authority digests. Malformed entries are
// dropped; nil when there is no usable sequence.
func (b *BootLogInfo) authorityHint() [][32]byte {
	if b == nil || !b.Present {
		return nil
	}
	var out [][32]byte
	for _, h := range b.Authorities {
		raw, err := hex.DecodeString(strings.TrimSpace(h))
		if err != nil || len(raw) != 32 {
			return nil
		}
		var d [32]byte
		copy(d[:], raw)
		out = append(out, d)
	}
	return out
}

// withAuthorityChain appends the logged authority sequence to an authority
// tree as one extra chain from the root. The chain's digests need not be db
// entries (WinRE from USB media can be signed under another certificate) and
// its length is not bounded by MaxAuthorities: it is a hint that adds
// candidates, never a constraint. Parents stay before children, so the tree
// walk in evaluate and verifySealed is unchanged.
func withAuthorityChain(tree []authStep, chain [][32]byte) []authStep {
	if len(chain) == 0 || len(chain) > 127 {
		return tree
	}
	out := make([]authStep, len(tree), len(tree)+len(chain))
	copy(out, tree)
	parent := int32(0)
	for i, d := range chain {
		out = append(out, authStep{parent: parent, digest: d, depth: int8(i + 1)})
		parent = int32(len(out) - 1)
	}
	return out
}

// ---------- TPM2_PCR_Read command and response ----------

const (
	tpmStNoSessions = 0x8001
	tpmCcPcrRead    = 0x0000017E
	tpmAlgSHA256    = 0x000B
)

// buildPCRReadCommand is TPM2_PCR_Read for one PCR of the SHA-256 bank.
func buildPCRReadCommand(index int) ([]byte, error) {
	if index < 0 || index > 23 {
		return nil, fmt.Errorf("PCR index %d is out of range", index)
	}
	cmd := make([]byte, 0, 20)
	cmd = binary.BigEndian.AppendUint16(cmd, tpmStNoSessions)
	cmd = binary.BigEndian.AppendUint32(cmd, 0) // size, set below
	cmd = binary.BigEndian.AppendUint32(cmd, tpmCcPcrRead)
	cmd = binary.BigEndian.AppendUint32(cmd, 1) // TPML_PCR_SELECTION.count
	cmd = binary.BigEndian.AppendUint16(cmd, tpmAlgSHA256)
	sel := []byte{0, 0, 0}
	sel[index/8] = 1 << uint(index%8)
	cmd = append(cmd, byte(len(sel)))
	cmd = append(cmd, sel...)
	binary.BigEndian.PutUint32(cmd[2:6], uint32(len(cmd)))
	return cmd, nil
}

// parsePCRReadResponse returns the SHA-256 value of PCR index from a
// TPM2_PCR_Read response, checking that the TPM selected exactly that PCR.
func parsePCRReadResponse(resp []byte, index int) ([]byte, error) {
	if len(resp) < 10 {
		return nil, errors.New("TPM 2.0 command failed: response too short")
	}
	size := int(binary.BigEndian.Uint32(resp[2:6]))
	rc := binary.BigEndian.Uint32(resp[6:10])
	if rc != 0 {
		return nil, fmt.Errorf("TPM 2.0 command failed: TPM2_PCR_Read response code 0x%X", rc)
	}
	if size < 10 || size > len(resp) {
		return nil, errors.New("TPM 2.0 command failed: response size field is wrong")
	}
	r := resp[10:size]
	need := func(n int) error {
		if len(r) < n {
			return errors.New("TPM 2.0 command failed: TPM2_PCR_Read response is truncated")
		}
		return nil
	}
	if err := need(8); err != nil {
		return nil, err
	}
	r = r[4:] // pcrUpdateCounter
	count := binary.BigEndian.Uint32(r)
	r = r[4:]
	if count > 16 {
		return nil, errors.New("TPM 2.0 command failed: implausible PCR selection count")
	}
	selected := false
	for i := uint32(0); i < count; i++ {
		if err := need(3); err != nil {
			return nil, err
		}
		alg := binary.BigEndian.Uint16(r)
		n := int(r[2])
		r = r[3:]
		if err := need(n); err != nil {
			return nil, err
		}
		if alg == tpmAlgSHA256 && index/8 < n && r[index/8]&(1<<uint(index%8)) != 0 {
			selected = true
		}
		r = r[n:]
	}
	if !selected {
		return nil, fmt.Errorf("the TPM returned no SHA-256 value for PCR %d (the SHA-256 bank may not be active)", index)
	}
	if err := need(4); err != nil {
		return nil, err
	}
	digests := binary.BigEndian.Uint32(r)
	r = r[4:]
	if digests < 1 {
		return nil, fmt.Errorf("the TPM returned no SHA-256 value for PCR %d", index)
	}
	if err := need(2); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(r))
	r = r[2:]
	if n != 32 {
		return nil, fmt.Errorf("TPM 2.0 command failed: PCR %d digest is %d bytes, want 32", index, n)
	}
	if err := need(n); err != nil {
		return nil, err
	}
	return append([]byte(nil), r[:n]...), nil
}

// ---------- Windows implementation (hardware only) ----------

var (
	modTbs                  = windows.NewLazySystemDLL("tbs.dll")
	procTbsiGetTCGLogEx     = modTbs.NewProc("Tbsi_Get_TCG_Log_Ex")
	procTbsiGetTCGLog       = modTbs.NewProc("Tbsi_Get_TCG_Log")
	procTbsiContextCreate   = modTbs.NewProc("Tbsi_Context_Create")
	procTbsipContextClose   = modTbs.NewProc("Tbsip_Context_Close")
	procTbsipSubmitCommand  = modTbs.NewProc("Tbsip_Submit_Command")
	tbsLogTypeSRTMCurrent   = uint32(0) // TBS_TCGLOG_SRTM_CURRENT: the static-root log of this boot
	tbsContextVersionTwo    = uint32(2)
	tbsIncludeTpm20         = uint32(1 << 2) // TBS_CONTEXT_PARAMS2: includeTpm20, not includeTpm12
	tbsCommandLocalityZero  = uintptr(0)
	tbsCommandPriorityNorm  = uintptr(200)
	tbsInsufficientBuffer   = uint32(0x80284005)
	tbsMaxLogBytes          = uint32(16 << 20)
	tbsMaxPCRResponseBytes  = 512
	tbsErrServiceNotRunning = uint32(0x80284008)
	tbsErrTpmNotFound       = uint32(0x8028400F)
)

type winTbsProbe struct{}

func tbsError(call string, rc uint32) error {
	switch rc {
	case tbsErrServiceNotRunning:
		return fmt.Errorf("%s: %w (the TBS service is not running, 0x%08X)", call, errTbsUnavailable, rc)
	case tbsErrTpmNotFound:
		return fmt.Errorf("%s: no compatible TPM was found (0x%08X)", call, rc)
	}
	return fmt.Errorf("%s failed with TBS result 0x%08X", call, rc)
}

// tbsContextParams2 is TBS_CONTEXT_PARAMS2: version, then the flag bits.
type tbsContextParams2 struct {
	version uint32
	flags   uint32
}

func (winTbsProbe) openContext() (uintptr, error) {
	if procTbsiContextCreate.Find() != nil || procTbsipContextClose.Find() != nil {
		return 0, errTbsUnavailable
	}
	params := tbsContextParams2{version: tbsContextVersionTwo, flags: tbsIncludeTpm20}
	var h uintptr
	rc, _, _ := procTbsiContextCreate.Call(uintptr(unsafe.Pointer(&params)), uintptr(unsafe.Pointer(&h)))
	if uint32(rc) != 0 {
		return 0, tbsError("Tbsi_Context_Create", uint32(rc))
	}
	return h, nil
}

func (winTbsProbe) closeContext(h uintptr) {
	if h != 0 {
		_, _, _ = procTbsipContextClose.Call(h)
	}
}

// CurrentBootLog asks for the size first and then the log, growing the buffer
// if the log grew in between.
func (p winTbsProbe) CurrentBootLog() ([]byte, error) {
	if modTbs.Load() != nil {
		return nil, errTbsUnavailable
	}
	if procTbsiGetTCGLogEx.Find() == nil {
		return tbsGrowRead("Tbsi_Get_TCG_Log_Ex", func(buf []byte, n *uint32) uint32 {
			var ptr uintptr
			if len(buf) > 0 {
				ptr = uintptr(unsafe.Pointer(&buf[0]))
			}
			rc, _, _ := procTbsiGetTCGLogEx.Call(uintptr(tbsLogTypeSRTMCurrent), ptr, uintptr(unsafe.Pointer(n)))
			return uint32(rc)
		})
	}
	if procTbsiGetTCGLog.Find() != nil {
		return nil, errTbsUnavailable
	}
	h, err := p.openContext()
	if err != nil {
		return nil, err
	}
	defer p.closeContext(h)
	return tbsGrowRead("Tbsi_Get_TCG_Log", func(buf []byte, n *uint32) uint32 {
		var ptr uintptr
		if len(buf) > 0 {
			ptr = uintptr(unsafe.Pointer(&buf[0]))
		}
		rc, _, _ := procTbsiGetTCGLog.Call(h, ptr, uintptr(unsafe.Pointer(n)))
		return uint32(rc)
	})
}

// tbsGrowRead calls a TBS "fill this buffer" function: first with no buffer
// for the size, then with buffers of that size (doubling on
// TBS_E_INSUFFICIENT_BUFFER) up to tbsMaxLogBytes.
func tbsGrowRead(name string, call func(buf []byte, n *uint32) uint32) ([]byte, error) {
	var n uint32
	rc := call(nil, &n)
	if rc != 0 && rc != tbsInsufficientBuffer {
		return nil, tbsError(name, rc)
	}
	if n == 0 {
		n = 64 << 10
	}
	for attempt := 0; attempt < 8; attempt++ {
		if n > tbsMaxLogBytes {
			return nil, fmt.Errorf("%s: the boot log is larger than %d bytes", name, tbsMaxLogBytes)
		}
		buf := make([]byte, n)
		got := n
		rc = call(buf, &got)
		if rc == 0 {
			if got > n {
				return nil, fmt.Errorf("%s returned a size larger than its buffer", name)
			}
			if got == 0 {
				return nil, fmt.Errorf("%s returned an empty log", name)
			}
			return buf[:got], nil
		}
		if rc != tbsInsufficientBuffer {
			return nil, tbsError(name, rc)
		}
		if got > n {
			n = got
		} else {
			n *= 2
		}
	}
	return nil, fmt.Errorf("%s kept asking for a larger buffer", name)
}

// ReadPCR submits TPM2_PCR_Read for one PCR of the SHA-256 bank.
func (p winTbsProbe) ReadPCR(index int) ([]byte, error) {
	cmd, err := buildPCRReadCommand(index)
	if err != nil {
		return nil, err
	}
	if modTbs.Load() != nil || procTbsipSubmitCommand.Find() != nil {
		return nil, errTbsUnavailable
	}
	h, err := p.openContext()
	if err != nil {
		return nil, err
	}
	defer p.closeContext(h)
	resp := make([]byte, tbsMaxPCRResponseBytes)
	n := uint32(len(resp))
	rc, _, _ := procTbsipSubmitCommand.Call(h, tbsCommandLocalityZero, tbsCommandPriorityNorm,
		uintptr(unsafe.Pointer(&cmd[0])), uintptr(len(cmd)),
		uintptr(unsafe.Pointer(&resp[0])), uintptr(unsafe.Pointer(&n)))
	if uint32(rc) != 0 {
		return nil, fmt.Errorf("TPM 2.0 command failed: %w", tbsError("Tbsip_Submit_Command", uint32(rc)))
	}
	if int(n) > len(resp) {
		return nil, errors.New("TPM 2.0 command failed: response larger than its buffer")
	}
	return parsePCRReadResponse(resp[:n], index)
}

// LoadSealed runs tpmLoadSealed in one TBS context, so the resource manager
// keeps the transient handle valid for the flush.
func (p winTbsProbe) LoadSealed(private, public []byte) (uint32, error) {
	if modTbs.Load() != nil || procTbsipSubmitCommand.Find() != nil {
		return 0, errTbsUnavailable
	}
	h, err := p.openContext()
	if err != nil {
		return 0, err
	}
	defer p.closeContext(h)
	return tpmLoadSealed(func(cmd []byte) ([]byte, error) {
		resp := make([]byte, tpmMaxCommand)
		n := uint32(len(resp))
		rc, _, _ := procTbsipSubmitCommand.Call(h, tbsCommandLocalityZero, tbsCommandPriorityNorm,
			uintptr(unsafe.Pointer(&cmd[0])), uintptr(len(cmd)),
			uintptr(unsafe.Pointer(&resp[0])), uintptr(unsafe.Pointer(&n)))
		if uint32(rc) != 0 {
			return nil, tbsError("Tbsip_Submit_Command", uint32(rc))
		}
		if int(n) > len(resp) {
			return nil, errors.New("TPM response larger than its buffer")
		}
		return resp[:n], nil
	}, private, public)
}
