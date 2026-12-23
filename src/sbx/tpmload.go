// SPDX-License-Identifier: MIT
package main

// The advisory TPM protector check: can this TPM still load the sealed key of a
// BitLocker TPM protector? After a TPM clear, a firmware TPM reset or a system
// board replacement it cannot, and no Secure Boot variable write will bring the
// drive back; only the recovery password will. Without this check that looks
// exactly like a PCR mismatch.
//
// collect sends TPM2_ReadPublic for the storage root key, TPM2_Load of the
// protector's blobs under it, and TPM2_FlushContext for the loaded object.
// Load makes a transient object only: nothing is unsealed, no PCR changes and
// nothing is written to the TPM. ReadPublic comes first so that the empty
// password is only ever used on a key with noDA set, where a wrong password
// cannot count towards the dictionary-attack lockout.
//
// UNTESTED ON PHYSICAL TPMs. The result is advisory: it is shown to the
// technician and never makes collect, solve, kit, apply or verify refuse.
//
// Layouts follow the TPM 2.0 Library specification: Part 1 (19.4 Password
// Authorizations), Part 2 (command codes, TPM_RS_PW, response code formats,
// TPMA_OBJECT, TPMT_PUBLIC) and Part 3 (4.4 AuthorizationSize and
// ParameterSize; TPM2_Load, TPM2_ReadPublic, TPM2_FlushContext).

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
)

const (
	tpmStSessions     = 0x8002
	tpmCcLoad         = 0x00000157
	tpmCcFlushContext = 0x00000165
	tpmCcReadPublic   = 0x00000173
	tpmRsPw           = 0x40000009
	tpmSrkHandle      = 0x81000001 // the storage root key Windows provisions
	tpmaObjectNoDA    = 1 << 10
	tpmHtTransient    = 0x80
	tpmMaxCommand     = 4096
)

// Results of the check.
const (
	tpmLoadLoads    = "loads"    // this TPM loaded the protector's key
	tpmLoadRejected = "rejected" // this TPM cannot load it
	tpmLoadNoSRK    = "no-srk"   // there is no key at 0x81000001
	tpmLoadUnknown  = "unknown"  // no answer either way
)

// TpmLoad is bitlocker.json's tpmLoad for one protector.
type TpmLoad struct {
	Result string `json:"result"`
	Code   string `json:"code,omitempty"` // TPM response code, when the TPM answered
	Note   string `json:"note,omitempty"`
}

func tpmCommand(tag uint16, code uint32, body []byte) []byte {
	cmd := binary.BigEndian.AppendUint16(nil, tag)
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(10+len(body)))
	cmd = binary.BigEndian.AppendUint32(cmd, code)
	return append(cmd, body...)
}

// sizedBuffer reports whether b is one whole TPM2B: a size and that many bytes.
func sizedBuffer(b []byte) bool {
	return len(b) > 2 && int(binary.BigEndian.Uint16(b)) == len(b)-2
}

// buildReadPublicCommand is TPM2_ReadPublic without sessions.
func buildReadPublicCommand(handle uint32) []byte {
	return tpmCommand(tpmStNoSessions, tpmCcReadPublic, binary.BigEndian.AppendUint32(nil, handle))
}

// buildLoadCommand is TPM2_Load under parent with an empty password
// authorization. private and public are the whole TPM2B_PRIVATE and
// TPM2B_PUBLIC, size fields included.
func buildLoadCommand(parent uint32, private, public []byte) ([]byte, error) {
	if !sizedBuffer(private) || !sizedBuffer(public) || len(private)+len(public) > tpmMaxCommand-27 {
		return nil, errors.New("the protector's TPM blobs are not usable")
	}
	body := binary.BigEndian.AppendUint32(nil, parent)
	body = binary.BigEndian.AppendUint32(body, 9)       // authorizationSize
	body = binary.BigEndian.AppendUint32(body, tpmRsPw) // sessionHandle
	body = binary.BigEndian.AppendUint16(body, 0)       // nonceCaller: empty
	body = append(body, 0)                              // sessionAttributes
	body = binary.BigEndian.AppendUint16(body, 0)       // password: empty
	body = append(body, private...)
	body = append(body, public...)
	return tpmCommand(tpmStSessions, tpmCcLoad, body), nil
}

// buildFlushContextCommand is TPM2_FlushContext; the handle is a parameter.
func buildFlushContextCommand(handle uint32) []byte {
	return tpmCommand(tpmStNoSessions, tpmCcFlushContext, binary.BigEndian.AppendUint32(nil, handle))
}

// parseTpmResponse splits a response into its tag, response code and the bytes
// after the header.
func parseTpmResponse(resp []byte) (tag uint16, rc uint32, body []byte, err error) {
	if len(resp) < 10 {
		return 0, 0, nil, errors.New("TPM response too short")
	}
	size := int(binary.BigEndian.Uint32(resp[2:6]))
	if size < 10 || size > len(resp) {
		return 0, 0, nil, errors.New("TPM response size field is wrong")
	}
	return binary.BigEndian.Uint16(resp), binary.BigEndian.Uint32(resp[6:10]), resp[10:size], nil
}

// tpmLoadSealed runs the three commands through submit. rc is the TPM's
// response code (0: the key loaded); err means there is no usable answer.
func tpmLoadSealed(submit func(cmd []byte) ([]byte, error), private, public []byte) (uint32, error) {
	load, err := buildLoadCommand(tpmSrkHandle, private, public)
	if err != nil {
		return 0, err
	}
	send := func(cmd []byte) (uint16, uint32, []byte, error) {
		resp, serr := submit(cmd)
		if serr != nil {
			return 0, 0, nil, serr
		}
		return parseTpmResponse(resp)
	}

	_, rc, body, err := send(buildReadPublicCommand(tpmSrkHandle))
	if err != nil || rc != 0 {
		return rc, err
	}
	// TPM2B_PUBLIC: size(2), then type(2), nameAlg(2), objectAttributes(4).
	if len(body) < 10 {
		return 0, errors.New("TPM2_ReadPublic response is truncated")
	}
	if binary.BigEndian.Uint32(body[6:10])&tpmaObjectNoDA == 0 {
		return 0, errors.New("the key at 0x81000001 has dictionary-attack protection; the load was not tried")
	}

	tag, rc, body, err := send(load)
	if err != nil || rc != 0 {
		return rc, err
	}
	if tag != tpmStSessions || len(body) < 4 {
		return 0, errors.New("TPM2_Load response is malformed")
	}
	handle := binary.BigEndian.Uint32(body)
	if handle>>24 != tpmHtTransient {
		return 0, fmt.Errorf("TPM2_Load returned 0x%08X, not a transient handle", handle)
	}
	// A failed flush does not change the answer: closing the TBS context
	// releases the object too.
	_, _ = submit(buildFlushContextCommand(handle))
	return 0, nil
}

// classifyTpmLoad turns a response code into a result. A format-one code (bit
// 7) is: error number in bits 0-5, bit 6 "a parameter", and the number of the
// parameter, handle or session in bits 8-11.
func classifyTpmLoad(rc uint32, err error) *TpmLoad {
	if err != nil {
		return &TpmLoad{Result: tpmLoadUnknown, Note: err.Error()}
	}
	if rc == 0 {
		return &TpmLoad{Result: tpmLoadLoads, Note: "this TPM loaded the protector's sealed key"}
	}
	code := fmt.Sprintf("0x%X", rc)
	if rc < 0x1000 && rc&0x80 != 0 {
		errNum, param, n := rc&0x3F, rc&0x40 != 0, rc>>8&0xF
		switch {
		case errNum == 0x1F && param && n == 1: // TPM_RC_INTEGRITY on inPrivate
			return &TpmLoad{Result: tpmLoadRejected, Code: code, Note: "this TPM cannot load the protector: TPM cleared or reset, or a different system board"}
		case errNum == 0x0B && !param && n == 1: // TPM_RC_HANDLE on the parent
			return &TpmLoad{Result: tpmLoadNoSRK, Code: code, Note: "the TPM has no storage root key at 0x81000001"}
		}
	}
	return &TpmLoad{Result: tpmLoadUnknown, Code: code, Note: "unexpected TPM response code"}
}

// checkTPMProtectors runs the check for every TPM protector whose blobs were
// parsed, stores the result on it and returns "loads=1,rejected=1" ("" when
// there was nothing to check).
func checkTPMProtectors(bl *BitlockerReport, dlog *diagLogger) string {
	for vi := range bl.Volumes {
		v := &bl.Volumes[vi]
		for pi := range v.Protectors {
			p := &v.Protectors[pi]
			if !p.HasTPM || p.Policy == nil || p.Policy.private == nil {
				continue
			}
			p.TPMLoad = classifyTpmLoad(tbsProbe.LoadSealed(p.Policy.private, p.Policy.public))
			dlog.log("tpmLoad (advisory): disk=%d part=%d result=%s code=%s note=%q", v.Disk, v.Partition, p.TPMLoad.Result, p.TPMLoad.Code, p.TPMLoad.Note)
		}
	}
	return tpmLoadSummary(bl)
}

func tpmLoadSummary(bl *BitlockerReport) string {
	if bl == nil {
		return ""
	}
	count := map[string]int{}
	for _, v := range bl.Volumes {
		for _, p := range v.Protectors {
			if p.TPMLoad != nil {
				count[p.TPMLoad.Result]++
			}
		}
	}
	parts := make([]string, 0, len(count))
	for result, n := range count {
		parts = append(parts, fmt.Sprintf("%s=%d", result, n))
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

// tpmDoesNotRecognise reports whether every checked protector is rejected or
// has no storage root key. An unknown result counts against it: that protector
// might be fine.
func tpmDoesNotRecognise(bl *BitlockerReport) bool {
	if bl == nil {
		return false
	}
	checked := 0
	for _, v := range bl.Volumes {
		for _, p := range v.Protectors {
			if p.TPMLoad == nil {
				continue
			}
			if p.TPMLoad.Result != tpmLoadRejected && p.TPMLoad.Result != tpmLoadNoSRK {
				return false
			}
			checked++
		}
	}
	return checked > 0
}

const tpmNotRecognisedWarning = "THE TPM DOES NOT RECOGNISE THIS PROTECTOR: restoring Secure Boot variables cannot unlock the drive, and only the 48-digit recovery key will. The TPM was probably cleared or reset, or the system board replaced. (Advisory check, not yet tested on a physical TPM.)"
