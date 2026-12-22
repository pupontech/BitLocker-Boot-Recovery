// SPDX-License-Identifier: MIT
package main

// UEFI firmware variable access for Windows and WinRE.
//
// Reads go through ntdll!NtQuerySystemEnvironmentValueEx so the exact length
// and attributes come back (GetFirmwareEnvironmentVariableExW has no clean way
// to learn the length). Writes go through ntdll!NtSetSystemEnvironmentValueEx,
// the same call SetFirmwareEnvironmentVariableExW makes. Both need
// SeSystemEnvironmentPrivilege, held by an elevated administrator and by the
// SYSTEM prompt in WinRE.

import (
	"encoding/hex"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modNtdll           = windows.NewLazySystemDLL("ntdll.dll")
	procQueryEnvValue  = modNtdll.NewProc("NtQuerySystemEnvironmentValueEx")
	procSetEnvValue    = modNtdll.NewProc("NtSetSystemEnvironmentValueEx")
	modKernel32        = windows.NewLazySystemDLL("kernel32.dll")
	procGetFirmwareTbl = modKernel32.NewProc("GetSystemFirmwareTable")
	modAdvapi32        = windows.NewLazySystemDLL("advapi32.dll")
	procAdjustPrivs    = modAdvapi32.NewProc("AdjustTokenPrivileges")
)

type unicodeString struct {
	Length        uint16
	MaximumLength uint16
	Buffer        *uint16
}

const (
	statusSuccess               = 0x00000000
	statusBufferTooSmall        = 0xC0000023
	statusVariableNotFound      = 0xC0000100
	statusObjectNameNotFound    = 0xC0000034
	statusAccessDenied          = 0xC0000022
	statusPrivilegeNotHeld      = 0xC0000061
	statusNotSupported          = 0xC00000BB
	statusInsufficientResources = 0xC000009A
	statusMediaWriteProtected   = 0xC00000A2
)

// EnablePrivilege turns on a named privilege for this process.
func EnablePrivilege(name string) error {
	proc := windows.CurrentProcess()
	var token windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		return fmt.Errorf("open process token: %w", err)
	}
	defer token.Close()
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &luid); err != nil {
		return fmt.Errorf("look up privilege %s: %w", name, err)
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	// Call AdjustTokenPrivileges directly: the API reports "not all privileges
	// were assigned" (the account does not hold the privilege) as a successful
	// call plus a last error, which the wrapper does not expose.
	r1, _, callErr := procAdjustPrivs.Call(uintptr(token), 0, uintptr(unsafe.Pointer(&tp)), 0, 0, 0)
	if r1 == 0 {
		return fmt.Errorf("enable privilege %s: %v", name, callErr)
	}
	if !errors.Is(callErr, windows.ERROR_SUCCESS) {
		if errors.Is(callErr, windows.ERROR_NOT_ALL_ASSIGNED) {
			return fmt.Errorf("the account does not hold the %s privilege (run elevated)", name)
		}
		return fmt.Errorf("enable privilege %s: %v", name, callErr)
	}
	return nil
}

func firmwarePrivilege() error {
	if err := EnablePrivilege("SeSystemEnvironmentPrivilege"); err != nil {
		return fmt.Errorf("administrator rights are required to read firmware variables (%v)", err)
	}
	return nil
}

// ReadFirmwareVariable reads one UEFI variable. present is false when the
// firmware does not have it (not an error).
func ReadFirmwareVariable(name, guidText string) (data []byte, attrs uint32, present bool, err error) {
	if err := firmwarePrivilege(); err != nil {
		return nil, 0, false, err
	}
	guid, gerr := windows.GUIDFromString("{" + guidText + "}")
	if gerr != nil {
		return nil, 0, false, fmt.Errorf("bad variable GUID %q: %w", guidText, gerr)
	}
	units := windows.StringToUTF16(name)
	trimmed := units[:len(units)-1]
	uname := unicodeString{
		Length:        uint16(len(trimmed) * 2),
		MaximumLength: uint16(len(units) * 2),
		Buffer:        &units[0],
	}
	size := uint32(4096)
	for attempt := 0; attempt < 4; attempt++ {
		buf := make([]byte, size)
		length := uint32(len(buf))
		var attr uint32
		r1, _, _ := procQueryEnvValue.Call(
			uintptr(unsafe.Pointer(&uname)),
			uintptr(unsafe.Pointer(&guid)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&length)),
			uintptr(unsafe.Pointer(&attr)),
		)
		status := uint32(r1)
		switch status {
		case statusSuccess:
			return append([]byte(nil), buf[:length]...), attr, true, nil
		case statusBufferTooSmall:
			if length > size && length <= 4*1024*1024 {
				size = length
			} else if size < 4*1024*1024 {
				size *= 2
			} else {
				return nil, 0, false, errors.New("firmware variable is larger than 4 MiB")
			}
		case statusVariableNotFound, statusObjectNameNotFound:
			return nil, 0, false, nil
		case statusNotSupported:
			return nil, 0, false, errors.New("firmware does not expose runtime variable access")
		case statusAccessDenied, statusPrivilegeNotHeld:
			return nil, 0, false, fmt.Errorf("reading %s: access denied (%s; NTSTATUS 0x%08X)", name, ntReadStatusHint(status), status)
		default:
			if hint := ntReadStatusHint(status); hint != "" {
				return nil, 0, false, fmt.Errorf("reading %s failed (NTSTATUS 0x%08X: %s)", name, status, hint)
			}
			return nil, 0, false, fmt.Errorf("reading %s failed (NTSTATUS 0x%08X)", name, status)
		}
	}
	return nil, 0, false, errors.New("could not size the firmware variable buffer")
}

// WriteFirmwareVariable writes one UEFI variable with the given attributes
// (0x67 for an authenticated append to db or dbx). data is the complete
// EFI_VARIABLE_AUTHENTICATION_2 blob.
func WriteFirmwareVariable(name, guidText string, data []byte, attrs uint32) error {
	if err := firmwarePrivilege(); err != nil {
		return err
	}
	guid, gerr := windows.GUIDFromString("{" + guidText + "}")
	if gerr != nil {
		return fmt.Errorf("bad variable GUID %q: %w", guidText, gerr)
	}
	units := windows.StringToUTF16(name)
	trimmed := units[:len(units)-1]
	uname := unicodeString{
		Length:        uint16(len(trimmed) * 2),
		MaximumLength: uint16(len(units) * 2),
		Buffer:        &units[0],
	}
	var ptr uintptr
	if len(data) > 0 {
		ptr = uintptr(unsafe.Pointer(&data[0]))
	}
	r1, _, _ := procSetEnvValue.Call(
		uintptr(unsafe.Pointer(&uname)),
		uintptr(unsafe.Pointer(&guid)),
		ptr,
		uintptr(len(data)),
		uintptr(attrs),
	)
	status := uint32(r1)
	if status == statusSuccess {
		return nil
	}
	return fmt.Errorf("firmware rejected the %s update: NTSTATUS 0x%08X (%s)", name, status, ntWriteStatusHint(status))
}

// ntReadStatusHint explains a failed variable read, or returns "" when there is
// nothing useful to add to the status code.
func ntReadStatusHint(status uint32) string {
	switch status {
	case statusAccessDenied, statusPrivilegeNotHeld:
		return "administrator rights, or the WinRE SYSTEM prompt, are required"
	case statusInsufficientResources:
		return "out of resources"
	case 0xC0000185, 0xC000009C:
		return "firmware storage I/O error"
	}
	return ""
}

// ntWriteStatusHint explains a failed variable write. The privilege is already
// enabled by the time a write reaches the firmware, so "access denied" here is
// most likely the firmware's own answer, not a missing administrator right.
func ntWriteStatusHint(status uint32) string {
	switch status {
	case statusAccessDenied:
		return "access denied by the firmware: it most likely refused the update's signature (not signed under a KEK this PC has)"
	case statusPrivilegeNotHeld:
		return "access denied: administrator rights (or the WinRE SYSTEM prompt) are required"
	case statusInsufficientResources:
		return "out of resources: the firmware may have no room left for this variable"
	case statusMediaWriteProtected:
		return "write protected: the firmware does not allow this variable to be changed now"
	case 0xC000000D:
		return "invalid parameter: the update is not a valid authenticated variable write"
	case 0xC0000428:
		return "signature or policy check failed"
	case 0xC000007F:
		return "no space left in firmware storage"
	case 0xC0000001:
		return "firmware returned an unspecified error"
	case 0xC0000185, 0xC000009C:
		return "firmware storage I/O error"
	}
	return "see NTSTATUS in the Windows documentation"
}

// SystemFirmwareTable returns the raw SMBIOS table (provider 'RSMB').
func SystemFirmwareTable() ([]byte, error) {
	provider := uint32(0x52534D42) // 'RSMB' as a C multi-character constant
	raw, _, _ := procGetFirmwareTbl.Call(uintptr(provider), 0, 0, 0)
	size := uint32(raw) // the API returns UINT; ignore any stray upper bits
	if size == 0 || size > 16*1024*1024 {
		return nil, errors.New("firmware table unavailable")
	}
	for attempt := 0; attempt < 3; attempt++ {
		buf := make([]byte, size)
		got, _, _ := procGetFirmwareTbl.Call(uintptr(provider), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(size))
		n := uint32(got)
		if n == 0 {
			return nil, errors.New("firmware table read failed")
		}
		if n <= size {
			return buf[:n], nil
		}
		size = n
	}
	return nil, errors.New("firmware table size kept changing")
}

// SMBIOSInfo holds the handful of fields the reports need.
type SMBIOSInfo struct {
	BIOSVendor      string `json:"biosVendor,omitempty"`
	BIOSVersion     string `json:"biosVersion,omitempty"`
	BIOSReleaseDate string `json:"biosReleaseDate,omitempty"`
	Manufacturer    string `json:"manufacturer,omitempty"`
	Product         string `json:"product,omitempty"`
	Serial          string `json:"serial,omitempty"`
	UUID            string `json:"uuid,omitempty"`
	BoardVendor     string `json:"boardVendor,omitempty"`
	BoardProduct    string `json:"boardProduct,omitempty"`
}

type smbiosStruct struct {
	typ     byte
	handle  uint16
	fields  []byte
	strings []string
}

func parseSMBIOS(table []byte) []smbiosStruct {
	if len(table) < 8 {
		return nil
	}
	length := int(uint32(table[4]) | uint32(table[5])<<8 | uint32(table[6])<<16 | uint32(table[7])<<24)
	if length < 0 || 8+length > len(table) {
		return nil
	}
	data := table[8 : 8+length]
	var out []smbiosStruct
	pos := 0
	for pos+4 <= len(data) {
		typ := data[pos]
		flen := int(data[pos+1])
		if flen < 4 || pos+flen > len(data) {
			break
		}
		handle := uint16(data[pos+2]) | uint16(data[pos+3])<<8
		fields := data[pos+4 : pos+flen]
		// Strings: NUL-terminated entries ended by an extra NUL.
		strPos := pos + flen
		var strs []string
		for strPos < len(data) && data[strPos] != 0 {
			end := strPos
			for end < len(data) && data[end] != 0 {
				end++
			}
			strs = append(strs, string(data[strPos:end]))
			strPos = end + 1
		}
		pos = strPos
		// A structure with strings ends with one extra NUL; one without strings
		// ends with two. Skip exactly those, never a following type 0x00 record.
		skip := 1
		if len(strs) == 0 {
			skip = 2
		}
		for k := 0; k < skip && pos < len(data) && data[pos] == 0; k++ {
			pos++
		}
		out = append(out, smbiosStruct{typ: typ, handle: handle, fields: fields, strings: strs})
		if typ == 127 {
			break
		}
	}
	return out
}

func (s smbiosStruct) str(index byte) string {
	if index == 0 || int(index) > len(s.strings) {
		return ""
	}
	return s.strings[index-1]
}

// ReadSMBIOS extracts BIOS, system and board identification strings.
func ReadSMBIOS() SMBIOSInfo {
	table, err := SystemFirmwareTable()
	if err != nil {
		return SMBIOSInfo{}
	}
	return smbiosInfoFromTable(table)
}

// smbiosInfoFromTable parses a raw SMBIOS table as GetSystemFirmwareTable
// returns it (RawSMBIOSData header followed by the structures).
func smbiosInfoFromTable(table []byte) SMBIOSInfo {
	var info SMBIOSInfo
	for _, s := range parseSMBIOS(table) {
		switch s.typ {
		case 0:
			if len(s.fields) >= 6 {
				info.BIOSVendor = s.str(s.fields[0])
				info.BIOSVersion = s.str(s.fields[1])
			}
			if len(s.fields) >= 10 {
				info.BIOSReleaseDate = s.str(s.fields[4])
			}
		case 1:
			if len(s.fields) >= 4 {
				info.Manufacturer = s.str(s.fields[0])
				info.Product = s.str(s.fields[1])
				info.Serial = s.str(s.fields[3])
			}
			// The UUID follows the four string indexes (structure offset 08h).
			if len(s.fields) >= 20 {
				info.UUID = formatSMBIOSUUID(s.fields[4:20])
			}
		case 2:
			if len(s.fields) >= 8 {
				info.BoardVendor = s.str(s.fields[0])
				info.BoardProduct = s.str(s.fields[1])
			}
		}
	}
	return info
}

// formatSMBIOSUUID renders the 16-byte system UUID in the canonical 8-4-4-4-12
// form. Since SMBIOS 2.6 the first three fields are stored little-endian, which
// is also how Windows (wmic csproduct) shows it. All zeros means "not present"
// and all FF means "not set"; both, and the well-known AMI placeholder, are
// returned as "".
func formatSMBIOSUUID(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	zero, ff := true, true
	for _, c := range b {
		if c != 0 {
			zero = false
		}
		if c != 0xFF {
			ff = false
		}
	}
	if zero || ff {
		return ""
	}
	s := fmt.Sprintf("%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
		b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6],
		b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
	if s == "03000200-0400-0500-0006-000700080009" {
		return ""
	}
	return s
}

// HexOrEmpty renders bytes as lower-case hex for JSON reports.
func HexOrEmpty(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return hex.EncodeToString(b)
}
