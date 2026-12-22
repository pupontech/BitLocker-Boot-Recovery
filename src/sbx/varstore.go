// SPDX-License-Identifier: MIT
package main

// The seam between the apply/verify logic and the firmware. Production code
// uses winVarStore (the ntdll calls in firmware.go); the tests use an
// in-memory store so every failure path runs without touching real firmware.

// VarStore reads and writes UEFI variables.
type VarStore interface {
	// Read returns present=false with a nil error when the variable does not exist.
	Read(name string, guid [16]byte) (data []byte, attrs uint32, present bool, err error)
	// Write passes data to the firmware unchanged. For an authenticated append
	// (attrs 0x67) data is the complete EFI_VARIABLE_AUTHENTICATION_2 blob.
	Write(name string, guid [16]byte, data []byte, attrs uint32) error
}

// writePreparer is implemented by stores that need setup before the first
// write. applyKit calls it once, before any check, and never on a dry run.
type writePreparer interface {
	PrepareWrite() error
}

// winVarStore is the real firmware, through ntdll.
type winVarStore struct{}

func defaultVarStore() VarStore { return winVarStore{} }

func (winVarStore) Read(name string, guid [16]byte) ([]byte, uint32, bool, error) {
	return ReadFirmwareVariable(name, guidText(guid))
}

func (winVarStore) Write(name string, guid [16]byte, data []byte, attrs uint32) error {
	return WriteFirmwareVariable(name, guidText(guid), data, attrs)
}

func (winVarStore) PrepareWrite() error {
	return EnablePrivilege("SeSystemEnvironmentPrivilege")
}
