// SPDX-License-Identifier: MIT
package main

// fakeStore is an in-memory VarStore with scripted faults.

import (
	"errors"
	"fmt"
	"testing"
)

type fakeWrite struct {
	name  string
	attrs uint32
}

// Write numbers below are 1-based and count every Write call; 0 disables the fault.
type fakeStore struct {
	vars       map[string][]byte
	writes     []fakeWrite // every Write call, accepted or not
	appendMode AppendMode  // "" = EDK2 trailing; "coalesce" = in-place SHA-256 coalescing

	rejectWrite     int    // this write returns rejectStatus and changes nothing
	rejectStatus    uint32 // defaults to statusAccessDenied
	noOpWrite       int    // this write reports success but changes nothing
	corruptWrite    int    // this write appends something other than the payload
	failReadBack    int    // the first read after this write fails, once
	readBackPending bool
}

func newFakeStore(vars map[string][]byte) *fakeStore {
	s := &fakeStore{vars: map[string][]byte{"SetupMode": {0}, "SecureBoot": {1}}}
	for name, data := range vars {
		s.vars[name] = append([]byte(nil), data...)
	}
	return s
}

func (s *fakeStore) setSetupMode() { s.vars["SetupMode"] = []byte{1} }

func (s *fakeStore) remove(name string) { delete(s.vars, name) }

func checkFakeGUID(name string, guid [16]byte) error {
	want, err := VariableGUID(name)
	if err != nil {
		return err
	}
	if guid != want {
		return fmt.Errorf("%s accessed with the wrong vendor GUID %s", name, guidText(guid))
	}
	return nil
}

func (s *fakeStore) Read(name string, guid [16]byte) ([]byte, uint32, bool, error) {
	if err := checkFakeGUID(name, guid); err != nil {
		return nil, 0, false, err
	}
	if s.readBackPending {
		s.readBackPending = false
		return nil, 0, false, errors.New("scripted read-back failure")
	}
	data, ok := s.vars[name]
	if !ok {
		return nil, 0, false, nil
	}
	return append([]byte(nil), data...), 0x27, true, nil
}

func fakeStatusError(name string, status uint32) error {
	return fmt.Errorf("firmware rejected the %s update: NTSTATUS 0x%08X (%s)", name, status, ntWriteStatusHint(status))
}

// Write appends for both 0x67 and 0x27. Real firmware replaces the variable on
// 0x27 (no APPEND_WRITE bit), so tests must also assert the recorded attrs.
func (s *fakeStore) Write(name string, guid [16]byte, data []byte, attrs uint32) error {
	if err := checkFakeGUID(name, guid); err != nil {
		return err
	}
	s.writes = append(s.writes, fakeWrite{name: name, attrs: attrs})
	n := len(s.writes)
	if n == s.rejectWrite {
		status := s.rejectStatus
		if status == 0 {
			status = statusAccessDenied
		}
		return fakeStatusError(name, status)
	}
	if n == s.failReadBack {
		s.readBackPending = true
	}
	if name != "db" && name != "dbx" && name != "KEK" {
		if n != s.noOpWrite {
			s.vars[name] = append([]byte(nil), data...)
		}
		return nil
	}
	if attrs != 0x67 && attrs != 0x27 {
		return fakeStatusError(name, 0xC000000D)
	}
	env, err := SplitUpdate(data)
	if err != nil {
		return fakeStatusError(name, 0xC000000D)
	}
	if n == s.noOpWrite {
		return nil
	}
	cur := s.vars[name]
	if n == s.corruptWrite {
		s.vars[name] = append(append([]byte(nil), cur...), shaList(fakeRecord(0xEE, uint32(n)))...)
		return nil
	}
	present := map[string]struct{}{}
	if len(cur) > 0 {
		db, perr := ParseDatabase(cur)
		if perr != nil {
			return fakeStatusError(name, 0xC0000001)
		}
		present = PresentKeys(db)
	}
	next, _, _, err := SimulateAppendWithMode(cur, env.Database, present, s.appendMode)
	if err != nil {
		return fakeStatusError(name, 0xC000000D)
	}
	s.vars[name] = append([]byte(nil), next...)
	return nil
}

func TestFakeStoreRejectsBadWrites(t *testing.T) {
	vars := fakeBaseVars()
	s := newFakeStore(vars)
	good := fakeUpdateBytes(shaList(fakeRecord(0x30, 40)))
	if err := s.Write("dbx", guidSecurity, good, 0x07); err == nil {
		t.Fatal("a write without the authenticated attribute was accepted")
	}
	if err := s.Write("dbx", guidSecurity, []byte("not an update"), 0x67); err == nil {
		t.Fatal("a malformed update was accepted")
	}
	if err := s.Write("dbx", guidGlobal, good, 0x67); err == nil {
		t.Fatal("the wrong vendor GUID was accepted")
	}
	if string(s.vars["dbx"]) != string(vars["dbx"]) {
		t.Fatal("a rejected write changed dbx")
	}
	if err := s.Write("dbx", guidSecurity, good, 0x67); err != nil {
		t.Fatal(err)
	}
	if want := applySynth(t, vars["dbx"], shaList(fakeRecord(0x30, 40))); string(s.vars["dbx"]) != string(want) {
		t.Fatal("append result differs from the simulation")
	}
}
