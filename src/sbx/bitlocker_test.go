// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

type mbrEntry struct {
	typ          byte
	start, count uint32
}

// putBootRecord writes a partition table and its signature at a 512-byte sector.
func putBootRecord(disk []byte, sector int, entries ...mbrEntry) {
	b := disk[sector*512:]
	for i, e := range entries {
		o := 446 + 16*i
		b[o+4] = e.typ
		binary.LittleEndian.PutUint32(b[o+8:], e.start)
		binary.LittleEndian.PutUint32(b[o+12:], e.count)
	}
	b[510], b[511] = 0x55, 0xAA
}

func partitionsOfBuffer(t *testing.T, disk []byte) []partitionInfo {
	t.Helper()
	parts, err := partitionsOf(diskReader{r: alignedReaderAt{r: bytes.NewReader(disk), sector: 512}, sector: 512})
	if err != nil {
		t.Fatal(err)
	}
	return parts
}

func TestLogicalPartitionsInExtended(t *testing.T) {
	for _, ext := range []byte{0x05, 0x0F} {
		disk := make([]byte, 400*512)
		putBootRecord(disk, 0, mbrEntry{0x07, 10, 20}, mbrEntry{ext, 100, 300})
		putBootRecord(disk, 100, mbrEntry{0x07, 2, 40}, mbrEntry{0x05, 50, 60})  // next record at 100+50
		putBootRecord(disk, 150, mbrEntry{0x07, 3, 30}, mbrEntry{0x05, 120, 60}) // next at 100+120, not 150+120
		putBootRecord(disk, 220, mbrEntry{0x07, 4, 20})
		want := []partitionInfo{
			{index: 1, offset: 10 * 512, size: 20 * 512},
			{index: 5, offset: 102 * 512, size: 40 * 512},
			{index: 6, offset: 153 * 512, size: 30 * 512},
			{index: 7, offset: 224 * 512, size: 20 * 512},
		}
		got := partitionsOfBuffer(t, disk)
		if len(got) != len(want) {
			t.Fatalf("type %#x: got %+v", ext, got)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("type %#x: partition %d is %+v, want %+v", ext, i, got[i], want[i])
			}
		}
	}
}

func TestExtendedPartitionBadChains(t *testing.T) {
	// A record that links back to an earlier one ends the walk.
	disk := make([]byte, 400*512)
	putBootRecord(disk, 0, mbrEntry{0x07, 10, 20}, mbrEntry{0x05, 100, 300})
	putBootRecord(disk, 100, mbrEntry{0x07, 2, 40}, mbrEntry{0x05, 50, 60})
	putBootRecord(disk, 150, mbrEntry{0x07, 2, 40}, mbrEntry{0x05, 50, 60})
	if got := partitionsOfBuffer(t, disk); len(got) != 3 {
		t.Errorf("loop: got %+v", got)
	}
	// An unreadable next record keeps what was found.
	putBootRecord(disk, 150, mbrEntry{0x07, 2, 40}, mbrEntry{0x05, 5000, 60})
	if got := partitionsOfBuffer(t, disk); len(got) != 3 {
		t.Errorf("link past the end: got %+v", got)
	}
	// An endless chain is cut at 128 records.
	disk = make([]byte, 700*512)
	putBootRecord(disk, 0, mbrEntry{0x05, 1, 699})
	for i := 0; i < 300; i++ {
		putBootRecord(disk, 1+2*i, mbrEntry{0x07, 1, 1}, mbrEntry{0x05, uint32(2 * (i + 1)), 2})
	}
	if got := partitionsOfBuffer(t, disk); len(got) != 128 {
		t.Errorf("long chain: got %d partitions", len(got))
	}
}

func TestDiskOpenErrorsNote(t *testing.T) {
	missing, denied := error(windows.ERROR_FILE_NOT_FOUND), error(windows.ERROR_ACCESS_DENIED)
	cases := []struct {
		name  string
		disks []error // nil means the disk opened
		want  string  // substring; "" means no note
	}{
		{"disk 0 missing, disk 1 opens", []error{missing, nil, missing}, ""},
		{"not elevated", []error{denied, denied, missing}, denied.Error()},
		{"first existing disk denied", []error{missing, denied, missing}, denied.Error()},
		{"no disks", []error{missing, missing}, missing.Error()},
		{"disk 0 denied, disk 1 opens", []error{denied, nil}, denied.Error()},
	}
	for _, c := range cases {
		var d diskOpenErrors
		opened := 0
		for _, err := range c.disks {
			if err == nil {
				opened++
			} else {
				d.add(err, opened)
			}
		}
		got := d.note(opened)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: note %q, want %q", c.name, got, c.want)
		}
	}
}
