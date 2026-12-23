// SPDX-License-Identifier: MIT
package main

// Read-only BitLocker volume inspection: find BitLocker volumes on the raw
// physical disks (works in Windows and in WinRE, where the OS volume is locked
// and has no drive letter), parse the FVE metadata, and pull the sealed PCR
// policy out of each TPM key protector.
//
// Nothing here writes to a disk and nothing decrypts anything. The parser
// follows the libbde BitLocker format notes and dislocker's datum layout; the
// TPM protector layout is the one bitlocker-dbx-rollback validated on a real
// BitLocker volume.

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

const (
	ioctlDiskGetDriveGeometryEx = 0x000700A0
	ioctlVolumeGetDiskExtents   = 0x00560000
	fveSignature                = "-FVE-FS-"
	maxFveMetadata              = 1024 * 1024
)

// PolicyJSON is the serialised form of a TPM protector's sealed policy.
type PolicyJSON struct {
	AuthPolicy    string `json:"authPolicy"`
	PCRDigest     string `json:"pcrDigest"`
	PCRBitmap     string `json:"pcrBitmap"`
	PCRs          []int  `json:"pcrs"`
	PolicyShapeOK bool   `json:"policyShapeOk"`
	PrivateBytes  int    `json:"privateBytes"`
	PublicBytes   int    `json:"publicBytes"`
	Error         string `json:"error,omitempty"`
	// The sealed object's blobs, for collect's TPM load check. Kept in memory
	// only: they are never written to bitlocker.json.
	private, public []byte
}

// Protector is one BitLocker key protector found in a volume's FVE metadata.
type Protector struct {
	Type        uint16      `json:"type"`
	TypeName    string      `json:"typeName"`
	Description string      `json:"description,omitempty"`
	HasTPM      bool        `json:"hasTpm"`
	Policy      *PolicyJSON `json:"policy,omitempty"`
	Error       string      `json:"error,omitempty"`
	TPMLoad     *TpmLoad    `json:"tpmLoad,omitempty"` // advisory, see tpmload.go
}

// Volume is one BitLocker volume found on a physical disk.
type Volume struct {
	Disk             int         `json:"disk"`
	Partition        int         `json:"partition"`
	Offset           uint64      `json:"offset"`
	Size             uint64      `json:"size"`
	DriveLetters     []string    `json:"driveLetters,omitempty"`
	MetadataVersion  int         `json:"metadataVersion,omitempty"`
	MetadataOffset   uint64      `json:"metadataOffset,omitempty"`
	EncryptionMethod uint32      `json:"encryptionMethod,omitempty"`
	VolumeID         string      `json:"volumeId,omitempty"`
	Description      string      `json:"description,omitempty"`
	Protectors       []Protector `json:"protectors"`
	Error            string      `json:"error,omitempty"`
}

// BitlockerReport is written as bitlocker.json in collected evidence and snapshots.
type BitlockerReport struct {
	Schema    int      `json:"schema"`
	Tool      string   `json:"tool"`
	ScannedAt string   `json:"scannedAt"`
	Disks     int      `json:"disksScanned"`
	Volumes   []Volume `json:"volumes"`
	Note      string   `json:"note,omitempty"`
}

type partitionInfo struct {
	disk   int
	index  int
	offset uint64
	size   uint64
}

func protectorName(t uint16) string {
	switch t {
	case 0x0000:
		return "Clear key"
	case 0x0100:
		return "TPM"
	case 0x0200:
		return "Startup key"
	case 0x0500:
		return "TPM and PIN"
	case 0x0800:
		return "Recovery password"
	case 0x2000:
		return "Password"
	}
	return fmt.Sprintf("Other (0x%04x)", t)
}

// diskOpenErrors decides whether failures to open physical drives are worth
// reporting. Disk numbers can have gaps (a card reader, a removed disk), so
// "not found" is normal as long as some disk opens.
type diskOpenErrors struct {
	first  error // the first failure of any kind
	denied error // access denied before any disk had opened
}

func (d *diskOpenErrors) add(err error, opened int) {
	if d.first == nil {
		d.first = err
	}
	if d.denied == nil && opened == 0 && errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		d.denied = err
	}
}

func (d *diskOpenErrors) note(opened int) string {
	err := d.denied
	if err == nil && opened == 0 {
		err = d.first
	}
	if err == nil {
		return ""
	}
	return "raw disk access unavailable: " + describeWinError(err)
}

// ScanBitlocker inspects every physical drive and returns all BitLocker volumes.
func ScanBitlocker() *BitlockerReport {
	report := &BitlockerReport{
		Schema:    1,
		Tool:      toolName() + " " + Version,
		ScannedAt: time.Now().UTC().Format(time.RFC3339),
		Volumes:   []Volume{},
	}
	letters := volumeLetters()
	var openErrs diskOpenErrors
	for disk := 0; disk < 32; disk++ {
		path := fmt.Sprintf(`\\.\PhysicalDrive%d`, disk)
		handle, err := windows.CreateFile(windows.StringToUTF16Ptr(path), windows.GENERIC_READ,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
			windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err != nil {
			openErrs.add(err, report.Disks)
			continue
		}
		report.Disks++
		f := os.NewFile(uintptr(handle), path)
		if f == nil {
			windows.CloseHandle(handle)
			continue
		}
		vols, note := scanDisk(disk, f, letters)
		report.Volumes = append(report.Volumes, vols...)
		if note != "" {
			if report.Note != "" {
				report.Note += "; "
			}
			report.Note += note
		}
		f.Close()
	}
	if note := openErrs.note(report.Disks); note != "" {
		if report.Note != "" {
			note += "; " + report.Note
		}
		report.Note = note
	}
	sort.Slice(report.Volumes, func(i, j int) bool {
		if report.Volumes[i].Disk != report.Volumes[j].Disk {
			return report.Volumes[i].Disk < report.Volumes[j].Disk
		}
		return report.Volumes[i].Offset < report.Volumes[j].Offset
	})
	return report
}

// volumeLetters maps "disk:offset" to the drive letters Windows assigned.
func volumeLetters() map[string][]string {
	out := map[string][]string{}
	buf := make([]uint16, 1024)
	find, err := windows.FindFirstVolume(&buf[0], uint32(len(buf)))
	if err != nil {
		return out
	}
	defer windows.FindVolumeClose(find)
	for {
		name := windows.UTF16ToString(buf)
		if name != "" {
			// CreateFile needs the device name without the trailing backslash.
			dev := strings.TrimRight(name, "\\")
			h, herr := windows.CreateFile(windows.StringToUTF16Ptr(dev), 0,
				windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
			if herr == nil {
				ext := make([]byte, 2048)
				var ret uint32
				if derr := windows.DeviceIoControl(h, ioctlVolumeGetDiskExtents, nil, 0, &ext[0], uint32(len(ext)), &ret, nil); derr == nil && len(ext) >= 8 {
					n := int(binary.LittleEndian.Uint32(ext[0:4]))
					var pathBuf [1024]uint16
					var pathRet uint32
					paths := []string{}
					if perr := windows.GetVolumePathNamesForVolumeName(windows.StringToUTF16Ptr(name), &pathBuf[0], uint32(len(pathBuf)), &pathRet); perr == nil {
						// The result is a list of NUL-terminated names ending in an empty name.
						i := 0
						for i < len(pathBuf) && pathBuf[i] != 0 {
							units := 0
							for i+units < len(pathBuf) && pathBuf[i+units] != 0 {
								units++
							}
							paths = append(paths, windows.UTF16ToString(pathBuf[i:i+units]))
							i += units + 1
						}
					}
					for i := 0; i < n && 4+24*(i+1) <= len(ext); i++ {
						base := 8 + 24*i
						diskNo := binary.LittleEndian.Uint32(ext[base:])
						start := binary.LittleEndian.Uint64(ext[base+8:])
						key := fmt.Sprintf("%d:%d", diskNo, start)
						out[key] = append(out[key], paths...)
					}
				}
				windows.CloseHandle(h)
			}
		}
		if err := windows.FindNextVolume(find, &buf[0], uint32(len(buf))); err != nil {
			break
		}
	}
	return out
}

// diskReader reads from a raw disk in whole sectors. Windows rejects read
// offsets and lengths that are not multiples of the sector size
// (ERROR_INVALID_PARAMETER), so every request is rounded to sector boundaries
// and the wanted slice is cut out of the aligned buffer.
type diskReader struct {
	r      io.ReaderAt
	sector uint64
}

func (d diskReader) read(off uint64, size int) ([]byte, error) {
	sector := d.sector
	if sector == 0 {
		sector = 512
	}
	if size <= 0 {
		return []byte{}, nil
	}
	start := off - off%sector
	end := off + uint64(size)
	aligned := ((end - start) + sector - 1) / sector * sector
	buf := make([]byte, aligned)
	n, err := d.r.ReadAt(buf, int64(start))
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if uint64(n) < aligned {
		return nil, io.ErrUnexpectedEOF
	}
	return buf[off-start : off-start+uint64(size)], nil
}

func scanDisk(disk int, f *os.File, letters map[string][]string) ([]Volume, string) {
	geom := make([]byte, 256)
	var ret uint32
	sector := uint64(512)
	if err := windows.DeviceIoControl(windows.Handle(f.Fd()), ioctlDiskGetDriveGeometryEx, nil, 0, &geom[0], uint32(len(geom)), &ret, nil); err == nil && len(geom) >= 24 {
		// DISK_GEOMETRY_EX: MediaType(0) Cylinders(4) TracksPerCylinder(12)
		// SectorsPerTrack(16) BytesPerSector(20) DiskSize(24).
		if bps := binary.LittleEndian.Uint32(geom[20:24]); bps == 512 || bps == 4096 {
			sector = uint64(bps)
		}
	}
	dr := diskReader{r: f, sector: sector}
	parts, err := partitionsOf(dr)
	if err != nil {
		return nil, fmt.Sprintf("disk %d: %v", disk, err)
	}
	var out []Volume
	for _, p := range parts {
		p.disk = disk
		head, err := dr.read(p.offset, int(sector))
		if err != nil {
			continue
		}
		if len(head) < 176 || string(head[3:11]) != fveSignature {
			continue
		}
		v := parseFveVolume(dr, p, head)
		v.DriveLetters = letters[fmt.Sprintf("%d:%d", p.disk, p.offset)]
		out = append(out, v)
	}
	return out, ""
}

func partitionsOf(dr diskReader) ([]partitionInfo, error) {
	sector := dr.sector
	if sector == 0 {
		sector = 512
	}
	head, err := dr.read(0, int(sector))
	if err != nil {
		return nil, err
	}
	if len(head) < 512 || head[510] != 0x55 || head[511] != 0xAA {
		return nil, errors.New("no partition table signature")
	}
	isGPT := false
	for i := 0; i < 4; i++ {
		if head[446+16*i+4] == 0xEE {
			isGPT = true
		}
	}
	if isGPT {
		gpt, err := dr.read(sector, int(sector))
		if err != nil || len(gpt) < 92 || string(gpt[0:8]) != "EFI PART" {
			return nil, errors.New("protective MBR but no GPT header")
		}
		entryLBA := binary.LittleEndian.Uint64(gpt[72:80])
		numEntries := int(binary.LittleEndian.Uint32(gpt[80:84]))
		entrySize := int(binary.LittleEndian.Uint32(gpt[84:88]))
		if numEntries <= 0 || numEntries > 4096 || entrySize < 128 || entrySize > 1024 {
			return nil, errors.New("implausible GPT entry table")
		}
		table, err := dr.read(entryLBA*sector, numEntries*entrySize)
		if err != nil {
			return nil, err
		}
		var out []partitionInfo
		for i := 0; i < numEntries; i++ {
			e := table[i*entrySize : (i+1)*entrySize]
			if isAllZero(e[0:16]) {
				continue
			}
			first := binary.LittleEndian.Uint64(e[32:40])
			last := binary.LittleEndian.Uint64(e[40:48])
			if last < first {
				continue
			}
			out = append(out, partitionInfo{index: i + 1, offset: first * sector, size: (last - first + 1) * sector})
		}
		return out, nil
	}
	var out, logical []partitionInfo
	for i := 0; i < 4; i++ {
		e := head[446+16*i : 446+16*(i+1)]
		typ := e[4]
		start := uint64(binary.LittleEndian.Uint32(e[8:12]))
		count := uint64(binary.LittleEndian.Uint32(e[12:16]))
		if isExtendedType(typ) {
			logical = append(logical, logicalPartitions(dr, sector, start, 5+len(logical))...)
			continue
		}
		if typ == 0 || typ == 0x85 {
			continue
		}
		if start == 0 || count == 0 {
			continue
		}
		out = append(out, partitionInfo{index: i + 1, offset: start * sector, size: count * sector})
	}
	return append(out, logical...), nil
}

func isExtendedType(typ byte) bool { return typ == 0x05 || typ == 0x0F }

// logicalPartitions walks the chain of extended boot records in an MBR extended
// partition that starts at sector base. In each record the first entry is a
// logical partition, relative to that record; the second links to the next
// record, relative to base. A record that cannot be read or is not valid ends
// the walk: the partitions found so far are still worth scanning. Numbering
// starts at firstIndex.
func logicalPartitions(dr diskReader, sector, base uint64, firstIndex int) []partitionInfo {
	const maxRecords = 128
	var out []partitionInfo
	seen := map[uint64]bool{}
	for at := base; at != 0 && !seen[at] && len(seen) < maxRecords; {
		seen[at] = true
		ebr, err := dr.read(at*sector, int(sector))
		if err != nil || len(ebr) < 512 || ebr[510] != 0x55 || ebr[511] != 0xAA {
			break
		}
		part, link := ebr[446:462], ebr[462:478]
		start := uint64(binary.LittleEndian.Uint32(part[8:12]))
		count := uint64(binary.LittleEndian.Uint32(part[12:16]))
		if part[4] != 0 && !isExtendedType(part[4]) && start != 0 && count != 0 {
			out = append(out, partitionInfo{index: firstIndex + len(out), offset: (at + start) * sector, size: count * sector})
		}
		next := uint64(binary.LittleEndian.Uint32(link[8:12]))
		if !isExtendedType(link[4]) || next == 0 {
			break
		}
		at = base + next
	}
	return out
}

func parseFveVolume(dr diskReader, p partitionInfo, head []byte) Volume {
	v := Volume{Disk: p.disk, Partition: p.index, Offset: p.offset, Size: p.size, Protectors: []Protector{}}
	offsets := []uint64{
		binary.LittleEndian.Uint64(head[176:184]),
		binary.LittleEndian.Uint64(head[184:192]),
		binary.LittleEndian.Uint64(head[192:200]),
	}
	var firstErr string
	for _, off := range offsets {
		if off == 0 || off+128 > p.size {
			continue
		}
		blockHead, err := dr.read(p.offset+off, 64)
		if err != nil || string(blockHead[0:8]) != fveSignature {
			if firstErr == "" {
				firstErr = "no FVE metadata block at a header offset"
			}
			continue
		}
		version := binary.LittleEndian.Uint16(blockHead[10:12])
		if version != 2 {
			if firstErr == "" {
				firstErr = fmt.Sprintf("unsupported FVE metadata block version %d", version)
			}
			continue
		}
		metaHead, err := dr.read(p.offset+off+64, 48)
		if err != nil {
			continue
		}
		metaSize := int(binary.LittleEndian.Uint32(metaHead[0:4]))
		metaVersion := binary.LittleEndian.Uint32(metaHead[4:8])
		headerSize := binary.LittleEndian.Uint32(metaHead[8:12])
		if metaVersion != 1 || headerSize != 48 || metaSize < 48 || metaSize > maxFveMetadata || uint64(64+metaSize) > p.size-off {
			if firstErr == "" {
				firstErr = "FVE metadata header is invalid"
			}
			continue
		}
		meta, err := dr.read(p.offset+off+64, metaSize)
		if err != nil {
			continue
		}
		v.MetadataVersion = int(metaVersion)
		v.MetadataOffset = off
		v.VolumeID = guidTextOf(meta[16:32])
		v.EncryptionMethod = binary.LittleEndian.Uint32(meta[36:40])
		if err := parseFveEntries(meta[48:], &v); err != nil {
			v.Error = err.Error()
		}
		return v
	}
	if firstErr != "" {
		v.Error = firstErr
	}
	return v
}

func guidTextOf(raw []byte) string {
	var g [16]byte
	copy(g[:], raw)
	return guidText(g)
}

func parseFveEntries(entries []byte, v *Volume) error {
	pos := 0
	found := 0
	for pos+8 <= len(entries) {
		size := int(binary.LittleEndian.Uint16(entries[pos:]))
		entryType := binary.LittleEndian.Uint16(entries[pos+2:])
		valueType := binary.LittleEndian.Uint16(entries[pos+4:])
		if size < 8 || pos+size > len(entries) {
			break
		}
		data := entries[pos+8 : pos+size]
		switch {
		case entryType == 0x0007 && valueType == 0x0002:
			v.Description = decodeUTF16Z(data)
		case entryType == 0x0002 && valueType == 0x0008:
			found++
			parseVMK(data, v)
		case entryType == 0x0002 && valueType == 0x0006:
			// Some layouts put the TPM blob in a top-level protector entry.
			found++
			proto := Protector{Type: 0x0100, TypeName: protectorName(0x0100), HasTPM: true}
			parseTpmPayload(data, &proto)
			v.Protectors = append(v.Protectors, proto)
		}
		pos += size
	}
	if pos < len(entries) && entries[pos] != 0 && found == 0 {
		return errors.New("FVE metadata entries are malformed")
	}
	return nil
}

// parseVMK reads one VMK datum: 16-byte key id, 8-byte timestamp, 2 bytes
// unknown, 2-byte protection type, then nested datum properties.
func parseVMK(data []byte, v *Volume) {
	if len(data) < 28 {
		return
	}
	protType := binary.LittleEndian.Uint16(data[26:28])
	proto := Protector{Type: protType, TypeName: protectorName(protType)}
	if protType == 0x0100 || protType == 0x0500 {
		proto.HasTPM = true
	}
	pos := 28
	for pos+8 <= len(data) {
		size := int(binary.LittleEndian.Uint16(data[pos:]))
		valueType := binary.LittleEndian.Uint16(data[pos+4:])
		if size < 8 || pos+size > len(data) {
			break
		}
		prop := data[pos+8 : pos+size]
		switch valueType {
		case 0x0006: // TPM_ENCODED
			proto.HasTPM = true
			parseTpmPayload(prop, &proto)
		case 0x0002: // description string
			s := decodeUTF16Z(prop)
			if s != "" && proto.Description == "" {
				proto.Description = s
			}
		}
		pos += size
	}
	v.Protectors = append(v.Protectors, proto)
}

// parseTpmPayload skips the 4-byte unknown field dislocker prints as "Unknown"
// and parses the TPM2B_PRIVATE / TPM2B_PUBLIC / PCR digest / bitmap structure.
func parseTpmPayload(prop []byte, proto *Protector) {
	if len(prop) <= 4 {
		proto.Error = "TPM protector property is too short"
		return
	}
	policy, err := ParseTpmEncoded(prop[4:])
	if err != nil {
		proto.Error = err.Error()
		return
	}
	proto.Policy = &PolicyJSON{
		AuthPolicy:    hexOf(policy.AuthPolicy),
		PCRDigest:     hexOf(policy.PCRDigest),
		PCRBitmap:     hexOf(policy.PCRBitmap),
		PCRs:          policy.PCRs(),
		PolicyShapeOK: policy.PolicyShapeOK,
		PrivateBytes:  policy.PrivateBytes,
		PublicBytes:   policy.PublicBytes,
		private:       policy.Private,
		public:        policy.Public,
	}
}

func decodeUTF16Z(b []byte) string {
	units := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u := binary.LittleEndian.Uint16(b[i:])
		if u == 0 {
			break
		}
		units = append(units, u)
	}
	return strings.TrimSpace(string(utf16.Decode(units)))
}

func describeWinError(err error) string {
	if err == nil {
		return ""
	}
	var errno windows.Errno
	if errors.As(err, &errno) {
		return errno.Error()
	}
	return err.Error()
}

// WriteBitlockerReport writes bitlocker.json.
func WriteBitlockerReport(path string, report *BitlockerReport) error {
	body, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(body, '\n'), 0o644)
}
