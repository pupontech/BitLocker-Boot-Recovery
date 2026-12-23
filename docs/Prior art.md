# Prior art

From a GitHub survey on 2026-12-22. Star counts are from that day.

The recovery method did not start here. Two published projects already did it, and one
of them has unlocked a real laptop. This tool has not yet done that.

## Tools that solve the same problem

### sb-reconcile

https://github.com/anjulahettige/sb-reconcile (MIT, Python, 165 stars)

Written by the author of the tweet that prompted this project. It works from exported
Secure Boot variables and either a trusted backup or an event digest, including the 8
digits on the BitLocker screen. It covers `KEK`, `db` and `dbx`, limits its search, and
labels a 32-bit match `partial`. It also tests shortened historical updates and labels
those `hypothesis`. This project uses the same three terms.

It does several things this tool does not:

- checks update signatures with OpenSSL;
- finds and unpacks Microsoft packages, with catalog entries that include KB5012170,
  KB5048671, KB5082198 and an LTSC evaluation image.

It never writes to firmware. It prepares a numbered folder on an SD card or USB drive,
and you load the files through the BIOS screens.

### bitlocker-dbx-rollback

https://github.com/jpsanders/bitlocker-dbx-rollback (MIT, Python, 1 star)

Built to recover one laptop, an HP. Its README says Windows started again with the TPM
alone and the recovery key was then saved. It reads the full sealed digest from
`dislocker-metadata` output, handles PCRs 7 and 11, and writes `dbx` only. The kit is a
`rebuild.sh` script that runs from a Linux USB stick.

It can also extract updates that shipped only inside Windows packages, by applying
Microsoft's delta patches with `msdelta.dll`. This tool cannot.

The TPM protector layout and policy formula in `src\sbx\pcr7.go` follow this project.

### Which one to use

| | This tool | sb-reconcile | bitlocker-dbx-rollback |
|---|---|---|---|
| Runs on | Windows and WinRE | Python 3.11+ | Python 3.14+, with Linux at the locked PC |
| Reads the sealed digest | Yes, from the raw disk | No | Yes, through dislocker |
| Uses the 8 screen digits | Yes | Yes | Not described in its README |
| Uses an earlier snapshot | Yes | Yes | Not described in its README |
| Variables | `db`, `dbx`; `KEK` if signed KEK files are added by hand | `KEK`, `db`, `dbx` | `dbx` |
| Checks signatures | Pinned files by SHA-256; reads the signer's name but does no CMS check (left to firmware) | Yes, OpenSSL | Not checked in this survey |
| Unpacks Windows packages | No | Yes | Yes |
| Writes to firmware | Yes, from WinRE | No | Yes, from Linux |
| Real unlock reported | **No** | Not stated in its README | **Yes** |

If this tool returns `no_match` or `hypothesis`, use one of the others to obtain the
missing signed file. Then add that file to this tool's archive.

## What this tool adds

- **One program with nothing to install.** `sbx.exe` is a single Go binary meant to run
  from the WinRE prompt, without Python or a Linux stick.
- **The sealed digest read on Windows**, directly from the raw disk.
- **Prevention snapshots** that save the exact variable bytes, recovery keys and boot
  logs while a PC is healthy.
- **A window for technicians**, with a typed `WRITE` before anything goes to a USB drive.
- **Apply and verify in WinRE**, checking the variable after each write.
- **An archive builder** with SHA-256 pins for 18 public files.

## Where it falls short

- Reading a locked PC in WinRE, writing `dbx` and unlocking BitLocker are untested on
  real hardware.
- It cannot extract updates from Windows packages. Versions that shipped only with
  Windows have to be found and added by hand.
- It does not verify CMS signatures itself. It reads which KEK certificate signed an update,
  so it can leave out files a PC would reject, but that is not verification. Files from `fwupd/dbx-firmware` are trusted by
  pinned SHA-256; files from Windows or an operator folder are trusted by provenance.
- It has the [limits](../README.md#known-limits-in-021) listed in the README.

## Sources of updates and history

- [fwupd/dbx-firmware](https://github.com/fwupd/dbx-firmware): the public mirror of `dbx`
  and `db` updates that the archive builder downloads. Unmerged work sits in branches
  such as `DBXUpdate-20260402` and `hughsie/*`.
- [microsoft/secureboot_objects](https://github.com/microsoft/secureboot_objects):
  Microsoft's own repository. Signed files include
  `PostSignedObjects/DBX/amd64/DBXUpdate.bin` and
  `PostSignedObjects/Optional/DBX/DBXUpdate2024.bin`. `Archived/` holds older `dbx_info`
  lists as JSON and CSV. The archive builder does not download from here.
- [Winbindex](https://winbindex.m417z.com/): an index of files in Windows updates. Its
  `dbxupdate.bin.json.gz` lists 14 versions of `dbxupdate.bin` and the updates that
  carried them. It is the place to find out which KB holds a missing version.

## BitLocker format and TPM references

- [libyal/libbde](https://github.com/libyal/libbde): a BitLocker library with a written
  format specification.
- [Aorimn/dislocker](https://github.com/Aorimn/dislocker): reads and writes BitLocker
  volumes on Linux and macOS.
- [deploymenttheory/go-sdk-vtpm2](https://github.com/deploymenttheory/go-sdk-vtpm2): a
  software TPM 2.0 in Go, including measured boot and BitLocker sealing. It could be a
  way to test an unlock without risking a real PC.

## Related problems

**A truncated boot log looks similar and needs a different fix.**
[inspiron-5559-tcg-log-overflow](https://github.com/Sizzlechest/inspiron-5559-tcg-log-overflow)
documents Dell Inspiron 5459, 5559 and 5759 PCs on BIOS 1.9.0. Their event log holds
about 32 KB. When it fills, logging stops while the TPM keeps measuring, and Windows
cannot use PCR 7. Rebuilding a large `dbx` on such a PC could bring the problem back.

**Secure Boot 2023 certificate tools** check or install the certificates that replace the
2011 ones. That work changes `db` and `KEK`, and so PCR 7:

- [Windows11-SecureBoot2023-Audit-Enroll](https://github.com/LukeNolet/Windows11-SecureBoot2023-Audit-Enroll)
- [Secure-Boot-2023-Certificate-Checker](https://github.com/Systemhaus-Schulz/Secure-Boot-2023-Certificate-Checker)
- [Windows-vSphere-VMs-Bulk-Secure-Boot-2023-Certificate-Remediation](https://github.com/haz-ard-9/Windows-vSphere-VMs-Bulk-Secure-Boot-2023-Certificate-Remediation)

**EfiTool (`wesmar/EfiTool`) is not a recovery tool.** It came up in the survey, and its
own README describes a UEFI bootkit that patches the Windows registry in memory to get a
SYSTEM prompt. The author withholds the source because of the risk of misuse. It also
says the demo changes the Secure Boot state and triggers BitLocker recovery. Nothing from
it is used here. Do not run it on a client's PC.
