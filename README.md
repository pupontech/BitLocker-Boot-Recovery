# BitLocker Boot Recovery

> [!WARNING]
> **FOR TESTING ONLY.** This build has passed automated tests and 3-VM VMware Workstation
> validation, not real physical PCs yet. Only run lockout or BIOS-reset tests on spare
> machines you own after backing up the 48-digit BitLocker recovery key off the PC.
> Never clear the TPM. For Dell and HP testing, start with the read-only preflight check
> in `tests/hardware/` (or download the Hardware Test Kit zip from Releases).

Version 0.2.1. Brought to you by Rubinit.net in conjunction with pupontech.com.

Status: no PC has been unlocked with this tool yet. Reading firmware variables in WinRE,
writing `dbx` with `apply.cmd`, and unlocking BitLocker after a reboot have passed in
VMware Workstation VMs, not on physical hardware. Check `https://aka.ms/myrecoverykey`,
Entra ID, Active Directory, and local records for the 48-digit recovery key before
changing firmware variables.

## What this does

A BIOS update or a factory-defaults reset often wipes the Secure Boot updates that
Windows Update installed over the years (`dbx`, and sometimes `db` or `KEK`). Your files
are still intact, and the TPM chip still holds your BitLocker key. The lock happens
because the TPM hashes those Secure Boot lists into PCR 7 on every boot. Once the lists
revert to factory defaults, that hash changes, so the TPM refuses to release the key and
Windows stops at the blue BitLocker recovery screen.

This tool does not crack BitLocker, bypass encryption, write to or clear the TPM, or
write to your encrypted Windows drive. `collect` does ask the TPM one question, described
under "Under the hood". It figures out which official Microsoft-signed Secure Boot
updates were on the PC before the reset, then applies those exact Microsoft files back
to the firmware in the same order. Once the firmware lists match what they were before,
the TPM sees the PCR 7 value it expects on the next boot and unlocks Windows on its own.

## How it works

You work across two machines: a working Windows bench PC running the GUI
(`Run-BitLockerBootRecoveryGui.bat` over `bin\sbx.exe`) and a USB drive you plug into
the locked PC at a WinRE command prompt.

1. **Read the locked PC (read-only).** Boot the locked PC into WinRE and run
   `collect.cmd` from the USB drive. It saves the PC's current Secure Boot variables and
   the target PCR digest stored in BitLocker's disk header without modifying anything.
2. **Solve on the bench PC.** Copy the collected folder to the bench PC and run Analyze.
   `sbx.exe` tests ordered combinations of official Microsoft-signed updates from a local
   archive until it finds the sequence that reproduces the exact PCR 7 digest the TPM
   expects, then builds a recovery kit bound to that specific PC.
3. **Apply and verify on the locked PC.** Copy the kit to the USB drive, boot the locked
   PC into WinRE, run `apply.cmd`, reboot back into WinRE, and run `verify.cmd`. Each
   file's signature is checked against the PC's own `KEK` before writing, and every
   firmware write is read back byte for byte. Once `verify.cmd` passes, unplug the USB
   and start Windows.

Don't clear the TPM, don't write to or repair the encrypted partition, and stop if the
48-digit recovery key turns up.

## Screenshots

![BitLocker Boot Recovery start screen in light theme](docs/images/gui-start-light.png)
*Start screen in light theme with the three primary modes, step list, and collapsed More section.*

![BitLocker Boot Recovery start screen in dark theme](docs/images/gui-start-dark.png)
*Dark theme (`-Theme Dark`, or Windows dark app mode by default).*

![BitLocker Boot Recovery More section expanded in light theme](docs/images/gui-more-light.png)
*Expanded More section showing advanced analysis, recovery USB creation, kit copy, and recent runs.*

## Requirements

On the bench PC you need Windows 10 or 11 x64, Windows PowerShell 5.1, and administrator
rights. Internet access is only needed when pulling the pinned public updates from
`fwupd/dbx-firmware`. You also need a removable USB drive (or USB-attached flash
drive/SSD) and a way to reach a WinRE command prompt on the locked PC, either through
Windows recovery options or a Windows setup USB.

The locked PC must be x64 UEFI with Secure Boot enabled and factory keys loaded (not
Setup Mode), with the drive still in its original hardware, the TPM intact, and a
BitLocker TPM protector bound to PCR 7 or PCRs 7 and 11.

## When to use this, and when not

Use it only when all of these hold:

- The 48-digit recovery key cannot be found anywhere.
- The recovery screen says the Secure Boot policy changed, and this started after a BIOS
  update, a BIOS flash or a reset of the Secure Boot keys.
- The TPM was not cleared and the system board is the original one.
- Secure Boot is on with factory keys.
- `collect` shows `withPolicy` of 1 or more, and the TPM protector uses PCR 7, or 7 and 11.
- The result is `exact` from the sealed digest and the dry run passes.

Do not use it if you have the key, if the TPM or board was changed, or if a firmware
setting is the likely cause. The full list is in the
[field guide](docs/Field%20guide.md#when-to-use-this-and-when-not).

## Quick start

Launch `Run-BitLockerBootRecoveryGui.bat` on the bench PC; it asks for administrator
rights once.

1. Run **Build / refresh the update archive** with internet access. It downloads the
   pinned Microsoft-signed updates from `fwupd/dbx-firmware` and collects signed copies
   already stored on the bench PC.
2. On healthy PCs before a lockout happens, run **Save a snapshot (healthy PC)**. Use
   the optional copy dialog to save a SHA-256-verified second copy to a USB drive or
   network share, because a snapshot left only on the PC it describes can't be read once
   that PC locks. Snapshots hold recovery keys in plain text. Store them like passwords.
3. Expand **More** and run **Prepare a recovery USB**. Enter the drive letter and type
   `WRITE` to confirm. That copies `sbx.exe`, `collect.cmd`, `README.txt`, and
   `VERSION.txt` to `<drive>:\BitLockerBootRecovery`.
4. Boot the locked PC into a WinRE command prompt (don't reset the BIOS again) and run
   `D:\BitLockerBootRecovery\collect.cmd`, substituting your USB drive letter. Confirm
   `COLLECT_SUMMARY` prints `secureBoot=on`, then copy the created
   `evidence-<product>-<serial>-<time>` folder to the bench PC.
5. On the bench PC, run **Analyze a locked PC and build the recovery kit** and paste the
   evidence folder path. It prints an evidence summary first, prompts for an optional
   prevention snapshot, and asks for BitLocker screen hashes only when no readable TPM
   protector was found on disk. Read `report.html` even when a `kit` folder is built. To
   raise the search limit or pass `FILE:ENTRIES` historical prefixes, use
   **More** -> **Analyze with advanced options**. To check an earlier run's report, use
   **More** -> **Show recent runs** (last 20 runs).
6. Expand **More** and run **Copy a recovery kit to a USB drive**. Enter the `kit` path
   and USB drive letter, then type `WRITE`. The script runs `sbx kit-check` before and
   after copying and verifies every file's SHA-256.
7. Back in WinRE on the locked PC, run `apply.cmd` from the kit folder on the USB drive.
   Wait for `SUCCESS`, reboot back into WinRE, and run `verify.cmd`. Once it prints
   `VERIFIED`, remove the USB drive and boot Windows. Back up the recovery key right
   away from an admin prompt: `manage-bde -protectors -get C:`.

If firmware blocks direct variable writes from WinRE, load the numbered files listed in
`order.txt` one at a time from the BIOS Secure Boot key management menu using append or
update, never replace or delete. Don't reset the BIOS between collection and apply; the
kit matches the exact firmware state you collected.

## Under the hood

The solver takes three kinds of evidence. A `reference` snapshot supplies the exact
pre-reset bytes. Without one, it reads the `fullDigest` 256-bit sealed PCR digest from
the BitLocker TPM protector on disk, or falls back to a `fragment` from the recovery
screen (8 hex digits or a full 64-hex event digest). If a match needs an older, shorter
version of an update inferred from the 14 Winbindex file sizes (or an explicit
`FILE:ENTRIES` prefix), it returns a `hypothesis` instead of a kit. Hypotheses name the
historical file to track down elsewhere and never get written to firmware.

The archive builder fetches files from `fwupd/dbx-firmware` against 18 SHA-256 pins
compiled into `sbx.exe`, scans local `SecureBootUpdates` and `WinSxS` folders, and
checks each file's `EFI_VARIABLE_AUTHENTICATION_2` PKCS#7 signature (RSA PKCS#1 v1.5
SHA-256) in Go. Candidate `db` and `dbx` files are filtered against the PC's collected
`KEK` (`Microsoft Corporation KEK CA 2011` vs `Microsoft Corporation KEK 2K CA 2023`),
and `KEK` updates are kept only when they chain to the collected `PK`. Evidence and
snapshot exports are verified against `collect.json` (size and SHA-256) before solving,
so missing or altered files halt analysis.

Before `apply.cmd` writes anything to firmware, it checks every kit file hash, refuses
Setup Mode, and runs `sbx kit-check` so each step's signature, target variable, and
`0x67` append flag are checked again right on the locked PC. It refuses to run on a
different machine (matched by SMBIOS UUID and serial, overridable with
`--force-machine`), aborts if the targeted sealed PCR digest is gone from the local
disks, and verifies every starting and unchanged variable first. Kits built from a
32-bit screen-hash fragment make you type `PARTIAL` before any write happens. All output
files from `collect`, `solve`, `kit`, and `archive` are written atomically, and each
firmware append is read back right away and checked byte for byte against the expected
result. See [docs/How it works.md](docs/How%20it%20works.md) for the PCR 7 model and
parser details.

Three checks tell you about causes that restoring variables will not fix:

- **TPM load check (advisory, untested on physical TPMs).** `collect` asks the TPM to load
  the protector's sealed key and then releases it. Nothing is unsealed or written. If the
  TPM refuses (`rejected` or `no-srk`), for example after a TPM clear or a board
  replacement, `solve` says first that only the 48-digit recovery key will work. Nothing
  is blocked on this result.
- **Boot authority note.** If `verify` sees a different PCR 7 because another certificate
  verified this boot, it says which, and to start "Windows Boot Manager".
- **Boot log mismatch reasons.** If the firmware measures something the PCR 7 model lacks,
  such as `dbt`, the warning names it.

A PC whose firmware ships no `dbx` is handled from a zero-length `dbx`. That path is
covered by tests with an in-memory firmware only.

## Testing status

Real physical hardware validation in [docs/Validation.md](docs/Validation.md) hasn't been
executed yet, and `tbs.dll` live TCG boot logs / `TPM2_PCR_Read` haven't run against a
physical TPM. The `TPM2_Load` check added in 0.2.1 has not run against any TPM.

What passes today:

- VM validation (2026-12-22, VMware Workstation 17.6.2, 3 VMs, Windows 11 Pro 26H2 build
  `26100.9457`, UEFI `VMW201.00V.24006586`, vTPM 2.0), saved in
  [docs/validation/2026-12-22-vmware-workstation/](docs/validation/2026-12-22-vmware-workstation/notes.md)
  (VM result only; does not count as real hardware). All three VMs run the same VMware
  UEFI firmware build, so this is one firmware implementation tested three times, not
  three vendors. VM 2 only shows the host's SMBIOS strings.
  - Baseline discovery: Loop 1 (`db` 1-step) passed H1-H3, H4a-H4d, H5, and H6; Loop 2
    (`dbx` 2-step) showed that VMware's UEFI coalesces appended `EFI_CERT_SHA256_GUID`
    `dbx` entries into existing `list 0` (`24,840 B`) instead of appending trailing
    `EFI_SIGNATURE_LIST` headers (`24,896 B`).
  - Post-fix multi-VM pass (`appendMode: "coalesce"` and full diagnostic logging) passed
    H1-H7 across the 3 VMs:
    - VM 1 (`VMware, Inc.` / `VMware20,1`, UUID `99A14D56-...`): 3-step `db` + 2x `dbx`
      lockout solved from the sealed PCR digest alone (no snapshot), applied in WinRE
      (`NTSTATUS 0x00000000`, exact read-back SHA-256), verified (`PCR 7 equals the
      prediction`), and unlocked BitLocker across 2 consecutive reboots. H7 cut power
      after 2 steps of the 3-step kit, resumed at stage 1 of 2, wrote only the last step,
      and unlocked Windows. A screen-fragment `partial` kit refused wrong input
      (`exit 2`, zero writes) and applied after typing `PARTIAL`.
    - VM 2 (separate Windows 11 Pro and vTPM, host-reflected OEM SMBIOS `Micro-Star
      International Co., Ltd.` / `MS-7D31`, placeholder serial `"Default string"`
      stripped, UUID `47A64D56-...`): refused VM 1's kit (`exit 2`, zero writes), passed
      full 3-step recovery, and passed pure `dbx`-only recovery (`db` untouched, 2x `dbx`
      coalesced steps) from the sealed digest alone, unlocking Windows without the key.
    - VM 3 (distinct UUID `06DB4D56-...`, no TPM): logged clean no-TPM WinRE `collect`
      (`0x8028400F`) and refused VM 1's kit (`exit 2`, zero writes).
  - Every live multi-step `dbx` write so far used the `coalesce` append mode. The EDK2
    trailing-list `dbx` append has not been written on live firmware yet. Only a single
    `db` append matched that layout live, plus the read-only OptiPlex 3070 rebuild below.
  - The QEMU/OVMF/swtpm rig that [docs/Validation.md](docs/Validation.md) recommends has
    not been run.
  - Negative checks passed: H4a (swapped step refused by `kit-check`), H4b (cross-machine
    SMBIOS refusal across all 3 VMs), H4c (2023-signed step refused against 2011-only
    KEK), and H4d (forced bad-signature write in WinRE refused by firmware with
    `NTSTATUS 0xC0000022`, settling defect 7).
- `go test ./...` passes 113 Go tests (two of them skip when the local update archive is
  not built) and the seed inputs of 11 fuzz targets, covering evidence types,
  EDK2 trailing and in-place SHA-256 ESL coalescing layouts, diagnostic logging
  (`collect.log`, `solve.log`, `apply.log`, `verify.log`), archive shapes, golden outputs
  (`solve.json`, `plan.json`, `order.txt`), an in-memory apply/verify firmware store,
  Auth2 signature verification on real archived Microsoft files, archive
  locking/WinSxS/known-files logic, and a fake-TBS boot-log suite.
- `tests\scripts\Test-Scripts.ps1` passes 34 checks running the real PowerShell scripts
  against `bin\sbx.exe` with `sbx testdata` fixtures, including paths with spaces,
  parentheses, non-ASCII letters, and trailing backslashes.
- `tests\gui\Test-Gui.ps1` passes 148 checks against the WPF window and its confirmation
  prompts using stub scripts.
- Read-only checks against measured boot logs from a Dell OptiPlex 3070 rebuilt its
  14,859-byte `dbx` from factory state without modifying firmware. A clean 2-update
  history solved as `exact`/`partial` and built a kit that passed `sbx kit-check`, while
  the machine's actual history returned `hypothesis` because it needed a 33-entry
  2022-08-12 update absent from the archive, so no kit was built.

## Known limits in 0.2.1

- Some `dbx` updates shipped only inside Windows cumulative updates aren't in the public
  `fwupd` mirror. Known historical `dbxupdate.bin` versions are named by size only (14
  Winbindex sizes, with SHA-256, KB, and date fields empty), and `PA30` delta files are
  skipped.
- KEK updates come only from files you supply (`SecureBootUpdates`, `WinSxS`,
  `--from-dir`, or `scripts\Import-UpdatePackage.ps1` for `.msu`/`.cab`).
  `KEKUpdateCombined.bin` and per-OEM packages aren't parsed or fetched automatically.
- Auth2 verification in Go covers RSA PKCS#1 v1.5 SHA-256 chained to `KEK` or `PK`.
  SHA-1/MD5 digests and unreadable trust entries produce "not checkable" warnings
  instead of silent passes; firmware still checks every signature itself.
- Measured boot log and PCR reads through TBS are best effort and skipped with a note if
  unavailable in WinRE.
- PCR 11 is assumed to be zero on a normal boot, and Secure Boot must be on and readable
  during collection for sealed-digest search to be reliable.
- Sealed-digest search runs a fast short-authority tier first, then the full authority
  tree (adding about 7% time on a no-match). Default limit is 50,000 states per pass
  across up to two passes (cap 250,000), with `--max-seconds` for a wall-time cap.
- `DBXUpdate-20200729.x64.bin` is skipped with a warning because it repeats a record
  inside one payload.

## Repository layout

| Path | Contents |
|---|---|
| `Run-BitLockerBootRecoveryGui.bat` | Launches the WPF window and requests administrator rights once |
| `gui\` | WPF window (`Start-Gui.ps1`, `MainWindow.xaml`) and `steps.json` mode catalog |
| `scripts\` | PowerShell 5.1 scripts executed by each catalog step |
| `bin\sbx.exe` | Compiled Go engine |
| `src\sbx\` | Go source, tests, fuzz targets, and golden fixtures (`pupontech.com/sbx`) |
| `usb\` | Collector wrapper (`collect.cmd`) and USB readme |
| `archive\` | Local update archive built on the bench PC (gitignored except `README.txt`) |
| `docs\` | Guides, architecture notes, validation plan, and screenshots |
| `tests\` | GUI checks (`tests\gui`), script checks (`tests\scripts`), and VM rig notes (`tests\vm`) |
| `.github\` | CI/release workflows and issue templates |

## Documentation

- [Field guide](docs/Field%20guide.md): full runbook, dialogs, troubleshooting, and CLI reference
- [How to use](docs/How%20to%20use.html): short operator guide opened from the window's help button
- [How it works](docs/How%20it%20works.md): PCR 7 model, BitLocker FVE parser, signature checks, and search tiers
- [Validation](docs/Validation.md): OVMF/swtpm VM rig and hardware test checklist
- [Improvement plan](docs/Improvement%20plan.md): 0.1.0 to 0.2.0 workstreams and audit log
- [Prior art](docs/Prior%20art.md): related open-source projects and differences
- [CHANGELOG](CHANGELOG.md): release history
- [SECURITY](SECURITY.md): vulnerability reporting and security boundaries
- [CONTRIBUTING](CONTRIBUTING.md): build, test, and submission rules

## Licence and credits

Brought to you by Rubinit.net in conjunction with pupontech.com.

Built on public research from two earlier MIT-licensed projects:
[sb-reconcile](https://github.com/anjulahettige/sb-reconcile) and
[bitlocker-dbx-rollback](https://github.com/jpsanders/bitlocker-dbx-rollback) (the
latter has unlocked a real laptop). Public updates come from
[fwupd/dbx-firmware](https://github.com/fwupd/dbx-firmware), and historical file sizes
come from [Winbindex](https://winbindex.m417z.com/).

MIT Licence; see [LICENSE](LICENSE). Microsoft-signed update binaries aren't part of
this repository and aren't distributed in releases.
