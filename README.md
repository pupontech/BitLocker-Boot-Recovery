# BitLocker Boot Recovery

Rebuilds Windows Secure Boot databases after a BIOS reset so a TPM-only BitLocker volume
can unlock again.

Version 0.2.0. Brought to you by Rubinit.net in conjunction with pupontech.com.

A BIOS reset or firmware update restores factory Secure Boot keys and wipes the `dbx`
(and sometimes `db` or `KEK`) entries Windows Update appended over time. That changes
PCR 7. The TPM stops releasing the BitLocker volume key, and Windows stops at the
48-digit recovery key screen.

This tool reads the locked PC's current Secure Boot variables and the PCR digest sealed
inside its BitLocker TPM protector. It searches a local archive of Microsoft-signed
updates for the sequence that rebuilds the previous databases byte for byte, then builds
a recovery kit to apply those signed updates in order. It does not crack encryption,
touch the TPM, or write to the encrypted disk. The TPM still runs its normal check and
decides whether to release the key.

Work splits across two machines. On a bench PC, a Windows PowerShell 5.1 WPF window
(built on script-gui) runs a single Go binary, `bin\sbx.exe`. You put a read-only
collector on a USB drive, run it from the locked PC's WinRE command prompt, analyze the
collected folder on the bench PC, and run `apply.cmd` and `verify.cmd` back in WinRE.
Three rules apply throughout: never clear the TPM or reset security settings, never
write to or repair the encrypted disk, and stop immediately if the 48-digit recovery key
turns up.

## Screenshots

![BitLocker Boot Recovery start screen in light theme](docs/images/gui-start-light.png)
*Main window in light theme showing the three primary modes, the step list, and the
collapsed More section.*

![BitLocker Boot Recovery start screen in dark theme](docs/images/gui-start-dark.png)
*Main window in dark theme (`-Theme Dark`, or Windows dark app mode by default).*

![BitLocker Boot Recovery More section expanded in light theme](docs/images/gui-more-light.png)
*The expanded More section with advanced analysis, recovery USB creation, kit copy, and
recent runs.*

## What you need

- Bench PC: Windows 10 or 11 x64, Windows PowerShell 5.1, and administrator rights.
  Internet access is needed only when downloading the pinned public update files from
  `fwupd/dbx-firmware`.
- Recovery media: a removable USB drive (or a USB-bus flash drive/SSD) plus a way to
  reach a WinRE command prompt on the locked PC, either through Windows recovery options
  or a Windows setup USB.
- Target PC: x64 UEFI firmware with Secure Boot enabled and factory keys loaded (not
  Setup Mode), the drive still in its original machine with the TPM intact, and a
  BitLocker TPM protector bound to PCR 7 or PCRs 7 and 11.
- Recovery key check: search `https://aka.ms/myrecoverykey`, Entra ID, Active Directory,
  and local records before changing firmware variables. The 48-digit recovery key works
  at any point.

## Quick start

Start the window on the bench PC with `Run-BitLockerBootRecoveryGui.bat`, which asks for
administrator rights once.

1. Run **Build / refresh the update archive** on the bench PC with internet access. It
   downloads the pinned Microsoft-signed updates from `fwupd/dbx-firmware` and collects
   signed copies already stored on the bench PC.
2. Before a lockout happens, run **Save a snapshot (healthy PC)** on unlocked machines.
   Use its optional copy dialog to save a SHA-256-verified second copy to a USB drive or
   network share; a snapshot left only on the PC it describes cannot be read once that
   PC is locked. Snapshots contain recovery keys in plain text, so store them like
   passwords.
3. Expand **More** and run **Prepare a recovery USB**. Enter the drive letter and type
   `WRITE` to confirm. This places `sbx.exe`, `collect.cmd`, `README.txt`, and
   `VERSION.txt` in `<drive>:\BitLockerBootRecovery`.
4. At the locked PC, open a WinRE command prompt (do not reset the BIOS again) and run
   `D:\BitLockerBootRecovery\collect.cmd`, substituting your USB drive's letter. Check
   that `COLLECT_SUMMARY` reports `secureBoot=on`, then copy the created
   `evidence-<product>-<serial>-<time>` folder to the bench PC.
5. On the bench PC, run **Analyze a locked PC and build the recovery kit** and paste the
   evidence folder path. The tool prints an evidence summary first, asks for an optional
   prevention snapshot, and asks for BitLocker screen hashes only when the evidence has
   no readable TPM protector. Read `report.html` even if a `kit` folder was built. To
   raise the search state limit or test `FILE:ENTRIES` historical prefixes, use
   **More** -> **Analyze with advanced options**. To open an earlier run's report, use
   **More** -> **Show recent runs** (lists the last 20 runs).
6. Expand **More** and run **Copy a recovery kit to a USB drive**. Enter the `kit` path
   and USB drive letter, then type `WRITE`. The script runs `sbx kit-check` before and
   after copying and checks every file's SHA-256.
7. Back in WinRE on the locked PC, run `apply.cmd` from the kit folder on the USB drive.
   A kit built from a 32-bit screen-hash match asks you to type `PARTIAL` before
   writing. Wait for `SUCCESS`, reboot back into WinRE, and run `verify.cmd`. Once it
   prints `VERIFIED`, remove the USB drive and start Windows. Immediately save the
   recovery key from an administrator prompt: `manage-bde -protectors -get C:`.

If firmware rejects direct writes from WinRE, load the numbered files listed in
`order.txt` one at a time from the BIOS Secure Boot key management screen using an
append or update option, never replace or delete. Never reset the BIOS before applying a
kit, because the kit is built specifically for the firmware state you collected.

## How it works in brief

The solver works from three kinds of input evidence: a `reference` snapshot holding the
exact pre-reset bytes, a `fullDigest` 256-bit sealed PCR digest read from the BitLocker
TPM protector on disk, and a `fragment` from the BitLocker recovery screen (either 8 hex
digits or a full 64-hex event digest). When a match requires an older, shorter update
inferred from the 14 Winbindex file sizes (or an explicit `FILE:ENTRIES` prefix), the
solver returns a `hypothesis` result. That names the historical file to find elsewhere
and is never written to firmware.

The archive builder fetches files from `fwupd/dbx-firmware` against 18 SHA-256 pins
compiled into `sbx.exe`, scans local `SecureBootUpdates` and `WinSxS` folders, and
checks each file's `EFI_VARIABLE_AUTHENTICATION_2` PKCS#7 signature in Go. Before
searching, the solver filters candidate `db` and `dbx` variants by signer certificate
chain against the PC's collected `KEK` (`Microsoft Corporation KEK CA 2011` vs
`Microsoft Corporation KEK 2K CA 2023`) and keeps `KEK` updates only when they chain to
the collected `PK`.

Before `apply.cmd` writes anything to firmware, it checks kit file hashes, rejects Setup
Mode, runs `sbx kit-check` (re-verifying every step's Auth2 signature, target variable
name, and `0x67` append attributes), checks machine binding against SMBIOS UUID/serial,
confirms the target sealed PCR digest is still present on the local disks, verifies
every starting and unchanged variable, and enforces the `PARTIAL` typed prompt on 32-bit
fragment kits. Output files from `collect`, `solve`, `kit`, and `archive` are written
atomically, and every firmware append is read back immediately and compared with the
simulated bytes. See [docs/How it works.md](docs/How%20it%20works.md) for full details.

## Tested and not tested

No PC has been unlocked with this tool yet. Reading Secure Boot variables from WinRE on
a locked machine, writing `dbx` with `apply.cmd`, and unlocking BitLocker after reboot
have never run on real hardware. The real `tbs.dll` calls (current TCG boot log and
`TPM2_PCR_Read`) have not been run against a physical TPM. The VM and hardware
validation plan in [docs/Validation.md](docs/Validation.md) is written, but it has not
been executed yet.

What has been checked:

- Engine suite: 98 Go tests and 10 fuzz targets (`go test ./...`) covering evidence
  kinds, archive shapes, golden outputs (`solve.json`, `plan.json`, `order.txt`), an
  in-memory firmware apply/verify test store, Auth2 signature verification on real
  archived Microsoft files, archive locking/retries/WinSxS/known-files logic, and a
  fake-TBS boot-log test suite.
- Script suite: `tests\scripts\Test-Scripts.ps1` passes 34 checks running the real
  PowerShell scripts against `bin\sbx.exe` with synthetic fixtures from `sbx testdata`,
  including paths with spaces, parentheses, non-ASCII letters, and trailing backslashes.
- Window suite: `tests\gui\Test-Gui.ps1` passes 148 checks against the WPF window and
  its confirmations using stub scripts.
- Real archive checks: on a Dell OptiPlex 3070, using measured boot logs without
  modifying the machine, the engine rebuilt the real 14,859-byte `dbx` from factory
  state. A clean 2-update history solved as `exact`/`partial`, while the machine's
  actual history returned `hypothesis` (it needs a 33-entry version of the 2022-08-12
  update not present in the archive, so no kit was built). Real Microsoft files pass
  Auth2 signature verification, and a kit built from the real archive passes
  `sbx kit-check`.

## Limits in 0.2.0

- Auth2 signatures are checked in Go (RSA PKCS#1 v1.5 SHA-256) and chained to `KEK` or
  `PK`, but SHA-1/MD5 digests and unreadable trust entries are reported as "not
  checkable" warnings instead of silently accepted. Firmware performs its own signature
  check on every write.
- Kits are bound to one PC via SMBIOS UUID/serial (`--force-machine` skips only machine
  identity) and stop if the targeted TPM protector digest is gone from the disks; 32-bit
  `partial` kits require typing `PARTIAL`.
- Evidence and snapshot export files are checked against `collect.json` (size and
  SHA-256); missing or altered files halt analysis.
- KEK updates are gathered only from files you supply (`SecureBootUpdates`, `WinSxS`,
  `--from-dir`, or `scripts\Import-UpdatePackage.ps1` for `.msu`/`.cab`).
  `KEKUpdateCombined.bin` and per-OEM packages are not parsed or fetched automatically,
  and `FilterKEKByPK` keeps a KEK update only when it chains to the collected `PK`.
- Measured boot log and PCR reads through TBS are best effort (skipped with a note if
  unavailable in WinRE) and untested on real TPM hardware.
- Known historical `dbxupdate.bin` versions are named by size only (14 Winbindex sizes).
  SHA-256, KB, and date fields are not populated yet, and `PA30` delta files are
  skipped.
- Some Windows-only `dbx` versions shipped only inside cumulative updates are absent
  from the public mirror.
- Only TPM protectors sealed to PCR 7 alone or PCRs 7 and 11 are supported; PCR 11 is
  assumed to be zero on a normal boot.
- Secure Boot must be enabled and readable when collecting evidence, or the
  sealed-digest search cannot be relied on.
- Sealed-digest search runs a fast short-authority tier first and the full authority
  tree second (adding about 7% time on a no-match). The default state limit is 50,000
  states per pass across up to two passes (maximum 250,000), and `--max-seconds` sets a
  wall-time cap.
- x64 UEFI firmware only.
- `DBXUpdate-20200729.x64.bin` is skipped with a warning because it repeats a record
  inside one payload.
- Microsoft update binaries are never committed to this repository or distributed in
  releases.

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

This project builds on public research from two earlier MIT-licensed projects,
[sb-reconcile](https://github.com/anjulahettige/sb-reconcile) and
[bitlocker-dbx-rollback](https://github.com/jpsanders/bitlocker-dbx-rollback) (the
latter has unlocked a real laptop). Public updates come from
[fwupd/dbx-firmware](https://github.com/fwupd/dbx-firmware), and historical file sizes
come from [Winbindex](https://winbindex.m417z.com/).

Licensed under the MIT Licence; see [LICENSE](LICENSE). Microsoft-signed update binaries
are not part of this project and are not distributed here.
