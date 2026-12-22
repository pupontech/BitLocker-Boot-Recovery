# BitLocker Boot Recovery

Rebuilds Windows Secure Boot databases after a BIOS reset so a TPM-only BitLocker volume
unlocks again on its own.

Version 0.2.0. Brought to you by Rubinit.net in conjunction with pupontech.com.

Status: no PC has been unlocked with this tool yet. Reading firmware variables in WinRE,
writing `dbx` with `apply.cmd`, and unlocking BitLocker after a reboot haven't been run
on physical hardware. Check `https://aka.ms/myrecoverykey`, Entra ID, Active Directory,
and local records for the 48-digit recovery key before changing firmware variables.

When a BIOS reset or firmware update restores factory Secure Boot keys, it wipes the
`dbx` (and sometimes `db` or `KEK`) entries Windows Update appended over the years. That
changes PCR 7. The TPM stops unsealing the BitLocker volume key, and Windows stops at
the recovery key screen.

This tool reads the locked PC's current Secure Boot variables and the PCR digest sealed
inside its BitLocker TPM protector on disk. It searches a local archive of
Microsoft-signed updates for the ordered sequence that reconstructs the prior databases,
then builds a self-contained recovery kit to apply them. Nothing gets cracked, the TPM
isn't touched, and the encrypted partition is never written to. The TPM still runs its
normal check and decides whether to release the key.

You work across two machines. On a Windows bench PC, `Run-BitLockerBootRecoveryGui.bat`
opens a PowerShell 5.1 WPF window (built on script-gui) over a single Go binary,
`bin\sbx.exe`. Put the read-only collector on a USB drive, run it from the locked PC's
WinRE command prompt, analyze the collected folder on the bench PC, then run `apply.cmd`
and `verify.cmd` back in WinRE. Don't clear the TPM, don't write to or repair the
encrypted drive, and stop if the 48-digit key turns up.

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

## How it works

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

## Testing status

The VM and hardware validation plan in [docs/Validation.md](docs/Validation.md) hasn't
been executed yet, and the `tbs.dll` calls for live TCG boot logs and `TPM2_PCR_Read`
haven't run against a physical TPM.

What passes today:

- `go test ./...` passes 98 tests and 10 fuzz targets covering evidence types, archive
  shapes, golden outputs (`solve.json`, `plan.json`, `order.txt`), an in-memory
  apply/verify firmware store, Auth2 signature verification on real archived Microsoft
  files, archive locking/WinSxS/known-files logic, and a fake-TBS boot-log suite.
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

## Known limits in 0.2.0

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
