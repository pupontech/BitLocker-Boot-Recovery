# Field guide

The full runbook for version 0.2.1. For a shorter version, open
[How to use](How%20to%20use.html).

**This procedure has never been completed on a real locked PC.** Reading firmware
variables in WinRE, writing `dbx` with `apply.cmd` and the final BitLocker unlock are all
untested on hardware. Tell the client that before you start. Read the
[limits](../README.md#known-limits-in-021) as well.

Contents:
[Safety](#safety-rules) |
[When to use](#when-to-use-this-and-when-not) |
[Preparation](#1-prepare-the-bench-pc) |
[Snapshots](#2-save-snapshots-of-healthy-pcs) |
[Collect](#3-collect-evidence-from-the-locked-pc) |
[Analyze](#4-analyze) |
[Apply](#5-apply-the-kit) |
[BIOS alternative](#6-if-the-bios-has-to-load-the-files) |
[Troubleshooting](#troubleshooting) |
[Finding a missing update](#finding-a-missing-update) |
[Reference](#reference)

## Safety rules

- **Look for the recovery key first.** Check https://aka.ms/myrecoverykey, Entra ID,
  Active Directory, your RMM and your documentation. It works at any point in this
  procedure. If you find it, type it in and stop.
- **Never clear the TPM.**
- **Never use a firmware option that resets security settings.** On HP it is called
  *Restore Security Settings to Factory Defaults*. Names vary by vendor.
- **Never write to the encrypted disk.** Do not run Startup Repair, Reset this PC,
  `chkdsk` or a Windows installation on it.
- **Do not reset the BIOS again, update it or change its keys** before you have collected
  evidence.
- **Treat a snapshot like a password.** It has the recovery key in plain text.

## When to use this, and when not

### Use it only when all of these hold

- The 48-digit recovery key cannot be found anywhere.
- The recovery screen says the Secure Boot policy changed, and this started after a BIOS
  update, a BIOS flash or a reset of the Secure Boot keys.
- The TPM was not cleared and the system board is the original one.
- Secure Boot is on with factory keys.
- `collect` shows a TPM protector with its policy (`withPolicy` 1 or more), and
  `bitlocker.json` shows that it uses PCR 7, or PCRs 7 and 11.
- The result is `exact` from the sealed digest, and the
  [dry run](#run-it-on-the-locked-pc) passes.

### Do not use it when

- **You have the recovery key.** Type it in. Windows reseals.
- **The TPM was cleared or reset, or the board was replaced.** This includes a firmware
  TPM (AMD fTPM, Intel PTT) that was reset during a BIOS flash. The key is gone, and the
  tool cannot detect this yet.
- **The protector is sealed to other PCRs**, such as 0, 2, 4 or 11 without 7, or there is
  no TPM protector.
- **A firmware setting may be the cause.** Check these and put the setting back instead:
  Secure Boot turned off, the *Microsoft 3rd Party UEFI CA* allow toggle, pre-boot DMA,
  Thunderbolt or VT-d protection settings, and a different boot entry or third-party boot
  loader.
- **The firmware update added or reordered `db` or `KEK` entries.** The tool can only
  append.
- **The result is `hypothesis`, `ambiguous` or `no_match`.** Treat `partial` as a last
  resort.
- **The PC is ARM64 or uses custom Secure Boot keys.** A PC in Setup Mode needs its
  factory keys loaded first; see [Setup Mode](#setup-mode-and-factory-keys).
- **It is a client's only machine and that model has not been tested.** Appends cannot be
  undone short of reloading the factory keys.

## 1. Prepare the bench PC

You need Windows 10 or 11 x64, administrator rights, internet access for the archive and
a removable USB drive or SD card. Large USB flash drives and USB SSDs that Windows
reports as fixed are accepted when the disk is on the USB bus. The system drive and
internal disks are refused.

### Build the update archive

1. Start `Run-BitLockerBootRecoveryGui.bat` and accept the administrator prompt.
2. Choose *Build / refresh the update archive* and click **Start**.
3. Read the notes on the finish panel. One warning is expected: the 2020-07-29 file is
   skipped because it repeats a record.

A "download failed" note means that file is missing, even if the panel says the archive
is ready. Run the mode again.

The archive also takes the signed updates in this PC's
`C:\Windows\System32\SecureBootUpdates`. Refresh it now and then to pick up what Windows
Update has added.

### Prepare the recovery USB

1. Plug in the drive and note its letter.
2. Choose *Prepare a recovery USB*, enter the letter, check the drive named in the
   confirmation and type `WRITE`.

This creates `BitLockerBootRecovery` on the drive with `sbx.exe`, `collect.cmd`,
`README.txt` and `VERSION.txt`. Other files on the drive are left alone. The drive is not
bootable, so you also need a way into WinRE, such as a Windows setup USB.

## 2. Save snapshots of healthy PCs

Do this at client sites before there is a problem. With a snapshot the solver knows the
exact bytes it has to rebuild.

1. On the healthy, unlocked PC, choose *Save a snapshot (healthy PC)* and click
   **Start**.
2. The dialog *Copy the snapshot to another folder* is optional. Give it a folder on a
   USB drive or a network share and click **Use this folder**. A snapshot left only on
   the PC it describes cannot be read once that PC is locked. An empty or new folder
   gets the files directly; a folder that already holds files gets a new
   `BootRecoverySnapshot-<yyyyMMdd-HHmmss>` subfolder. Every file is checked against
   the original with SHA-256. **Skip - keep it on this PC only** skips the copy.
3. Check the finish panel. *Recovery key* should show the first 6 digits of a key, and
   *Secure Boot* should say on. If you gave a folder, *Snapshot copy* shows where the
   files went.
4. Keep the `snapshot` folder (or the copy) in encrypted storage with the client's
   records.

| File | Contents |
|---|---|
| `recovery-keys.txt` | Every 48-digit recovery key found, **in plain text** |
| `bitlocker-status.txt` | Output of `manage-bde -status` |
| `bitlocker-protectors.txt` | Output of `manage-bde -protectors -get`; **it also contains the keys** |
| `export\` | Raw `PK`, `KEK`, `db` and `dbx` |
| `bitlocker.json` | BitLocker volumes and sealed PCR digests |
| `boot\` | Up to 12 recent measured boot logs |
| `collect.json` | Computer name, model, serial number, firmware and variable summary |

The tool limits the folder to SYSTEM and local Administrators. That protection usually
does not follow the files to a USB drive or a network share.

Take a new snapshot after a firmware update and after Windows changes the Secure Boot
databases. An old snapshot describes an old state, and the TPM may have been resealed
since then.

## 3. Collect evidence from the locked PC

### Check Secure Boot

Secure Boot should be **on** when you collect. The solver uses the collected value, so
evidence taken with it off will not match a key that was sealed with it on. When it
searches for the sealed digest, it warns you if Secure Boot was off or could not be read.

If it is off, look in firmware setup for a plain Secure Boot on/off switch. Turn it on and
save. Do not load defaults or touch the TPM settings. If the firmware says it is in Setup
Mode, read [Setup Mode](#setup-mode-and-factory-keys) first.

### Open a command prompt

Use either way:

- **From the PC itself:** on the BitLocker screen, press Esc for more recovery options,
  then choose *Skip this drive* > *Troubleshoot* > *Advanced options* > *Command Prompt*.
- **From a Windows setup USB:** boot it with the PC's one-time boot key (often F12, F9,
  F11 or Esc). Press Shift+F10, or choose *Repair your computer* > *Troubleshoot* >
  *Advanced options* > *Command Prompt*.

If WinRE asks for the recovery key, skip the drive. The tool does not need it unlocked.

### Find the USB drive and run the collector

Drive letters in WinRE often differ from the ones in Windows. List them:

    diskpart
    list volume
    exit

Use only `list volume` in diskpart. Then run the collector with the USB drive's letter:

    D:\BitLockerBootRecovery\collect.cmd

It reads the Secure Boot variables and the BitLocker metadata, and writes a folder such
as:

    D:\BitLockerBootRecovery\evidence-<product>-<serial>-<yyyyMMdd-HHmmss>

The product name and serial number come from the PC's SMBIOS. If either is missing, the
folder uses the computer name instead, which in WinRE is not the PC's real name. Write
down which PC it came from.

### Check the summary before you leave

Read the `COLLECT_SUMMARY` line:

| Look for | Good value |
|---|---|
| `PK=`, `KEK=`, `db=`, `dbx=` | All four present with a size |
| `secureBoot=` | `on`. If it says `off` or `not-readable`, fix that and collect again |
| `setupMode=` | `0` |
| `tpmProtectors=` | 1 or more |
| `withPolicy=` | 1 or more; this is the sealed digest |

The line can also show `tpmLoad(advisory)=`. `loads=1` means this TPM still accepts the
protector's key. `rejected` or `no-srk` means it does not: the TPM was probably cleared or
reset, or the board replaced, and only the 48-digit recovery key will unlock the drive.
Check for the key again before you spend time on a kit. `unknown`, or no `tpmLoad` at all,
tells you nothing. This check has not been tried on a physical TPM, so it never blocks a
step.

If `withPolicy=0`, photograph the BitLocker recovery screen and any diagnostic details it
offers. You will need the expected and observed hashes.

If the collector prints `PARTIAL:` and an error, it could not read any Secure Boot
variables. The folder still gets a `collect.json` with the PC's details and the warnings,
which helps you see why. It has no variables or BitLocker data, so you cannot analyze it.
Fix the cause and collect again.

The evidence folder holds no recovery key or TPM secret. It does hold the PC's serial
number. Copy the whole folder to the bench PC.

## 4. Analyze

Choose *Analyze a locked PC and build the recovery kit* and click **Start**. Only the
first answer is required.

| Dialog | What to enter |
|---|---|
| **Evidence folder** | Full path of the `evidence-...` folder. It must contain `collect.json`. |
| **Prevention snapshot** | The `snapshot` folder saved while this PC was healthy. Otherwise *No snapshot*. |
| **Expected dbx hash** | The *expected* `dbx` hash on the recovery screen: 8 digits as `1a2b...9f0e`, or all 64. Needed when there is no readable TPM protector. |
| **Observed dbx hash** | The *observed* hash next to it. It is checked against the collected `dbx`, which catches typing mistakes. |
| **db hashes** | Expected, then observed, separated by a space. Usually skipped. |
| **Search limit** | Keep `50000`. Raise it, up to `250000`, if a report says the limit was reached. It must be a whole number. |
| **Historical update prefixes** | Normally *None*. Format: `fwupd-DBXUpdate-20220812.x64.bin:33` (the `fwupd-` prefix is optional). |

A prefix whose file name matches nothing in the archive, or whose entry count is out of
range, is reported in the run's warnings. So is a prefix that repeats one the solver
already has. The solver also tries the common historical prefix sizes from Winbindex by
itself.

What to enter in common cases:

- **`withPolicy` was 1 or more:** give the evidence folder and skip the hashes. The full
  digest is much stronger than 8 digits.
- **No readable TPM protector:** enter the expected and observed `dbx` hashes.
- **You have a snapshot:** give it as well. When the snapshot and the sealed digest agree
  the result is `exact`. If they disagree, the solver sets the snapshot aside with a
  warning and searches for the sealed digest and screen hashes instead.

### While it is searching

Searching for the sealed digest is the slowest kind of search. The console prints a line
like this every 200 states, so you can tell it is still working:

    Searching the sealed PCR digest: N states explored (tier T, R/s, eta Ss)...

On the test PC with the full archive it took roughly 4 to 10 ms per state. At 10 ms, the
default 50,000 states take about 8 minutes and 250,000 take about 42 minutes. The limit
applies to each pass. If signed files alone give no match, a second pass adds historical
prefixes and the count starts again, so the total can be double. A PC with more `db`
entries can take longer.

If you can get a snapshot or the screen hashes, those searches are much cheaper. With a
readable sealed digest the solver tries a snapshot first, but it uses screen hashes only
after the sealed-digest search has finished without a match.

### Read the result

Open `report.html` whatever the result is.

| Status | Meaning | Next step |
|---|---|---|
| `exact` | The snapshot bytes were rebuilt and no other evidence disagreed, or the full sealed digest was reproduced | Apply the kit |
| `partial` | The screen hash matches. With 8 digits this is a strong lead, not proof | Read the warnings before you apply |
| `hypothesis` | It matches only with an older, shorter update that you do not have | [Find that file](#finding-a-missing-update) |
| `ambiguous` | At least two states match the 8 digits | Get the sealed digest or a snapshot |
| `no_match` | Nothing matched, or the PC already equals the snapshot | Read the message and warnings, then see [Troubleshooting](#troubleshooting) |
| `incomplete` | A search limit was reached | Raise the limit, unless the message is about `db` states |
| `error` | There was nothing to match against, or the snapshot was ignored and there was nothing else | Collect again or enter screen hashes |

Only `exact` and `partial` can produce a kit. The build is still refused if there is
nothing to write or if a file's signer is not in the PC's `KEK`. Both are covered in
[Troubleshooting](#troubleshooting).

In the report, the *Date* column is the release date from the file name. It is empty for
a file with no date in its name.

The archive builder does not download KEK update files. It takes them from the Windows
`SecureBootUpdates` and `WinSxS` folders it scans, from `--from-dir` and from
`scripts\Import-UpdatePackage.ps1`. A solution that uses one lists the KEK step in the kit
and in `report.html` like any other variable.

### If you gave a snapshot

| Warning or message | What happened | What to do |
|---|---|---|
| "the snapshot's PK differs from the collected PK" | The snapshot is from another PC or another firmware state. It was not used at all | Check that you picked the right folder |
| "the snapshot has no PK export to compare" | The snapshot or the evidence has no `PK`. The snapshot was not used at all | Use the complete snapshot folder, or collect again |
| "cannot be reached from the collected" | No archived updates lead to the snapshot's bytes. The solver went on to the other evidence | [Find the missing update](#finding-a-missing-update) |
| "the prevention snapshot was set aside" | The snapshot was rebuilt but disagrees with the sealed digest or a screen hash. The result comes from the other evidence | The snapshot is probably older than the last reseal. Go by the result's own status |
| "already equal the snapshot" (`no_match`) | Nothing needs rebuilding, and there was no other evidence | `dbx` may not be the cause. Collect with a readable TPM protector, or enter the screen hashes |

There is one exception. If rebuilding the snapshot needs a historical prefix, the result
is `hypothesis` straight away, even when a warning says that it disagrees with the sealed
digest. If you see that warning, analyze again without the snapshot.

## 5. Apply the kit

This step changes the firmware's Secure Boot databases, and this tool cannot undo it. The
kit writes only Microsoft-signed updates and does not touch the TPM or the disk.

### Copy it to the USB

Choose *Copy a recovery kit to a USB drive*, paste the kit path from the finish panel,
enter the drive letter and type `WRITE`. The kit goes to `BitLockerRecoveryKit`, or a name
with the date and time added if that folder exists. Each file's hash is checked. Before
copying, `sbx kit-check` verifies the signatures and sizes of every step against the kit's
trust files; after copying, the same check runs on the USB copy. A kit that fails is not
copied and must be rebuilt from a fresh analysis. Large USB flash drives and USB SSDs that
report as fixed disks are accepted when Windows reports their bus type as USB; free space
is checked first.

| Kit file | Purpose |
|---|---|
| `01-...`, `02-...` | Signed updates, in order |
| `start-*.bin`, `target-*.bin` | Variable contents before and after |
| `expect-*.bin` | Variables that must not have changed |
| `plan.json` | Hashes and sizes for every step |
| `order.txt` | The same order for use at a BIOS screen |
| `sbx.exe`, `apply.cmd`, `verify.cmd` | The programs you run |

### Run it on the locked PC

1. Connect AC power.
2. Open the WinRE command prompt as in [step 3](#open-a-command-prompt).
3. For a check that writes nothing to firmware, run:

       D:\BitLockerRecoveryKit\sbx.exe apply --kit D:\BitLockerRecoveryKit --dry-run

4. If it prints `DRY RUN: the plan and the current firmware state match`, run:

       D:\BitLockerRecoveryKit\apply.cmd

   Before the first write, `apply` runs its checks in order: the kit's internal integrity
   (every step file against `plan.json`), Setup Mode, `kit-check` (Auth2 signatures,
   variable name and attributes 0x67 of every step), the machine binding (the PC's SMBIOS
   UUID/serial must match the kit; `--force-machine` skips only this check), that the TPM
   protector digest the kit targets is still on this PC's disks, every variable precheck
   (`PK` and unchanged variables against `expect-*.bin`, changed variables against the
   start or an intermediate state), and for a kit built from a 32-bit screen-fragment
   match (`partial`) the typed word `PARTIAL` at the prompt (`--yes-partial` for scripts).
   If any check fails it stops with nothing written.

5. Wait for `SUCCESS`. If it stops with anything else, do not reset the BIOS. Go to
   [Troubleshooting](#troubleshooting).
6. Reboot **into WinRE again** and run:

       D:\BitLockerRecoveryKit\verify.cmd

7. When it prints `VERIFIED`, remove the USB drive and start Windows.

If the restored `dbx` revokes the certificate that signed an older Windows setup USB's
boot manager, Secure Boot may refuse that USB after `apply`. This has not been seen in
testing. It does not mean the apply failed. Use the PC's own WinRE or current install
media to run `verify.cmd`, or skip it and start Windows.

`apply.cmd` can be run again after an interruption. It works out which step the firmware
is at and carries on. Its log is `apply.log` in the kit folder.

If `verify.cmd` adds that this boot used a different boot authority, the USB or a fallback
loader started the PC. When you start Windows, pick *Windows Boot Manager* in the firmware
boot menu. A BIOS reset can remove that entry, and `\EFI\Boot\bootx64.efi` can be signed
by another certificate.

`VERIFIED` means the variables are right and Secure Boot is on. If it says the Secure Boot
state could not be read, check it in firmware setup. Neither message proves that BitLocker
will unlock.

### When Windows starts

1. Save the recovery key **before anything else**, from an administrator prompt:

       manage-bde -protectors -get C:

2. Store it where the client will find it, and confirm you can read it back from there.
3. Run *Save a snapshot* on this PC.
4. Suspend BitLocker before any later BIOS work.

## 6. If the BIOS has to load the files

Some firmware rejects writes from Windows but can load update files from its own setup
screen. Use the `OPTION B` part of `order.txt`:

1. Find the Secure Boot key management screen. Look for an **append** or **update** option
   for `dbx`.
2. Load the numbered files one at a time, in the listed order. Each belongs to the variable
   named above it.
3. Save after each file.
4. Boot into WinRE and run `verify.cmd`.

**Never choose an option that replaces, sets or deletes the variable.** That throws away
the factory entries the rebuild starts from. If you cannot tell which one an option does,
do not use it.

Some BIOS screens list only certain file types or short names. If you rename the files,
keep the numbers at the front.

## Setup Mode and factory keys

`apply.cmd` refuses to run in Setup Mode (`setupMode=1`), because no platform key is
enrolled. The PC needs its **factory Secure Boot keys** loaded.

This is separate from the options in the safety rules. You want the item in the *Secure
Boot* or *key management* menu, named something like *Load factory default keys*. You do
not want anything that mentions TPM, security settings or setup defaults.

1. Collect evidence first, so that you have a record of the current state.
2. Confirm that the firmware can load factory keys before you clear anything. On some PCs
   the load option appears only after the existing Secure Boot keys are cleared.
3. Load the factory keys, turn Secure Boot on and save.
4. **Collect evidence again** and analyze the new folder. A kit works only from the state
   it was built from.

If the PC already has factory keys and Secure Boot on, leave it alone.

## Troubleshooting

| What you see | Likely cause | What to do |
|---|---|---|
| "The update archive is empty" | The archive has not been built here | Run the archive mode with internet access |
| "no Secure Boot variables could be read", `PARTIAL:` | Legacy BIOS boot, or firmware access is blocked | Boot WinRE in UEFI mode; use the WinRE prompt |
| "this must run as an administrator" | The prompt is not elevated | Use WinRE, or an administrator prompt in Windows |
| `volumes=0`, "raw disk access unavailable" | Not elevated, or no physical disk could be opened at all | Run from the WinRE prompt (the SYSTEM prompt has raw disk access) |
| `volumes=0` with no note | WinRE cannot see the disk, or it is not BitLocker | Run `list disk` in diskpart; the setup USB may need a storage driver (Intel RST/VMD) |
| `tpmProtectors=0` | The drive has no TPM protector | This method cannot help |
| "THE TPM DOES NOT RECOGNISE THIS PROTECTOR" | The advisory load check failed: TPM cleared or reset, or another board | Find the 48-digit recovery key. The check is untested on physical TPMs, so a kit is still built |
| "PCR 7 events outside this solver's model" | The firmware measured something the model lacks; the reason is in brackets | A sealed-digest result is not reliable on this PC |
| "the collected PC has no dbx" | The firmware holds no `dbx`, or an empty one | Nothing to do; the search starts from a zero-length `dbx` |
| `withPolicy=0` | The protector could not be parsed | Check `error` in `bitlocker.json`; use the screen hashes |
| "only PCR 7 and PCR 7+11 are supported" | The key is sealed to other PCRs | This tool cannot solve it |
| "observed dbx hash ... does not match" | A typing mistake, swapped hashes, or `dbx` changed since the screen was photographed | Check the digits and which is expected; collect again if needed |
| "Secure Boot is OFF in the collected evidence" | Secure Boot was off when you collected. A key sealed with it on cannot match | Turn Secure Boot on without changing the keys, then collect again |
| "the SecureBoot variable could not be read" | The solver had to guess the Secure Boot state | Do not rely on the sealed-digest result. Collect again from the WinRE prompt |
| "No target evidence" (`error`) | No snapshot, hashes or readable protector | Collect again or enter the screen hashes |
| `incomplete`, or "state limit" in a warning | The search stopped early | Raise the limit to 100000, then 250000 |
| "more than 256 reachable db states" | The archive holds too many `db` updates that apply to this PC | Raising the limit does not help. Enter the screen hashes, or use a separate archive with fewer `db` files |
| "the archive has no KEK update files" | You entered an expected `KEK` hash that the collected `KEK` does not match | Add signed KEK update files to the archive |
| "skipped dbx update ... signed by ..." | That update's signer is not in this PC's `KEK`, so firmware would reject it | Normal if the result is `exact`. After `no_match`, see [signers and the KEK](#when-the-signer-is-not-in-the-kek) |
| Kit refused, "is not in this PC's KEK database" | The same problem, found while building the kit | See [signers and the KEK](#when-the-signer-is-not-in-the-kek) |
| Kit refused, "already equal the target state" | The match has no updates to apply | `dbx` is not the cause. Compare `KEK`, `db` and `PK` with the evidence |
| "bytes do not match the pinned SHA-256" | A `fwupd-...` file in the archive is damaged or was replaced. It is ignored | Run the archive mode again with internet access |
| "evidence folder is damaged or incomplete" | An `export\` file is missing, truncated or altered compared with `collect.json` | Copy the evidence folder from the USB again |
| "bitlocker.json could not be parsed" warning | The BitLocker metadata file is damaged; the sealed digest is unavailable | Use the screen hashes (the `needs-hashes` dialogs appear), or collect again |
| "signature not checkable" warning | A step uses a SHA-1/MD5 digest, a fake test signature, or the KEK could not be read | The structure is checked and firmware still verifies the signature. Investigate before writing |
| "kit-check refused this kit" / "kit-check FAILED" | A step is signed for another variable, broken, or signed for attributes other than 0x67 | Rebuild the kit from a fresh analysis. Do not copy or apply it |
| "this kit was built for another PC" | The PC's SMBIOS UUID/serial differs from `plan.json` | Use the kit built for this PC. `--force-machine` skips only this check |
| "TPM protector ... is no longer on this PC's disks" | The protector was re-sealed or replaced, so the sealed digest is gone. This check does not detect a TPM clear; see the `tpmLoad` result | Stop; this route no longer applies. Use the 48-digit recovery key |
| "PARTIAL" prompt at apply | A kit from a 32-bit screen-fragment match | Type `PARTIAL` only if you accept that a 32-bit match is a lead, not proof; otherwise stop and obtain the sealed digest or a snapshot |
| `no_match` without a limit warning | An update is missing, Secure Boot was off, or something else changed | Check `secureBoot=on`, then [find missing updates](#finding-a-missing-update) |
| `hypothesis` | The PC installed an older, shorter file | [Find that file](#finding-a-missing-update) |
| "firmware is in Setup Mode" | No platform key | See [Setup Mode](#setup-mode-and-factory-keys) |
| Exit code 2, "not the state this kit starts from" or "does not match the evidence" | Firmware changed since collection, or this is the wrong PC. Nothing was written in this run | Collect and analyze again |
| Exit code 3, "firmware rejected" | The firmware refused the write | Note the NTSTATUS code; try [the BIOS screen](#6-if-the-bios-has-to-load-the-files) |
| Exit code 3, "not what the simulation predicts" | This firmware appends differently from the model | **Stop.** Collect again; do not write more files |
| Exit code 3, "could not read ... back" | The file was written but could not be checked | **Stop.** Collect again; do not write more files |
| "TARGET MATCHED but Secure Boot is off" | Secure Boot is disabled | Turn it on and run `verify.cmd` again |
| BitLocker still asks after `VERIFIED` | See below | See below |
| "the copy to ... failed" (snapshot) | The USB drive or share is missing, full, read-only, or a copied file did not match its SHA-256 | The snapshot on this PC is saved. Fix the drive, run *Save a snapshot* again with another folder, or copy the `snapshot` folder by hand |
| You need a report from an earlier run | Run folders are named `<PC>-<date>-<time>-<id>` and are easy to mix up | **More: Show recent runs** lists the last 20 runs with date, mode and result; type the run number and the finish panel shows its `report.html` (or `result.json`) |
| "No earlier run was found" (Show recent runs) | No run folder exists yet in `C:\ProgramData\BitLockerBootRecovery\runs` | Run a mode first |

### BitLocker still asks for the key

First check that Secure Boot is on and that Windows is booting from its own disk with the
USB drive removed.

Then check the boot path. In VM testing, with every variable correct, booting
`\EFI\Boot\bootx64.efi` instead of the NVRAM *Windows Boot Manager* entry
(`\EFI\Microsoft\Boot\bootmgfw.efi`) gave a different authority event and a different
PCR 7. A BIOS reset can remove that boot entry. Pick *Windows Boot Manager* in the
firmware boot menu. `order.txt` in the kit has a line `Boot authority db entries used in
the prediction`; compare it with what the PC is booting.

Then look at the evidence behind the kit:

- **`partial` from 8 screen digits:** the match may have been a coincidence. Collect again
  and try for the sealed digest.
- **`exact` from a snapshot alone:** if the evidence had no readable sealed digest, nothing
  checked the snapshot. The TPM may have been resealed after it was taken. Get the sealed
  digest or the screen hashes and analyze again without the snapshot.
- **`exact` from the sealed digest:** PCR 7 should be right if the same boot files are used.
  Consider a changed boot loader or a non-zero PCR 11.

Collect new evidence before you try anything else. The databases are no longer at the
factory state, so the old folder and kit no longer describe the PC. Appended entries stay
until the factory keys are loaded again.

## Finding a missing update

Some `dbx` versions shipped only inside Windows updates, and some were later replaced by a
longer file. For a `hypothesis`, the report names what you need. "33-entry prefix of
fwupd-DBXUpdate-20220812.x64.bin" means the original, shorter signed file with 33 entries.

Places to look:

1. **Another PC at the same patch level.** Copy `dbxupdate.bin` from
   `C:\Windows\System32\SecureBootUpdates`. PCs that have not been updated for a long time,
   old images and backups are the best sources. This is worth trying first.
2. **Windows update packages.** [Winbindex](https://winbindex.m417z.com/) shows which KB
   carried each version of `dbxupdate.bin`. This tool cannot unpack them;
   [sb-reconcile](https://github.com/anjulahettige/sb-reconcile) and
   [bitlocker-dbx-rollback](https://github.com/jpsanders/bitlocker-dbx-rollback) can handle
   some.
3. **[microsoft/secureboot_objects](https://github.com/microsoft/secureboot_objects)** and
   its history.
4. **The PC maker's** BIOS or Secure Boot update packages.

Put the files in one folder. The tool files each one under the variable its signature
names. The file name is used only when the signature does not settle it, so keep `dbx`,
`db` or `kek` in the name. If you know the release date, add it as `YYYYMMDD` so the search
tries the file in the right order. Then run this from the tool's folder:

    bin\sbx.exe archive refresh --out archive --from-dir C:\Cases\extra-updates

Check that the file appears in `archive\manifest.json`, then analyze again. The window has
no field for an extra folder.

The refresh checks each file's Auth2 signature and skips a file that does not verify. A
signature it cannot check is kept with a warning. Whether the signer chains to the PC's
`KEK` (or `PK`, for a `KEK` update) is checked against the evidence later. Add only update
files from a source you trust.

### When the signer is not in the KEK

Firmware accepts a `db` or `dbx` update only if its signer chains to a certificate in the
PC's `KEK`. Microsoft uses two:

- `Microsoft Corporation KEK CA 2011` signed most of the older files.
- `Microsoft Corporation KEK 2K CA 2023` signed some newer ones, including
  `DBXUpdate-20260707`.

A PC whose factory keys have only the 2011 certificate cannot take 2023-signed files. The
solver leaves those files out and lists each one in a "skipped" warning. The `anchor`
value in `archive\manifest.json` shows who signed each file. If it is missing there, run
the archive mode again.

If you need one of the skipped updates:

1. **Look for the same update signed by the other certificate.** Microsoft published some
   updates both ways. Add the file with `--from-dir` as above. The archive keeps both
   copies and the solver picks the one this PC can use.
2. **If the PC had the 2023 certificate before the reset, put it back.** That takes a
   `KEK` update signed for that PC's platform key, usually from the PC maker or
   Microsoft. Add it with `--from-dir` and analyze again. A solution can hold the `KEK`
   update and the `db` or `dbx` updates it makes acceptable. The kit applies `KEK` first.

**Do not add a KEK certificate the PC did not have before.** `KEK` is part of PCR 7, so an
extra certificate stops the TPM from matching. Only loading the factory keys removes it.
A snapshot's `export\KEK` shows what the PC had.

## Reference

### Where files are kept

| What | Where |
|---|---|
| Run folders | `C:\ProgramData\BitLockerBootRecovery\runs\<PC>-<date>-<time>-<id>` |
| Report | `report.html` in the run folder |
| Solver output | `case\solve.json` in the run folder |
| Kit | `kit\` in the run folder |
| Snapshot | `snapshot\` in the run folder |
| Update archive | `archive\` in the tool folder, listed in `manifest.json` |
| Engine, scripts, documents | `bin\`, `scripts\` and `docs\` in the tool folder |

Run folders are not deleted automatically. On a client's PC, remove the snapshot run folder
after you have copied it somewhere safe.

### Commands

Run these from the tool's folder. `bin\sbx.exe help` prints the full list.

    sbx version
    sbx vars      --out DIR
    sbx bitlocker [--out FILE]
    sbx collect   [--out DIR]
    sbx snapshot  [--out DIR]
    sbx archive refresh --out DIR [--windows-dir DIR|-] [--windows-image DIR]
                        [--from-dir DIR] [--offline]
    sbx solve     --evidence DIR --archive DIR --out DIR [--reference DIR]
                  [--expected-dbx X] [--observed-dbx X]
                  [--expected-db X]  [--observed-db X]
                  [--expected-kek X] [--observed-kek X]
                  [--max-states N] [--max-authorities N]
                  [--hypothesis FILE:ENTRIES] [--no-auto-hypotheses]
                  [--max-seconds N] [--no-tiers]
    sbx kit       --solve FILE --evidence DIR --archive DIR --out DIR [--match N]
    sbx apply     --kit DIR [--dry-run] [--force-machine] [--yes-partial]
    sbx verify    --kit DIR
    sbx kit-check --kit DIR [--trust-from EVIDENCE_OR_SNAPSHOT_DIR]

| Command | Writes to |
|---|---|
| `apply` | **Firmware**, plus `apply.log` in the kit. With `--dry-run`, only the log |
| `vars`, `collect`, `snapshot`, `archive`, `solve`, `kit` | Their output folder |
| `bitlocker` | The `--out` file, if given |
| `verify` | `verify.log` in the kit |
| `version` | Nothing |

`sbx snapshot` does not save recovery keys or restrict the folder. The window's snapshot
mode does both, so use that (and it can copy the snapshot to a USB drive or share with
hash verification).

The archive refresh takes `archive\.lock` so two refreshes cannot run at once (a lock
older than 30 minutes is treated as stale). `--from-dir` is searched recursively and each
file is filed under the variable its signature names; a Windows folder or mounted image
root given there (or with `--windows-image`) is also scanned in `System32\SecureBootUpdates`
and the WinSxS firmware-update components. `scripts\Import-UpdatePackage.ps1 -OutDir <run>
-Package <file.msu|.cab>` expands a downloaded update package with the built-in
`expand.exe` and feeds the files to the archive refresh. PA30 delta files are skipped.

### Exit codes

| Command | 0 | 1 | 2 | 3 | 4 |
|---|---|---|---|---|---|
| `vars`, `collect`, `snapshot` | Done | Usage or file error | Could not collect | | |
| `archive refresh` | At least one file in the archive | Error | Archive is empty | | |
| `solve` | `exact`, `partial` or `hypothesis` | Usage error, malformed `--hypothesis`, or cannot write the output | | `incomplete`, no target evidence, unreadable evidence or archive, malformed hash, or observed hash that does not match | `no_match` or `ambiguous` |
| `kit` | Built | Usage error | Could not build | | |
| `apply` | Success | Kit or file error | Not elevated, Setup Mode, or state does not match; nothing written | Write rejected, read-back failed, or unexpected result | |
| `verify` | Verified | Kit or file error | Not at target, or Secure Boot off | | |

`solve` returns 0 for `hypothesis` even though no kit can be built, so scripts should read
`status` in `solve.json`.

The Analyze script (`Invoke-RecoveryAnalysis.ps1`) has its own codes:

| Code | Meaning |
|---|---|
| 0 | Kit built |
| 1 | Bad input, or a file or program error |
| 2 | A lead but no kit: `hypothesis`, `ambiguous`, or a match whose kit was refused |
| 3 | The analysis could not start, the evidence is inconsistent, or there is no target evidence |
| 4 | `no_match` or `incomplete` |

`--no-auto-hypotheses` turns off the automatic prefixes. Any you name with `--hypothesis`
are still tried.

### Rebuild sbx.exe

Use Go 1.26.12 and the exact commands in [CONTRIBUTING.md](../CONTRIBUTING.md#rebuild-binsbxexe).
CI fails if the committed binary differs from a fresh build.

Prepare the recovery USB again afterwards, because it has its own copy.

### Run the tests

From the tool's folder:

    powershell -NoProfile -ExecutionPolicy Bypass -File tests\gui\Test-Gui.ps1

From `src\sbx`:

    go test ./...

Neither one writes to firmware or needs a locked PC.
