# Validation

The tool has run in VMware Workstation VMs only, never on physical hardware. The largest
open risk in this project is that real firmware behaves differently. This document is the
plan for finding out whether it does.

Run the whole checklist in a VM first. A wrong kit there costs a file copy. Then repeat it
on real PCs.

**Status: full VM checklist H1-H7 passed across 3 VMware VMs ([2026-12-22-vmware-workstation](validation/2026-12-22-vmware-workstation/notes.md)); real physical hardware not run yet.**
The initial VMware Workstation 17.6.2 run passed Loop 1 (`db`), H1-H6, and H4a-H4d while
uncovering VMware's in-place SHA-256 `dbx` ESL coalescing (`24,840 B` vs EDK2 `24,896 B`).
After adding `appendMode: "coalesce"` and full diagnostic logging (`collect.log`,
`solve.log`, `apply.log`, `verify.log`), all H1-H7 checks passed across the 3 VMs
(3-step `db`+2x`dbx` recovery, H7 hard power-cut mid-apply resume, `partial` typed-word
gate, pure `dbx`-only recovery on a second VM, and cross-VM refusals).

All three VMs run the same VMware UEFI firmware build, so this is one firmware
implementation tested three times, not three vendors. VM 2 only shows the host's SMBIOS
strings. Every live multi-step `dbx` write so far used the `coalesce` append mode. The
EDK2 trailing-list `dbx` append has not been written on live firmware yet; only a single
`db` append matched that layout live, plus the read-only OptiPlex 3070 rebuild. The
QEMU/OVMF/swtpm rig recommended below has not been run.

Contents:
[Requirements](#what-each-step-needs) |
[VM rig](#vm-rig) |
[Test loop](#the-test-loop) |
[Evidence](#saving-evidence) |
[Checklist](#checklist) |
[Real hardware](#real-hardware) |
[README rule](#when-the-readme-may-change)

## What each step needs

Some steps use features added in 0.2.0 from the [improvement plan](Improvement%20plan.md).
Check `bin\sbx.exe help` before you start. If a feature is missing, record the step as
"not run", never as a pass.

| Step | Needs |
|---|---|
| H1, H3, H5 (variables), H6, H7 | 0.2.0 |
| H2, H5 (PCR 7 reading) | Boot log and PCR read in `collect` and `verify` (W6) |
| H4a, H4c | `sbx kit-check` (W4) |
| H4b | Machine check in `apply` (W3) |
| H4d | A throwaway program or test build that writes without the checks; none is in the repository |

## VM rig

The rig needs UEFI firmware with Secure Boot and Microsoft keys, a TPM 2.0 that keeps its
state, and a variable store that can be put back on its own. Copying an old variable store
over the current one is the "BIOS reset".

### Choosing a hypervisor

| Option | Use it? |
|---|---|
| QEMU/KVM on Linux with OVMF and swtpm | **Recommended.** Disk, variable store and TPM state are separate files |
| Hyper-V generation 2 VM | Only if its Secure Boot variables can be reset without losing the vTPM. Confirm first |

### Confirm first

Settle these before you build anything on them, and write the answers in the run's
`notes.md`.

1. **Does your distribution package OVMF with Microsoft keys enrolled?** Debian and Ubuntu
   ship `OVMF_CODE_4M.ms.fd` with `OVMF_VARS_4M.ms.fd` in the `ovmf` package. File names
   differ elsewhere: look in `/usr/share/OVMF` and `/usr/share/edk2`. Otherwise, enroll
   the keys yourself with `virt-fw-vars` from the virt-firmware project.
2. **Does swtpm work with your hypervisor and keep its state?** The guest must show a TPM
   2.0 in `tpm.msc`, and BitLocker must still unlock after a full power-off.
3. **What do the firmware's `KEK` and `dbx` contain?** Run
   `virt-fw-vars --input OVMF_VARS.fd --print --verbose`. If `dbx` already holds the newest
   updates, there is nothing to rebuild and the test is worthless. Use an older `dbx` (see
   below).
4. **Hyper-V only: can the variables be reset alone?** Lock a throwaway VM, reset the
   variables and check that the recovery key unlocks it. Then undo the reset and check
   that it unlocks by itself again. If the second part fails, the vTPM did not survive.

### Build the VM

Paths and names below are examples for Debian or Ubuntu with libvirt.

    sudo apt install qemu-system-x86 libvirt-daemon-system virt-manager ovmf swtpm swtpm-tools python3-virt-firmware

The relevant parts of the domain XML:

    <os>
      <type arch='x86_64' machine='q35'>hvm</type>
      <loader readonly='yes' secure='yes' type='pflash'>/usr/share/OVMF/OVMF_CODE_4M.ms.fd</loader>
      <nvram>/srv/bbr-vm/live/OVMF_VARS.fd</nvram>
    </os>
    <features>
      <acpi/>
      <smm state='on'/>
    </features>
    <devices>
      <tpm model='tpm-crb'>
        <backend type='emulator' version='2.0' persistent_state='yes'/>
      </tpm>
      <disk type='file' device='disk'>
        <driver name='qemu' type='raw' cache='writethrough'/>
        <source file='/srv/bbr-vm/live/usb.img'/>
        <target dev='sda' bus='usb' removable='on'/>
      </disk>
    </devices>

`removable='on'` makes Windows report a removable drive, which the tool accepts. Format
`usb.img` as FAT32 inside Windows. The file layout is in
[tests/vm/README.md](../tests/vm/README.md).

### Prepare a factory state with an older dbx

If the packaged `dbx` is too new, or you need a `KEK` with only the 2011 certificate, make
a variable store of your own. Start from a store with no keys enrolled:

    virt-fw-vars --input OVMF_VARS_4M.fd --output factory-2011.fd \
        --enroll-redhat --microsoft-kek 2011 \
        --set-dbx DBXUpdate-20160809.x64.bin --secure-boot
    virt-fw-vars --input factory-2011.fd --print --verbose

The options vary between virt-firmware versions, so check `virt-fw-vars --help`. Trust the
`--print` output rather than the command: it must show one Microsoft KEK certificate, the
2011 one, and the `dbx` you chose. The main loop can use any `KEK`. H4c needs the 2011-only
one.

### Prepare the guest

1. Install Windows 11 Pro with the VM's network **disconnected**, so that Windows does not
   update the variables yet. Attach the Windows ISO; it is also the way into WinRE later.
2. Check that Secure Boot is on, and that BitLocker is off:

       powershell -Command Confirm-SecureBootUEFI
       manage-bde -status C:

   If Windows has already encrypted the drive, run `manage-bde -off C:` and wait until it
   finishes.
3. Shut down with `shutdown /s /t 0`. Save the disk, variables and TPM as the set `clean`.
   Copy its variable store to `factory/`.
4. Start the guest, connect the network and let Windows Update install Secure Boot
   updates. In the System log, source TPM-WMI, event 1034 means `dbx` was updated and 1036
   means `db` was. Compare the variable store with `factory/` using `virt-fw-vars --print`:
   `dbx` must have grown. Several updates make a better test than one, and H7 needs a kit
   with at least two steps.
5. Turn on BitLocker with the TPM alone, plus a recovery key:

       manage-bde -protectors -add C: -tpm
       manage-bde -protectors -add C: -recoverypassword
       manage-bde -on C:
       manage-bde -protectors -get C:

   Write the recovery key down outside the VM, under `keys/`. Under the TPM protector, the
   PCR validation profile must be `7, 11` (or `7`). If it is anything else, stop: the tool
   does not support it.
6. When encryption has finished, restart twice. Windows must start without asking for the
   key.
7. In the guest, run *Save a snapshot (healthy PC)*. Keep the folder with the keys.
8. Shut down. Save disk, variables and TPM as the set `history`.

Turn off automatic updates in the guest, or keep the network disconnected from here on. A
later update would change the state that you are trying to rebuild.

## The test loop

1. **Start again** from the `history` set.
2. **Reset the BIOS:** with the VM off, copy `factory/OVMF_VARS.fd` over the live variable
   store. Do not touch the disk or the TPM state.
3. **Lock:** start the VM. It must ask for the recovery key. Photograph the screen. If
   Windows starts normally, the reset did not change PCR 7 and the loop is not valid.
4. **Collect** (H1) from WinRE: boot the Windows ISO, then press Shift+F10.
5. **Analyze** on a bench PC and copy the kit to the USB image.
6. **Apply, verify, unlock** (H3, H5, H6).
7. Go back to 1 for the next variation.

Run the loop at least twice, because the two runs test different code:

- **Without the snapshot**, so that the sealed PCR digest is the only evidence. This is
  what a technician normally has.
- **With the snapshot.**

Also prove that the rig itself works: after step 3, put the variable store from `history`
back. Windows must start without the key. If it does not, the rig is at fault, not the
tool.

If Analyze says `hypothesis` or `no_match`, the archive probably lacks a file that Windows
Update installed. Copy `C:\Windows\System32\SecureBootUpdates` from the guest and add it
with `sbx archive refresh --out archive --from-dir DIR`.

## Saving evidence

Save each run in its own folder, one per machine and day:

    docs\validation\<date>-<model>\        for example docs\validation\2027-01-15-qemu-ovmf\

Every folder needs a `notes.md` with:

- the PC model, BIOS version and TPM firmware, or the hypervisor, OVMF and swtpm versions;
- the Windows build, and the tool version with the SHA-256 of `sbx.exe`;
- how the variables were reset;
- pass, fail or "not run" for each step, with the reason;
- anything you did that this document does not say.

Keep failed runs. Do not replace them with a later pass.

### Redact before you copy anything here

**No recovery key may enter this folder.** Keys appear in:

- the output of `manage-bde -protectors -get`, which H6 saves;
- the snapshot files `recovery-keys.txt` and `bitlocker-protectors.txt`. Never copy a
  snapshot folder here;
- photographs of a screen where the key was typed or shown.

Replace each key with `REDACTED-RECOVERY-KEY`. Then search the text files:

    Get-ChildItem docs\validation -Recurse -File | Select-String -Pattern '\d{6}(-\d{6}){7}'

It must print nothing. The search cannot read photographs, so look at each one.

On a real PC, also replace the serial number, system UUID, computer name and user names
in `collect.json`, `bitlocker.json`, logs and photos. Note in `notes.md` which fields you
changed. Leave the hashes, sizes and PCR values alone: they are the evidence. Keep the
originals somewhere private.

`.gitignore` skips `*.log`, so `apply.log` and the boot log need
`git add -f docs/validation/<folder>`.

## Checklist

In the commands, `D:` is the USB drive in WinRE. Its letter may differ; use `list volume`
in `diskpart`. Commands that start with `bin\` run on the bench PC from the tool's folder.
To record an exit code, run `echo %errorlevel%` straight after an `sbx.exe` command. The
`.cmd` files end with a pause and may not pass the code on.

| Step | Files to save |
|---|---|
| H1 | `h1-collect.json`, `h1-bitlocker.json`, `h1-console.jpg` |
| H2 | `h2-current.log`, `h2-result.txt` |
| Analyze | `solve.json`, `plan.json`, `report.html` |
| H3 | `h3-dry-run.txt`, `h3-apply.log` |
| H4 | `h4a.txt`, `h4b.txt`, `h4c.txt`, `h4d.txt` |
| H5 | `h5-verify.txt` |
| H6 | `h6-start.jpg`, `h6-protectors.txt` (redacted) |
| H7 | `h7-apply.log`, `h7-console.jpg` |

### H1: collect in WinRE

    D:\BitLockerBootRecovery\collect.cmd

Pass when all of these are true:

- `PK`, `KEK`, `db` and `dbx` were all read, with a size and a SHA-256 in `collect.json`;
- `secureBootEnabled` is `true` and `setupModeValue` is `0`;
- `bitlocker.json` has at least one TPM protector whose policy has `policyShapeOk: true`,
  and its PCR list is 7, or 7 and 11;
- in the VM, the collected `dbx` equals the factory `dbx`, byte for byte.

### H2: PCR 7 model check

`collect` writes `boot\current.log` and records the model result. Save the part of
`collect.json` that has the model result and the PCR 7 value as `h2-result.txt`.

Pass when replaying `current.log` gives the same PCR 7 as the TPM reports. If TBS does not
answer in WinRE, record a failure of the reading, not of the model, and note the error.

### Analyze

Not a numbered step, but nothing after it works without it. Use the window, or:

    bin\sbx.exe solve --evidence EVIDENCE --archive archive --out CASE
    bin\sbx.exe kit --solve CASE\solve.json --evidence EVIDENCE --archive archive --out KIT

Continue only with status `exact`. In the VM, compare the kit's `target-*.bin` with the
variables in the snapshot's `export\` folder. They must be identical, even in the run where
the snapshot was not given to the solver. If they differ, you have found a wrong `exact`:
stop, keep everything and report it as [SECURITY.md](../SECURITY.md) describes.

### H3: dry run, then apply

    D:\BitLockerRecoveryKit\sbx.exe apply --kit D:\BitLockerRecoveryKit --dry-run > D:\h3-dry-run.txt
    D:\BitLockerRecoveryKit\apply.cmd

Pass when:

- the dry run prints `DRY RUN: the plan and the current firmware state match` and exits 0;
- `apply.log` has an `accepted` line for every step in `plan.json`;
- the run ends with `SUCCESS`, which means every write was read back and was equal.

Copy `apply.log` from the kit folder. If a write is rejected, save the NTSTATUS code. If
the bytes read back differ from the prediction, stop: this firmware appends differently
from the model, and that is the most important result the rig can give.

### H4: negative tests

Each one must be refused **before any write**. Run `collect` again after H4b and H4d and
compare the SHA-256 of `KEK`, `db` and `dbx` with the values from before.

**H4a: a swapped step.** Copy a kit with at least two steps for one variable. Swap the
contents of the first two step files and keep their names. Then:

    bin\sbx.exe kit-check --kit SWAPPED

Pass: exit code 2, and the message names the file.

**H4b: a kit for another machine.** Clone the locked VM, including its disk, variable
store and TPM state, and give the clone a new `<uuid>` in the domain XML. Its variables
match the kit exactly, so only the machine check can tell the two apart. In the clone's
WinRE:

    D:\BitLockerRecoveryKit\sbx.exe apply --kit D:\BitLockerRecoveryKit --dry-run

Pass: exit code 2 and "this kit was built for another PC". Do not use a real `apply` for
this. Version 0.1.0 had no machine check and would have written.

**H4c: a 2023-signed step on a 2011-only KEK.** Use evidence from a VM built on
`factory-2011.fd`, and a kit from another VM that has at least one 2023-signed step.

    bin\sbx.exe kit-check --kit KIT-2023 --trust-from EVIDENCE-2011
    bin\sbx.exe solve --evidence EVIDENCE-2011 --archive archive --out CASE-2011

Pass: `kit-check` exits 2 and names the step. `solve` lists the 2023-signed updates as
skipped, and no match in `solve.json` uses one.

**H4d: what the firmware says to a bad signature.** VM only, never on a real PC. This
settles defect 7 in the improvement plan, where the error text may be wrong. Take a copy
of a kit, flip one byte inside the signature of its first step and apply it with a test
build of `sbx.exe` that skips the checks, or with a small program that writes the file
directly (the 2026-12-22 run did the latter). Keep it out of `bin\` and delete it
afterwards.

Pass: the firmware refuses the write, the variables are unchanged and `h4d.txt` holds the
exact NTSTATUS value. If the firmware accepts the write, Secure Boot is not enforced in
the rig, and none of its results count.

### H5: reboot, then verify

Reboot into WinRE, not into Windows.

    D:\BitLockerRecoveryKit\sbx.exe verify --kit D:\BitLockerRecoveryKit > D:\h5-verify.txt

Pass when it prints `VERIFIED`, says that Secure Boot is on and exits 0. With the W6
feature, PCR 7 must also equal `computedPcr7` in `plan.json`. A difference there is not
automatically a failure: booting from other media can change PCR 7. Record both values
and let H6 decide.

### H6: Windows starts without the recovery key

Detach the USB image and the ISO, then start the VM. In Windows, from an administrator
prompt:

    manage-bde -protectors -get C: > C:\h6-protectors.txt

Pass when Windows reached the sign-in screen without asking for the recovery key.
**Redact `h6-protectors.txt` before you copy it.** Restart once more and check that it
still does not ask.

If it asks for the key, H6 has failed even if H5 passed. Do not type the key yet: that
can let Windows reseal the TPM protector and destroy the evidence. Collect again from
WinRE first.

### H7: interrupted apply

Do this in a separate loop, with a kit of at least two steps. Start again from `history`,
reset the variables, and run `apply.cmd` in WinRE. When the first `accepted` line appears,
cut the power from the host:

    virsh destroy bbr-vm

The gap between steps is short, so this may take several tries, each from the start of the
loop. After the cut, compare the variable store with the kit's stages. It must be past the
first step and short of the target, or the try does not count. Then boot WinRE and run
`apply.cmd` again.

Pass when the second run starts at the first missing step, repeats none that were
accepted, ends with `SUCCESS`, and H5 and H6 then pass. If the last lines of `apply.log`
were lost in the power cut, use a photo of the console.

This tests a cut *between* writes. A cut during a write depends on the firmware and is not
covered.

## Real hardware

Start only when H1 to H7 have passed in the VM, with the evidence saved. "Not run" is not a
pass.

Test three business models: **one Dell, one HP and one Lenovo.** Use PCs that you own or
that are set aside for testing, never a client's locked PC.

Before you touch the BIOS on each one:

1. **Have the recovery key in hand.** Save it off the PC, read it back, and check that its
   ID matches the output of `manage-bde -protectors -get C:`.
2. Back up any data that matters.
3. Check that the TPM protector uses PCR 7, or PCRs 7 and 11.
4. Save a snapshot with the tool and copy it off the PC.
5. Write down the model, BIOS version, TPM firmware and the current Secure Boot settings.
6. Find the menu item that restores the factory Secure Boot keys. It must not clear the
   TPM or reset security settings. If you cannot tell, use another PC.

Then restore the factory keys, confirm that BitLocker asks for the key, and run the
checklist with these differences:

| Step | On real hardware |
|---|---|
| H1 to H3, H5, H6 | As in the VM |
| H4a, H4c | Not needed; they test the tool, not the PC |
| H4b | Only with two PCs of one model, and only with `--dry-run` |
| H4d | **Never** |
| H7 | Optional. Only after H6 has passed once on that PC, and only on a PC you can afford to lose |

Appended entries stay in firmware until the factory keys are loaded again, so a second
loop on the same PC starts with another reset. Stop at the first result that does not
match this document. Use the recovery key, save the evidence and open a validation report.

## When the README may change

"Testing status" in the README changes **only from evidence saved under
`docs\validation\`**.

- Each new claim names the machine, the date and the evidence folder.
- A VM result is reported as a VM result. It does not count as real hardware.
- One PC that works is one PC, not "Dell is supported".
- Failures are listed next to the passes.
- "No PC has been unlocked with this tool yet" goes only when H6 has passed on a real PC.
