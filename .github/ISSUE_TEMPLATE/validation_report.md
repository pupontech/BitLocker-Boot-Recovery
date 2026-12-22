---
name: Validation report
about: Results of the hardware checklist (H1 to H7) on a VM or a real PC
title: 'Validation: <model>, BIOS <version>'
labels: validation
assignees: ''
---

<!--
Follow docs/Validation.md. A failed or partly finished run is useful too.
NEVER attach a recovery key. Redact the files as that document describes.
-->

## Machine

- VM or real PC:
- Maker and model (VM: hypervisor, OVMF package and version, swtpm version):
- BIOS version and date:
- TPM maker and firmware version:
- Windows edition and build:
- PCR validation profile from `manage-bde -protectors -get C:`:
- KEK certificates in the firmware (2011, 2023, both):
- Tool version and SHA-256 of `sbx.exe`:
- How the Secure Boot variables were reset:

## Results

Use pass, fail or not run. Say why for anything not run.

| Step | Result | Evidence file | Notes |
|---|---|---|---|
| H1 collect in WinRE | | | |
| H2 PCR 7 model check | | | |
| H3 dry run, then apply | | | |
| H4a swapped step refused | | | |
| H4b kit for another machine refused | | | |
| H4c 2023-signed step on a 2011-only KEK refused | | | |
| H4d bad signature NTSTATUS (VM only) | | | |
| H5 reboot, then verify | | | |
| H6 Windows starts without the recovery key | | | |
| H7 interrupted apply resumes | | | |

- Analyze status and evidence type:
- Number of `dbx` and `db` steps in the kit:
- NTSTATUS values seen:

## What went differently from docs/Validation.md

## Before you submit

- [ ] I searched the evidence for recovery keys and found none
- [ ] I replaced serial numbers, UUIDs and names on a real PC
- [ ] Failed steps are listed as failed
