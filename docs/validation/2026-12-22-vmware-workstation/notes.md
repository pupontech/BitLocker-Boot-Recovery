# Validation run: 2026-12-22 (VMware Workstation 17.6.2)

## Environment

- **Hypervisor**: VMware Workstation 17.6.2 build-24409262 (Windows host, unencrypted disk with VMware Fast Encryption for vTPM)
- **Virtual firmware**: VMware UEFI (`VMW201.00V.24006586.B64.2406042154`, EFI 2.7 x64, Secure Boot enabled)
- **Virtual TPM**: VMware TPM 2.0 emulator (`TPM2EMU`, `SpecVersion 116`, persistent state)
- **Guest OS**: Windows 11 Pro x64, version 26H2 / build `26100.9457` (offline install from `en-us_windows_11_consumer_editions_version_26h2_x64_dvd_af326c9d.iso`)
- **Tool**: BitLocker Boot Recovery `0.2.0` (`bin\sbx.exe`, SHA-256 `B2D7B48565E2B966A882B049E11A39919AC223CB00F2C53488BACCA4AD80DD56`)
- **Archive**: Refreshed via `bin\sbx.exe archive refresh --out archive` (`16 dbx`, `4 db`, `0 kek` updates, 218,059 bytes total; `fwupd-DBXUpdate-20200729.x64.bin` skipped as expected)

## Rig checks (Confirm first)

1. **Firmware keys**: VMware Workstation 17.6.2 UEFI ROM ships with Secure Boot enabled, `SetupMode = 0`, `PK` (45 B), `KEK` (3,066 B containing both `Microsoft Corporation KEK 2K CA 2023` and `Microsoft Corporation KEK CA 2011`), `db` (8,151 B, 6 X.509 entries), and factory `dbx` (13,608 B).
2. **vTPM persistence**: Confirmed `TpmPresent = True`, `TpmReady = True`, BitLocker TPM protector bound to PCRs `7, 11`, and automatic unlock across full power-off and reboot cycles.
3. **Variable reset method**: Shut down VM cleanly and replaced `live\bbr-vm.nvram` with `factory\bbr-vm.nvram` saved before the `db` update (`db` 8,151 B vs `history` 9,654 B; `dbx` 17,448 B in both) while leaving the encrypted disk untouched. Booting triggered BitLocker recovery with `"Secure Boot policy has unexpectedly changed"` and diagnostic `7_3_80000001_80000001_db_db_7_7_4566...6cd8_4058...01e1_1`.
4. **Deviations from `docs/Validation.md`**:
   - Used VMware Workstation 17.6.2 (with local VNC automation and a FAT32 transfer disk `usb.vmdk` + ISO media) instead of QEMU/OVMF/`swtpm` on Linux.
   - Windows 11 automatically applied its built-in `dbx` update (`13,608 -> 17,448 B`, `TPM-WMI` Event 1034) right before the `clean` shutdown, so `factory\bbr-vm.nvram` already held `dbx = 17,448 B` and `db = 8,151 B`. A `db` update (`AvailableUpdates = 0x40`, `db` `8,151 -> 9,654 B`) was then triggered via Windows' built-in `Secure-Boot-Update` scheduled task for Loop 1.
   - For H4c, because VMware 17.6.2 ships both 2011 and 2023 KEKs in ROM, `EVIDENCE-2011` was constructed from `h1-collect.json`/`export/KEK` by removing Entry 0 (`Microsoft Corporation KEK 2K CA 2023`, 1,506 B) and keeping Entry 1 (`Microsoft Corporation KEK CA 2011`, 1,560 B), and `KIT-2023` was built using real Microsoft-signed `fwupd-DBXUpdateSVN-20261020-kek2023.x64.bin`.
   - For H4a, because VMware's `dbx` firmware coalesces SHA-256 lists in place (see finding below), the 2-step `dbx` kit (`01-fwupd-DBXUpdate-20230509.x64.bin`, `02-fwupd-DBXUpdate-20250507.x64.bin`) was built against an EDK2-appended reference target before swapping the two step files.
   - For H4d, a throwaway native Go binary (`h4d-write.exe`, kept outside `bin\` and deleted immediately after the test) called `ntdll!NtSetSystemEnvironmentValueEx(..., 0x67)` directly in WinRE with `fwupd-DBUpdateOROM2023.bin` having 1 byte flipped inside its PKCS#7 signature (offset `0x200`).

## Checklist results

| Step | Result | Summary |
|---|---|---|
| **H1** (`collect` in WinRE) | **PASS** | Exit 0. Read `PK=45`, `KEK=3066`, `db=8151`, `dbx=17448`, `secureBootEnabled: true`, `setupModeValue: 0`, and BitLocker TPM protector on disk 0 partition 3 (`policyShapeOk: true`, `pcrs: [7, 11]`, `pcrDigest: d4c3d3fe...`). |
| **H2** (PCR 7 model & TBS in WinRE) | **PASS** | Live `tbs.dll` captured `boot/current.log` (116,953 B) and `TPM2_PCR_Read` in WinRE; `pcr7Replay` matched TPM `pcr7` bit-for-bit (`8d1e0c6908297fb71e88f31a669a751d7cc95e1550a3c3f8aa690ed04e400eb7`, `model: match`). All 8 Windows boot logs in `sbx snapshot` also matched. |
| **Analyze** (no snapshot) | **PASS** | `SOLVE_STATUS: exact` in 1 explored state from `fullDigest` alone (`fwupd-DBUpdateOROM2023.bin`, `db 8151 -> 9654 B`). `kit-check OK`. `target-db.bin` SHA-256 (`CABDFE64...`) matched the healthy snapshot's `export/db` byte for byte. |
| **Analyze** (with snapshot) | **PASS** | `SOLVE_STATUS: exact` (`reference+fullDigest`), identical plan and SHA-256. |
| **H3** (WinRE dry-run + `apply`) | **PASS** | `--dry-run` exited 0 (`DRY RUN: the plan and the current firmware state match`). Live `apply` exited 0: verified kit, SMBIOS UUID, and sealed digest; wrote `01-fwupd-DBUpdateOROM2023.bin` (4,840 B); firmware accepted it; read-back equaled `9,654 B` byte for byte; printed `SUCCESS`. |
| **H4a** (swapped step) | **PASS** | Swapping the contents of `01-fwupd-DBXUpdate-20230509.x64.bin` and `02-fwupd-DBXUpdate-20250507.x64.bin` caused `sbx kit-check` to exit 2 naming `01-fwupd-DBXUpdate-20230509.x64.bin`. |
| **H4b** (kit for another machine) | **PASS** | On a second VMware UEFI VM (`clone-h4b.vmx`, UUID `06DB4D56-938C-285A-BAF1-1D008CF54CAD`) in WinRE, `apply --dry-run` refused before any write (`this kit was built for another PC`, `src/sbx/kit.go:651` returns exit 2), and `PK/KEK/db/dbx` hashes before and after were unchanged. |
| **H4c** (2023-signed step vs 2011-only KEK) | **PASS** | `kit-check --kit KIT-2023 --trust-from EVIDENCE-2011` exited 2 naming `step 1 (01-fwupd-DBXUpdateSVN-20261020-kek2023.x64.bin)` (`Microsoft Corporation KEK 2K CA 2023` not in KEK). `solve --evidence EVIDENCE-2011` skipped both 2023-signed `dbx` updates (`fwupd-DBXUpdate-20260707.x64.bin` and `fwupd-DBXUpdateSVN-20261020-kek2023.x64.bin`). |
| **H4d** (firmware bad-signature NTSTATUS) | **PASS** | In WinRE, firmware refused the 1-byte-flipped `EFI_VARIABLE_AUTHENTICATION_2` write with **`NTSTATUS=0xC0000022` (`STATUS_ACCESS_DENIED`)**. Pre/post `sbx collect` confirmed `PK`, `KEK`, `db`, and `dbx` SHA-256 hashes were unchanged. Settles defect 7 in `docs/Improvement plan.md`: `0xC0000022` on a write with `SeSystemEnvironmentPrivilege` enabled is indeed firmware signature rejection. |
| **H5** (WinRE reboot + `verify`) | **PASS** | Rebooted back into WinRE and ran `sbx verify`: printed `VERIFIED`, confirmed Secure Boot on and variables equal to target, exited 0 (noted expected WinRE ISO PCR 7 boot-path difference). |
| **H6** (Windows auto-unlock, no key) | **PASS** | Detached ISOs and booted twice. Both boots reached the desktop without prompting for the BitLocker recovery key. `manage-bde -status C:` showed `100.0% Encrypted`, `Protection On`, `Unlocked`, and `sbx verify` inside Windows printed **`PCR 7 equals the prediction (83997d3d478d743e)`**. |
| **Loop 2 (`dbx` 2-step) & H7** (interrupted multi-step apply) | **FAIL / NOT RUN** | See critical firmware finding below. Live 2-step `dbx` append on VMware Workstation 17.6.2 failed to match `sbx`'s EDK2 append model, blocking live multi-step apply and H7 on this firmware. |

## Important firmware finding: VMware UEFI `dbx` in-place ESL coalescing

When two real Microsoft-signed `dbx` updates (`fwupd-DBXUpdate-20230509.x64.bin` adding 151 SHA-256 entries, followed by `fwupd-DBXUpdate-20250507.x64.bin` adding 3 SHA-256 entries) were appended to VMware's `dbx` (`17,448 B` = `list 0` with 346 `EFI_CERT_SHA256_GUID` entries + `list 1` with 1 `EFI_CERT_X509_GUID` entry):

- **Actual VMware UEFI (`VMW201.00V.24006586`) bytes (`24,840 B`, SHA-256 `281d3e84...`)**:
  - `list 0`: `EFI_CERT_SHA256_GUID`, **500 entries** (`24,028 B` — all 154 new SHA-256 records coalesced in-order onto the end of existing `list 0`, with `SignatureListSize` updated in place and **no** new 28-byte ESL header).
  - `list 1`: `EFI_CERT_X509_GUID`, 1 entry (`812 B`, unchanged at the end).
- **`sbx` EDK2 model (`src/sbx/efi.go:SimulateAppend`) prediction (`24,896 B`, SHA-256 `b15ffabc...`)**:
  - Appends two new `EFI_SIGNATURE_LIST` headers at the end of `dbx` after `list 1` (`+56 B`).

Because `SimulateAppend` originally only modeled EDK2's trailing-ESL append layout, the initial Loop 2 `sbx solve` could not reproduce VMware's 24,840-byte `dbx` (even with `--reference`). For `db` (X.509 certificates, where each entry has a distinct `SignatureSize`), VMware appended a new `EFI_SIGNATURE_LIST` at the end, matching `SimulateAppend` byte for byte.

## Post-fix multi-VM / multi-OEM re-validation (`sbx.exe` SHA-256 `9eb0a2b98288f43eb44cb85b6d6c533ecaec0ca1ecb446c6224e06116b88bcea`)

After adding in-place SHA-256 ESL coalescing support (`AppendMode: "coalesce"` across `efi.go`, `solve.go`, `kit.go`, and `kitcheck.go`) and full diagnostic logging (`collect.log`, `solve.log`, enriched `apply.log`, `verify.log`), all scenarios were re-run live across **3 distinct VMware Workstation 17.6.2 VMs** (evidence saved in `multi-vm/`):

| VM & SMBIOS profile | Scenario | Result | Key evidence (`multi-vm/`) |
|---|---|---|---|
| **VM 1** (`VMware, Inc.` / `VMware20,1`, UUID `99A14D56-...`, real serial, vTPM 2.0) | **3-step multi-variable recovery** (`1 db` + `2 dbx` coalesced, sealed PCR digest only — no snapshot) | **PASS** | `vm1-s1-collect.log`, `vm1-s1-solve.log` (`SOLVE_STATUS: exact`, `appendMode=coalesce`, 5,790 states, matching `snapshot-3step` SHA-256 bit-for-bit), `vm1-s1-apply.log` (all 3 steps `NTSTATUS 0x00000000`), `vm1-s1-verify.log` (`PCR 7 equals the prediction (d3405036f89dc4a4)`), BitLocker auto-unlocked across **2 consecutive Windows reboots** without recovery key. |
| **VM 1** (`VMware, Inc.` / `VMware20,1`) | **H7: Interrupted multi-step `apply` + hard power-cut + resume** | **PASS** | Applied 2 of 3 steps (`db=9654`, `dbx=24696`), hard-powered off VM, verified mid-state persisted (`vm1-h7-midvars.txt`), resumed full 3-step kit (`vm1-h7-apply.log`: `db: already at the target state (9654 bytes)`, `dbx: resuming from stage 1 of 2 (24696 bytes, skipping 1 already-applied step(s))`, wrote only step 3 -> `SUCCESS`), `vm1-h7-verify.log` (exit 0), and Windows auto-unlocked straight to desktop. |
| **VM 1** (`VMware, Inc.` / `VMware20,1`) | **Screen-fragment `partial` kit + `PARTIAL` typed-word gate** | **PASS** | Solved from 32-bit `db` screen fragment alone (`vm1-partial-solve.log`, `status=partial`). Wrong confirmation refused in WinRE (`vm1-partial-refuse.txt`, `exit 2`, `vm1-partial-vars-after-refuse.txt` confirms `db=8151 B` untouched). Typing `PARTIAL` applied (`vm1-partial-accept.txt`, `exit 0`, `db=9654 B`), verified (`vm1-partial-verify.txt`), and Windows auto-unlocked. |
| **VM 2** (independent Windows 11 Pro + separate vTPM, host-reflected OEM SMBIOS `Micro-Star International Co., Ltd.` / `MS-7D31`, placeholder serial `"Default string"` stripped by `cleanSerial()`, UUID `47A64D56-...`) | **Cross-OEM refusal + 3-step recovery + pure `dbx`-only recovery** | **PASS** | Refused VM 1's kit in WinRE (`vm2-oem-cross-refuse.txt`, `exit 2`, zero writes, `serial (none)`). Full 3-step recovery unlocked Windows (`vm2-oem-3step-verify.log`, `PCR 7 equals the prediction (d3405036f89dc4a4)`). Pure **`dbx`-only** lockout (`db` unchanged at `9654 B`, only `dbx` reset to `17448 B`) solved from sealed digest alone (`vm2-oem-dbxonly-solve.log`, `appendMode=coalesce`, 2 `dbx` steps), applied in WinRE (`vm2-oem-dbxonly-apply.log`: `db: matches the evidence (9654 bytes)`, wrote only the 2 `dbx` files -> `SUCCESS`), verified (`vm2-oem-dbxonly-verify.log`), and Windows auto-unlocked straight to desktop without recovery key. |
| **VM 3** (distinct UUID `06DB4D56-...`, no TPM) | **Cross-machine refusal + no-TPM WinRE `collect`** | **PASS** | `vm3-notpm-collect.log` completed with `warnings=0` and logged TBS no-TPM status (`0x8028400F`); `apply` refused VM 1's 3-step kit (`vm3-notpm-refuse-apply.log`, `exit 2`, zero writes). |

Note on UEFI boot order observed during VM testing: forcing `bios.bootOrder = "hdd"` in `.vmx` caused VMware UEFI to boot `\EFI\Boot\bootx64.efi` (`Microsoft Windows Production PCA 2011`, authority `30bf...7dd5`) instead of the normal NVRAM `Windows Boot Manager` entry `\EFI\Microsoft\Boot\bootmgfw.efi` (`Windows UEFI CA 2023`, authority `9289...0a2b`), even when all Secure Boot variables (`PK`, `KEK`, `db`, `dbx`) matched bit-for-bit. Booting normally via `Windows Boot Manager` matched PCR 7 and unlocked BitLocker immediately.

## Redaction

- No recovery keys are stored in this folder; `h6-protectors.txt` has the 48-digit recovery password replaced with `REDACTED-RECOVERY-KEY`.
- Verified all text files with `Get-ChildItem docs\validation -Recurse -File | Select-String -Pattern '\d{6}(-\d{6}){7}'` (0 matches) and visually inspected every saved image.
