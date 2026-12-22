# VM validation rig

The procedure, checklist and pass criteria are in
[docs/Validation.md](../../docs/Validation.md). This file covers only how to lay out the
VM's files. There are no scripts here yet; automating the loop is future work.

## Layout

Keep the VM outside the repository. Never commit disks, TPM state or Windows media.

    bbr-vm/
      live/                 the files the VM uses
        disk.qcow2          Windows 11 guest
        OVMF_VARS.fd        firmware variable store
        tpm/                swtpm state
        usb.img             recovery USB image
      sets/
        clean/              disk + vars + tpm, before any update to the variables
        history/            disk + vars + tpm, updates installed, BitLocker on
      factory/
        OVMF_VARS.fd        copy of the variable store from "clean"
      evidence/             collected files, before redaction
      keys/                 the guest's recovery key; never leaves this machine

With libvirt, the live files are wherever the domain XML points. The variable store is
often under `/var/lib/libvirt/qemu/nvram/` and the TPM state under
`/var/lib/libvirt/swtpm/<uuid>/`.

## Two different operations

| Operation | Copy back | Leave alone |
|---|---|---|
| **BIOS reset** (causes the lockout) | `factory/OVMF_VARS.fd` only | disk and TPM |
| **Start again** from a saved point | disk, vars and TPM from one set | nothing |

Never mix files from different sets in any other way. An old TPM state with a newer disk
also locks BitLocker, but not in the way this tool is meant to fix.

Shut the guest down fully (`shutdown /s /t 0`) and wait for the VM and swtpm to stop
before copying anything. Do not use live snapshots: they may not include the variable
store or the TPM state.
