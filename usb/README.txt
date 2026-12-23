BitLocker Boot Recovery - recovery USB
=======================================

This drive holds the evidence collector (sbx.exe + collect.cmd). It boots
nothing; you open a command prompt on the locked PC instead.

sbx.exe is x64 only. It will not start in ARM64 WinRE.

ON THE LOCKED PC
  1. Get to a command prompt WITHOUT starting Windows:
       - At the BitLocker recovery screen, choose Esc for the UEFI boot menu,
         or the PC's one-time boot key (F12 / F9 / F11 / Esc), and boot any
         Windows setup USB -> "Repair your computer" -> Troubleshoot ->
         Advanced options -> Command Prompt.
       - Or: Troubleshoot -> Advanced options -> Command Prompt if the PC
         offers it.
  2. In the command prompt, run (use this drive's letter):
         D:\BitLockerBootRecovery\collect.cmd
     The evidence folder evidence-<product>-<serial>-<time> is written to
     this drive.
  3. Unplug the drive and take it to the bench PC.

WHAT IT COLLECTS
  export\PK KEK db dbx   the current Secure Boot variables (raw bytes)
  collect.json            machine, firmware and variable summary
  bitlocker.json          BitLocker volumes found on the raw disks, including
                          each TPM protector's sealed PCR digest

WHAT IT DOES NOT DO
  It never writes to firmware, the TPM, or any disk, and it does not need the
  BitLocker recovery key. Keep the drive with your recovery kit.

SAFETY
  Never clear the TPM. Never use a firmware option that resets security
  settings. The 48-digit BitLocker recovery key keeps working at any time.
