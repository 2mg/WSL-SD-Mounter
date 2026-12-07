# WSL SD Mounter

A Windows desktop GUI utility that bridges USB flash drives, SD/microSD cards, and external disks into **WSL 2** via `usbipd-win` so you can read, write, and safely eject Linux and Windows filesystems directly from Windows.

## What This App Does

Windows cannot natively read or write Linux filesystems such as `ext4`, `btrfs`, `xfs`, or `f2fs` on SD cards (such as Raspberry Pi, Steam Deck, Linux SBC, or camera cards) without third-party kernel drivers. **WSL SD Mounter** solves this using the Linux kernel already built into Windows Subsystem for Linux (WSL 2):

1. **Scans Windows Storage & USB/IP Endpoints**: Lists every physical disk, partition, volume, and `usbipd` device on your PC while automatically blocking internal drives, OS/boot/`C:` disks, and empty card readers.
2. **Matches Drives Safely**: Uses Windows CfgMgr32 PnP parent chains (Stage 1) and WSL block-device `VID:PID`/serial/byte-size verification (Stage 2) so the right physical drive is always attached.
3. **Attaches & Mounts Partitions Automatically**: Binds and attaches the whole USB device to your chosen WSL 2 distribution and mounts all supported partitions under `/mnt/wsl/wsl-sd/<name>/`.
4. **Exposes Folders in Windows File Explorer**: Makes mounted Linux and Windows partitions immediately browsable at `\\wsl.localhost\<Distro>\mnt\wsl\wsl-sd\` (and adds temporary Network Shortcuts under *This PC*).
5. **Flushes, Unmounts & Safely Ejects**: Syncs pending disk writes, cleanly unmounts partitions in WSL, detaches USB/IP back to Windows, and triggers Windows PnP safe hardware removal so you can pull the card without data corruption.

## Key Features

- **Whole-Disk Hardware Safety Gate**: Prevents accidental attachment of internal SATA/NVMe drives, Windows system/boot partitions, or 0-byte media.
- **Multi-LUN Card Reader Protection**: Keeps multi-slot card readers flagged as ambiguous until Stage 2 verifies the exact USB block device in WSL.
- **Broad Filesystem Support**:
  - **Read-Write**: `ext2`, `ext3`, `ext4`, `btrfs`, `xfs`, `f2fs`, `vfat` / `FAT32`, `exfat`, `ntfs` / `ntfs3`
  - **Read-Only**: `iso9660`, `udf`, `hfsplus` (plus a global **Read-only** mode toggle)
  - **Safely Skipped**: `swap`, `crypto_LUKS`, `LVM2_member`
- **WSL Keepalive & Smart VM Ownership**: Prevents WSL 2 from auto-idling while drives are mounted, recovers active mounts if the GUI is reopened, and only shuts down `vmmem` on exit if WSL SD Mounter started the VM.
- **Standalone Portable Builds**: Runs out of the box with bundled embedded CPython 3.13 + Qt GUI and a native UAC launcher (`WSL-SD-Mounter.exe`).

## Downloads (GitHub Releases)

Download the portable archive for your Windows architecture from the **[Releases](../../releases)** page, extract it anywhere, and double-click **`WSL-SD-Mounter.exe`**:

| Build | Architecture | GUI / Engine | Bundled Stack |
| :--- | :--- | :--- | :--- |
| **`WSL-SD-Mounter-x64.zip`** | 64-bit Windows (`x64`) | GUI v132 / SYS v94 | Embedded CPython 3.13.17 (x64) + PySide6 + pywin32 |
| **`WSL-SD-Mounter-x86.zip`** | 32-bit Windows (`x86`) | GUI v133 / SYS v95 | Embedded CPython 3.13.13 (win32) + PyQt5 + pywin32 + WoW64 |

## Requirements

- **Windows 10 / 11** with **WSL 2** enabled and at least one Linux distribution installed.
- **[usbipd-win](https://github.com)** installed on Windows (with `usbipd.exe` in `PATH` or `System32`).
- **Administrator privileges** (`WSL-SD-Mounter.exe` automatically prompts for UAC elevation when required by `usbipd bind`).

## Repository Layout

- `x64/WSL-SD-Mounter.py` - Single-file 64-bit application (Backend Engine + PySide6 GUI).
- `x86/WSL-SD-Mounter.py` - Single-file 32-bit application (Backend Engine + PyQt5 GUI + WoW64 Sysnative support).
- `launcher/WSL-SD-Mounter.cs` - C# source for the native UAC + embedded CPython launcher (`WSL-SD-Mounter.exe`).
- `launcher/app.manifest` - Windows UAC `requireAdministrator` manifest.
- `launcher/WSL-SD-Mounter.ico` - Multi-resolution application icon.
- `docs/documentation.txt` - Architecture overview and project workflow rules.
- `docs/final_spec.txt` - Authoritative SYS-to-GUI interface contract.

## License

Released into the public domain under **[The Unlicense](LICENSE)** - free to use, modify, distribute, or compile for any purpose without restriction.
