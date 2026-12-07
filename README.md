<div align="center">
  <img src="launcher/WSL-SD-Mounter.png" alt="WSL SD Mounter" width="128" height="128" />
  <h1>WSL SD Mounter</h1>
  <p>A Windows desktop utility that bridges SD cards, USB flash drives, external USB HDDs/SSDs, and virtually any USB storage block device into <strong>WSL 2</strong> via <code>usbipd-win</code> so you can read, write, and safely eject Linux and Windows filesystems from Windows.</p>
</div>

> **Device Compatibility:** Primarily tested with SD/microSD cards and card readers, and works with **any USB/SD/MMC block storage device** (USB thumb drives, external HDDs/SSDs, USB enclosures) supported by `usbipd-win` and WSL 2.

## What It Does

1. **Scans Storage Safely**: Lists Windows disks, partitions, volumes, and `usbipd` devices while blocking internal drives, OS/boot/`C:` partitions, and 0-byte media.
2. **Two-Stage Verification**: Matches CfgMgr32 PnP parent chains on Windows and verifies `VID:PID`, serial, and exact byte size inside WSL 2 before mounting.
3. **Mounts & Exposes Folders**: Mounts `ext2/3/4`, `btrfs`, `xfs`, `f2fs`, `vfat`, `exfat`, `ntfs`, `iso9660`, `udf`, and `hfsplus` under `/mnt/wsl/wsl-sd/` (`\\wsl.localhost\<Distro>\mnt\wsl\wsl-sd\`).
4. **Clean Unmount & Eject**: Flushes buffers (`sync`), unmounts with `findmnt` verification, detaches USB/IP, and requests Windows PnP safe removal.

## Downloads (Releases)

- **`WSL-SD-Mounter-x64.zip`** — 64-bit Windows (`GUI v132 - SYS v94`, CPython 3.13.17 x64 + PySide6)
- **`WSL-SD-Mounter-x86.zip`** — 32-bit Windows (`GUI v133 - SYS v95`, CPython 3.13.13 win32 + PyQt5 + WoW64)

## Requirements

- Windows 10/11 with **WSL 2**, **[usbipd-win](https://github.com)**, and Administrator privileges.

## License

Public domain under **[The Unlicense](LICENSE)**.
