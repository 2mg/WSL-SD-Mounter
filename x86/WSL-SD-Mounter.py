############################################################################
# SECTION 1: SYSTEM / BACKEND ENGINE (SYS v95)
############################################################################
from __future__ import annotations
import atexit, csv, ctypes, json, os, re, shutil, signal, subprocess, sys, tempfile, threading, time
import ctypes.wintypes as wt
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Optional
import pythoncom, win32com.client
SYS_VERSION = 95
APP_NAME = "WSL SD Mounter"
BASE_DIR = Path(__file__).resolve().parent if "__file__" in globals() else Path(sys.executable).resolve().parent
APP_STATE_FILE = BASE_DIR / "settings.json"
CORRUPT_STATE_FILE = BASE_DIR / "settings.json.corrupt"
STATUS_LOG_FILE = BASE_DIR / "status.log"
WSL_MOUNT_ROOT = "/mnt/wsl/wsl-sd"
KEEPALIVE_MARKER = "WSL_SD_MOUNTER_KEEPALIVE"
CREATE_NO_WINDOW = 0x08000000
WindowsDiskRecord = dict[str, Any]
WindowsPartitionRecord = dict[str, Any]
WindowsVolumeRecord = dict[str, Any]
UsbIpEndpointRecord = dict[str, Any]
DiskMatchRecord = dict[str, Any]
DiskMatchMap = dict[str, DiskMatchRecord]
MountedSessionRecord = dict[str, Any]
InventorySnapshot = dict[str, Any]
# === 1.1 WIN32 CFGMGR32 / SHELL32 BINDINGS & FILESYSTEM TABLES ===
_CFGMGR32 = ctypes.WinDLL("cfgmgr32", use_last_error=True)
_SHELL32 = ctypes.WinDLL("shell32", use_last_error=True)
CR_SUCCESS = 0x00000000; MAX_DEVICE_ID_LEN = 200; PNP_VETO_TYPE = ctypes.c_int
_CFGMGR32.CM_Locate_DevNodeW.argtypes = [ctypes.POINTER(wt.DWORD), wt.LPCWSTR, wt.ULONG]; _CFGMGR32.CM_Locate_DevNodeW.restype = wt.DWORD
_CFGMGR32.CM_Get_Parent.argtypes = [ctypes.POINTER(wt.DWORD), wt.DWORD, wt.ULONG]; _CFGMGR32.CM_Get_Parent.restype = wt.DWORD
_CFGMGR32.CM_Get_Device_IDW.argtypes = [wt.DWORD, wt.LPWSTR, wt.ULONG, wt.ULONG]; _CFGMGR32.CM_Get_Device_IDW.restype = wt.DWORD
_CFGMGR32.CM_Request_Device_EjectW.argtypes = [wt.DWORD, ctypes.POINTER(PNP_VETO_TYPE), wt.LPWSTR, wt.ULONG, wt.ULONG]; _CFGMGR32.CM_Request_Device_EjectW.restype = wt.DWORD
def _win64_exe(n):
    return shutil.which(n) or next((os.path.join(os.environ.get("WINDIR", r"C:\Windows"), d, n) for d in ("Sysnative", "System32") if os.path.isfile(os.path.join(os.environ.get("WINDIR", r"C:\Windows"), d, n))), "")
DEPENDENCIES: dict[str, Any] = {"python_version": sys.version.split()[0], "pywin32": True, "usbipd_path": _win64_exe("usbipd.exe") or "", "wsl_path": _win64_exe("wsl.exe") or ""}
_TIMING_LOCK = threading.Lock(); _STATE_LOCK = threading.RLock()
_BUS_MAP = {1:"SCSI",2:"ATAPI",3:"ATA",7:"USB",8:"RAID",9:"iSCSI",10:"SAS",11:"SATA",12:"SD",13:"MMC",14:"Virtual",17:"NVMe"}
_GPT_LABELS = {"{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}":"Basic Data","{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}":"EFI System","{e3c9e316-0b5c-4db8-817d-f92df00215ae}":"Microsoft Reserved","{de94bba4-06d1-4d40-a16a-bfd50179d6ac}":"Windows Recovery","{0fc63daf-8483-4772-8e79-3d69d8477de4}":"Linux Filesystem","{0657fd6d-a4ab-43c4-84e5-0933c84b4f4f}":"Linux Swap"}
_MBR_LABELS = {0x01:"FAT12",0x04:"FAT16",0x06:"FAT16B",0x07:"NTFS / exFAT",0x0B:"FAT32",0x0C:"FAT32 (LBA)",0x0E:"FAT16B (LBA)",0x82:"Linux Swap",0x83:"Linux Filesystem",0xEE:"GPT Protective",0xEF:"EFI System"}
# === 1.2 UAC ELEVATION, TELEMETRY & FILESYSTEM LABELS ===
def is_admin() -> bool:
    try: return bool(_SHELL32.IsUserAnAdmin())
    except Exception: return False
def relaunch_elevated(script_path: Optional[str] = None, extra_args: Optional[list[str]] = None) -> bool:
    if is_admin(): return True
    script = str(Path(script_path or sys.argv[0]).resolve())
    raw = extra_args if extra_args is not None else sys.argv[1:]
    if getattr(sys, "frozen", False): exe, args = str(Path(sys.executable).resolve()), list(raw)
    else:
        pyw = Path(sys.executable).with_name("pythonw.exe")
        exe, args = (str(pyw) if pyw.exists() else sys.executable), [script, *raw]
    return int(_SHELL32.ShellExecuteW(None, "runas", exe, subprocess.list2cmdline(args), str(BASE_DIR), 1)) > 32
def write_scan_timing_report(task_name: str = "scan", elapsed: float = 0.0, events: Any = None) -> bool:
    with _TIMING_LOCK:
        try:
            ev = ", ".join(f"{k}={v:.2f}ms" for k, v in (events or []))
            with STATUS_LOG_FILE.open("a", encoding="utf-8") as fh: fh.write(f"{time.strftime('%H:%M:%S')} [TIMING] {task_name}: {elapsed:.4f}s{(' | ' + ev) if ev else ''}" + chr(10))
            return True
        except Exception: return False
def fs_label(fs_name: str) -> str:
    raw = (fs_name or "").strip()
    if not raw: return "RAW / Unformatted"
    m = {"ntfs":"NTFS","exfat":"exFAT","fat32":"FAT32","vfat":"FAT32 / vFAT","fat":"FAT16","ext4":"ext4","ext3":"ext3","ext2":"ext2","btrfs":"Btrfs","xfs":"XFS","f2fs":"F2FS","refs":"ReFS"}
    return m.get(raw.lower(), raw.upper())
def partition_type_label(part: dict[str, Any]) -> str:
    gpt = str(part.get("GptType") or "").strip().lower()
    if gpt in _GPT_LABELS: return _GPT_LABELS[gpt]
    mbr = int(part.get("MbrType") or 0)
    if mbr in _MBR_LABELS: return _MBR_LABELS[mbr]
    fs = str(part.get("FileSystem") or "").strip()
    return fs_label(fs) if fs else "Partition"
def is_informative_device_name(name: str) -> bool:
    c = re.sub(r"[\s_\-]+", " ", (name or "").strip()).lower()
    return len(c) >= 3 and c not in {"usb device","usb mass storage device","mass storage device","generic usb device","generic storage device","disk drive","generic disk","card reader","usb card reader","usb flash disk","usb drive","unknown device"}
def disk_key(disk: dict[str, Any]) -> str:
    if uid := str(disk.get("UniqueId") or "").strip(): return f"uid:{uid}"
    if pnp := str(disk.get("PNPDeviceID") or "").strip().upper(): return f"pnp:{pnp}"
    return f"num:{disk.get('Number', -1)}"
# === 1.3 WHOLE-DISK SAFETY GATE (5 HARDWARE GUARDS) ===
# Blocks 0-byte media, partial WMI scans, OS/boot/C: disks, and internal buses.
def disk_usb_attach_block_reason(disk: dict[str, Any], match_results: Optional[DiskMatchMap] = None, allow_manual_busid: bool = True) -> str:
    if int(disk.get("Size") or 0) <= 0: return "No media inserted (0.00 GB)."
    if disk.get("StorageInventoryComplete") is not True:
        missing = ", ".join(disk.get("StorageInventoryIncompleteSources") or ["unknown"])
        return f"Incomplete Windows storage inventory ({missing})."
    if disk.get("IsCurrentSystemDriveDisk") or disk.get("IsSystem") or disk.get("IsBoot"): return "System, boot, or Windows OS drive disk cannot be detached."
    for pt in disk.get("Partitions") or []:
        dl = str(pt.get("DriveLetter") or "").strip().rstrip(":").upper()
        if pt.get("IsSystem") or pt.get("IsBoot") or dl == "C": return "Contains Windows OS, boot, or system partition."
    match = (match_results or {}).get(disk_key(disk)) or {}
    bus_type = str(disk.get("BusType") or "").upper()
    if bus_type not in {"USB", "SD", "MMC"} and not match.get("usb_transport_proven"): return f"Not attached over USB/SD ({bus_type or 'internal bus'})."
    if not allow_manual_busid and not match.get("busid"): return "No direct Windows USB/BUSID match found for this disk."
    return ""
def is_usb_attach_eligible_disk(disk: dict[str, Any], match_results: Optional[DiskMatchMap] = None, allow_manual_busid: bool = True) -> bool:
    return disk_usb_attach_block_reason(disk, match_results, allow_manual_busid=allow_manual_busid) == ""
def disk_sort_key(disk: dict[str, Any], match_results: Optional[DiskMatchMap] = None) -> tuple[int, int, str]:
    elig = 0 if is_usb_attach_eligible_disk(disk, match_results, allow_manual_busid=True) else 1
    return (elig, int(disk.get("Number", 999)), str(disk.get("FriendlyName") or "").lower())
# === 1.4 ATOMIC JSON STATE & CORRUPTION BACKUP (_STATE_LOCK) ===
# Writes via mkstemp + fsync + os.replace; backs up malformed JSON to settings.json.corrupt.
# Persists all 8 INI-style settings ("on"/"off" toggles + "no"/custom mount_name) across sessions.
def _atomic_write_text(target: Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp_", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline=chr(10)) as fh:
            fh.write(content); fh.flush(); os.fsync(fh.fileno())
        os.replace(tmp, target)
    except Exception:
        try: os.unlink(tmp)
        except OSError: pass
        raise
_BOOL_SETTING_KEYS = ("read_only_default", "mount_without_asking", "quit_ignores_mounts", "auto_open_mounts", "auto_open_startup_mounts", "auto_close_mounts")
def _as_bool_setting(val: Any) -> bool:
    return val.strip().lower() in {"on", "true", "1", "yes"} if isinstance(val, str) else bool(val)
def _normalize_settings(settings: Optional[dict[str, Any]]) -> dict[str, Any]:
    raw = dict(settings) if isinstance(settings, dict) else {}
    out: dict[str, Any] = {"last_distro": str(raw.get("last_distro") or "").strip()}
    for k in _BOOL_SETTING_KEYS:
        out[k] = "on" if _as_bool_setting(raw.get(k)) else "off"
    cn = str(raw.get("custom_name") or "").strip()
    out["custom_name"] = cn if (cn and cn.lower() != "no") else "no"
    return out
def _read_state(target: Optional[Path] = None) -> dict[str, Any]:
    with _STATE_LOCK:
        t = Path(target) if target else APP_STATE_FILE
        if not t.exists(): return {}
        try:
            raw = json.loads(t.read_text(encoding="utf-8"))
            if isinstance(raw, dict): return raw
            if isinstance(raw, list): return {"mounts": raw}
        except Exception: pass
        try: shutil.copy2(t, t.with_name(t.name + ".corrupt"))
        except Exception: pass
        return {"_corrupt": True}
# Perishable Windows Explorer Network Locations (This PC -> Network locations)
def _rm_readonly_dir(d: Path):
    try:
        for item in d.rglob("*"): ctypes.windll.kernel32.SetFileAttributesW(str(item), 0x80)
        ctypes.windll.kernel32.SetFileAttributesW(str(d), 0x80)
        shutil.rmtree(d, ignore_errors=True)
    except Exception: pass
def sync_explorer_network_locations(mounts):
    if os.name != "nt": return
    try:
        import win32com.client
        base = Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Network Shortcuts"
        base.mkdir(parents=True, exist_ok=True)
        want = {}
        for m in (mounts or []):
            dis = str(m.get("distro") or "").strip()
            if not dis or m.get("status") == "pending_cleanup": continue
            for mp in (m.get("mounted_paths") or []):
                rel = str(mp).strip().strip("/")
                if rel.startswith("mnt/wsl/wsl-sd/"):
                    nm = Path(rel).name
                    want[f"{dis} - {nm}"] = f"\\\\wsl.localhost\\{dis}\\{rel.replace(chr(47), chr(92))}"
        for sub in list(base.iterdir()):
            if sub.is_dir() and ((sub / "WSL-SD-Mounter.marker").exists() or sub.name.startswith("Ubuntu - ")) and sub.name not in want:
                _rm_readonly_dir(sub)
        sh = win32com.client.Dispatch("WScript.Shell") if want else None
        for label, unc in want.items():
            d = base / label; d.mkdir(parents=True, exist_ok=True)
            ctypes.windll.kernel32.SetFileAttributesW(str(d), 0x80)
            (d / "WSL-SD-Mounter.marker").write_text(unc, encoding="utf-8")
            ini = d / "desktop.ini"
            ctypes.windll.kernel32.SetFileAttributesW(str(ini), 0x80)
            ini.write_text("[.ShellClassInfo]\r\nCLSID2={0AFACED1-E828-11D1-9187-B532F1E9575D}\r\nFlags=2\r\n", encoding="utf-8")
            lnk = sh.CreateShortCut(str(d / "target.lnk")); lnk.Targetpath = unc; lnk.Save()
            ctypes.windll.kernel32.SetFileAttributesW(str(ini), 6)
            ctypes.windll.kernel32.SetFileAttributesW(str(d), 1)
        ctypes.windll.shell32.SHChangeNotify(0x08000000, 0x0000, None, None)
    except Exception: pass
def _write_app_state(target: Path, mounts: list[MountedSessionRecord], settings: dict[str, Any], vmmem_owned: bool = False) -> None:
    with _STATE_LOCK:
        cm = [dict(x) for x in mounts if isinstance(x, dict)]
        cs, ow = _normalize_settings(settings), bool(vmmem_owned)
        sync_explorer_network_locations(cm)
        if not cm and not cs and not ow:
            try: target.unlink(missing_ok=True)
            except OSError: pass
            return
        payload: dict[str, Any] = {"version": 1, "updated_at": time.time(), "mounts": cm}
        if ow: payload["vmmem_owned"] = True
        if cs: payload["settings"] = cs
        _atomic_write_text(target, json.dumps(payload, indent=2))
def is_state_corrupt(path: Optional[Path] = None) -> bool: return bool(_read_state(path).get("_corrupt"))
def check_state_file_access(path: Optional[Path] = None) -> tuple[bool, str]:
    t = Path(path) if path else APP_STATE_FILE
    try:
        t.parent.mkdir(parents=True, exist_ok=True)
        if t.exists():
            st = _read_state(t)
            if st.get("_corrupt"): return False, "settings.json was malformed and backed up to settings.json.corrupt"
        fd, tmp = tempfile.mkstemp(prefix=".probe_", dir=str(t.parent))
        os.close(fd); os.unlink(tmp); return True, ""
    except Exception as exc: return False, str(exc)
def load_persisted_mounts(path: Optional[Path] = None) -> list[MountedSessionRecord]:
    items = _read_state(path).get("mounts", [])
    return [dict(x) for x in items if isinstance(x, dict)] if isinstance(items, list) else []
def load_vmmem_owned(path: Optional[Path] = None) -> bool: return bool(_read_state(path).get("vmmem_owned"))
def load_persisted_settings(path: Optional[Path] = None) -> dict[str, Any]: return _normalize_settings(_read_state(path).get("settings"))
def save_vmmem_owned(owned: bool, path: Optional[Path] = None) -> bool:
    with _STATE_LOCK:
        t = Path(path) if path else APP_STATE_FILE; st = _read_state(t)
        _write_app_state(t, load_persisted_mounts(t), _normalize_settings(st.get("settings")), bool(owned))
        return bool(owned)
def save_persisted_settings(settings: dict[str, Any], path: Optional[Path] = None) -> dict[str, Any]:
    with _STATE_LOCK:
        t = Path(path) if path else APP_STATE_FILE; st = _read_state(t); cs = _normalize_settings(settings)
        _write_app_state(t, load_persisted_mounts(t), cs, bool(st.get("vmmem_owned")))
        return cs
def save_one_mount(record: MountedSessionRecord, remove: bool = False, path: Optional[Path] = None) -> list[MountedSessionRecord]:
    with _STATE_LOCK:
        t = Path(path) if path else APP_STATE_FILE; st = _read_state(t)
        bid, dis = str(record.get("bus_id") or ""), str(record.get("distro") or "")
        ex = [r for r in load_persisted_mounts(t) if not (str(r.get("bus_id") or "") == bid and str(r.get("distro") or "") == dis)]
        if not remove:
            rec = dict(record); rec.setdefault("status", "active"); ex.append(rec)
        _write_app_state(t, ex, _normalize_settings(st.get("settings")), bool(st.get("vmmem_owned")) or bool(ex))
        return ex
def save_pending_cleanup(record: MountedSessionRecord, cleanup_reason: str, path: Optional[Path] = None) -> list[MountedSessionRecord]:
    rec = dict(record); rec["status"] = "pending_cleanup"; rec["cleanup_reason"] = str(cleanup_reason)
    return save_one_mount(rec, remove=False, path=path)
# === 1.5 CFGMGR32 PNP PARENT-CHAIN & USB IDENTITY PARSERS ===
def _cm_locate_devnode(instance_id: str) -> int:
    if not instance_id: return 0
    d = wt.DWORD(0)
    return int(d.value) if _CFGMGR32.CM_Locate_DevNodeW(ctypes.byref(d), instance_id, 0) == CR_SUCCESS else 0
def _cm_get_device_id(devinst: int) -> str:
    if not devinst: return ""
    buf = ctypes.create_unicode_buffer(MAX_DEVICE_ID_LEN + 1)
    return buf.value.strip() if _CFGMGR32.CM_Get_Device_IDW(devinst, buf, MAX_DEVICE_ID_LEN, 0) == CR_SUCCESS else ""
def _cm_parent_chain(instance_id: str, max_depth: int = 16) -> list[str]:
    chain, cur, seen = [], _cm_locate_devnode(instance_id), set()
    for _ in range(max_depth):
        if not cur or cur in seen: break
        seen.add(cur)
        if did := _cm_get_device_id(cur): chain.append(did)
        par = wt.DWORD(0)
        if _CFGMGR32.CM_Get_Parent(ctypes.byref(par), cur, 0) != CR_SUCCESS: break
        cur = int(par.value)
    return chain
def _extract_vid_pid(text: str) -> str:
    m = re.search(r"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})", text or "", re.I) or re.search(r"([0-9A-Fa-f]{4}):([0-9A-Fa-f]{4})", text or "")
    return f"{m.group(1).lower()}:{m.group(2).lower()}" if m else ""
def _clean_serial(val: str) -> str:
    s = re.sub(r"[^A-Za-z0-9._-]+", "", str(val or "").strip())
    if not s or set(s) <= {"0", "_", "-"} or s.lower() in {"none", "null", "serial", "000000000000", "1234567890"}: return ""
    return s
def _extract_usb_serial_from_pnp(instance_id: str) -> str:
    parts = str(instance_id or "").split("\\")
    tail = parts[-1] if len(parts) >= 3 else ""
    return "" if "&" in tail else _clean_serial(tail)
def _norm_usbip_state(raw: str) -> str:
    s = str(raw or "").strip().lower()
    if s.startswith("attached"): return "Attached"
    if s == "shared": return "Shared"
    if s == "not shared": return "Not shared"
    if s == "persisted": return "Persisted"
    return "Unknown"
def _parse_usbipd_list(output: str) -> list[UsbIpEndpointRecord]:
    rx = re.compile(r"^\s*(\d+-\d+(?:\.\d+)*)\s+([0-9a-fA-F]{4}:[0-9a-fA-F]{4})\s+(.+?)\s{2,}(Not shared|Shared|Persisted|Attached(?:\s*\([^)]+\))?)\s*$", re.I)
    out: list[UsbIpEndpointRecord] = []
    for ln in (output or "").splitlines():
        if m := rx.match(ln.rstrip()):
            vp, desc, st = m.group(2).lower(), m.group(3).strip(), _norm_usbip_state(m.group(4))
            out.append({"busid": m.group(1).strip(), "vid_pid": vp, "description": desc, "state": st, "instance_id": "", "serial": "", "match_confidence": "unconfirmed", "BusId": m.group(1).strip(), "VidPid": vp, "Description": desc, "State": st, "InstanceId": ""})
    return out
def _enrich_usbip_endpoints(endpoints: list[UsbIpEndpointRecord], pnp_usb: list[tuple[str, str]]) -> None:
    by_vp: dict[str, list[tuple[str, str]]] = {}
    for iid, name in pnp_usb:
        if vp := _extract_vid_pid(iid): by_vp.setdefault(vp, []).append((iid, name))
    vp_counts: dict[str, int] = {}
    for ep in endpoints: vp_counts[ep["vid_pid"]] = vp_counts.get(ep["vid_pid"], 0) + 1
    for ep in endpoints:
        vp = ep["vid_pid"]; cands = by_vp.get(vp, [])
        if vp_counts.get(vp, 0) > 1 or len(cands) > 1:
            ep["match_confidence"] = "ambiguous"; ep["instance_id"] = ep["InstanceId"] = ""; ep["serial"] = ""
        elif len(cands) == 1:
            ser = _extract_usb_serial_from_pnp(cands[0][0])
            ep["instance_id"] = ep["InstanceId"] = cands[0][0]; ep["serial"] = ser; ep["match_confidence"] = "unconfirmed"
        else:
            ep["match_confidence"] = "unconfirmed"; ep["instance_id"] = ep["InstanceId"] = ""; ep["serial"] = ""
def resolve_disk_usb_link(disk: WindowsDiskRecord, usb_devices: list[UsbIpEndpointRecord], match_results: Optional[DiskMatchMap] = None) -> tuple[Optional[UsbIpEndpointRecord], str]:
    m = (match_results or {}).get(disk_key(disk)) or {}
    busid = str(m.get("busid") or "").strip()
    conf = str(m.get("confidence") or "none")
    if not busid or conf not in {"exact", "unconfirmed"}: return None, conf
    ep = next((e for e in usb_devices if str(e.get("busid") or e.get("BusId")) == busid), {"busid": busid, "BusId": busid, "description": str(m.get("reason") or ""), "Description": str(m.get("reason") or ""), "instance_id": str(m.get("instance_id") or ""), "InstanceId": str(m.get("instance_id") or "")})
    return ep, conf
# === 1.6 SUBPROCESS, WSL DISTROS, VMMEM OWNERSHIP & KEEPALIVE ===
# is_vmmem_running() ignores <=1024 KB Windows suspended stubs; keepalive stops WSL2 from auto-idling.
def _run_cmd(argv: list[str], timeout: float = 15.0, decode: str = "utf-8") -> tuple[int, str, str]:
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW)
        return proc.returncode, proc.stdout.decode(decode, errors="replace"), proc.stderr.decode(decode, errors="replace")
    except subprocess.TimeoutExpired: return 124, "", f"Timed out after {timeout}s: {argv[0]}"
    except Exception as exc: return 127, "", str(exc)
def _usbipd_exe() -> str:
    exe = DEPENDENCIES.get("usbipd_path") or _win64_exe("usbipd.exe")
    if not exe: raise RuntimeError("usbipd.exe not found in PATH.")
    DEPENDENCIES["usbipd_path"] = exe; return exe
def _wsl_exe() -> str:
    exe = DEPENDENCIES.get("wsl_path") or _win64_exe("wsl.exe")
    if not exe: raise RuntimeError("wsl.exe not found in PATH.")
    DEPENDENCIES["wsl_path"] = exe; return exe
def _wsl_root_ns_python(distro: str, code: str, arg: str, timeout: float = 15.0) -> tuple[int, str, str]:
    return _wsl_exec(distro, ["python3", "-c", code, arg], timeout=timeout)
def _wsl_exec(distro: str, argv: list[str], user: str = "root", timeout: float = 15.0) -> tuple[int, str, str]:
    return _run_cmd([_wsl_exe(), "-d", distro, "-u", user, "--", *argv], timeout=timeout, decode="utf-8")
def get_wsl_distros() -> tuple[list[str], str]:
    rc, out, err = _run_cmd([_wsl_exe(), "-l", "-q"], timeout=10.0, decode="utf-16-le")
    if rc != 0 or not out.strip(): rc, out, err = _run_cmd([_wsl_exe(), "-l", "-q"], timeout=10.0, decode="utf-8")
    if rc != 0: raise RuntimeError(err.strip() or "wsl.exe -l -q failed")
    distros = [ln.strip() for ln in out.replace(chr(0), "").splitlines() if ln.strip() and not ln.strip().lower().startswith("docker-desktop")]
    return distros, (distros[0] if distros else "")
def is_vmmem_running() -> Optional[bool]:
    rc, out, _ = _run_cmd(["tasklist", "/NH", "/FO", "CSV"], timeout=5.0)
    if rc != 0: return None
    try:
        rows = list(csv.reader(out.splitlines()))
        for row in rows:
            if len(row) < 5: continue
            if row[0].strip().lower() not in ("vmmem.exe", "vmmemwsl.exe", "vmmem", "vmmemwsl"): continue
            digits = "".join(ch for ch in row[4] if ch.isdigit())
            if int(digits or "0") > 1024: return True
        return False
    except Exception: return None
def _find_keepalive_pids(distro: str) -> list[int]:
    py_scan = "import glob, json, os; pids = [int(p.split('/')[2]) for p in glob.glob('/proc/[0-9]*/cmdline') if os.path.exists(p) and " + repr(KEEPALIVE_MARKER) + " in open(p,'rb').read().decode('utf-8','ignore').split('\x00')]; print(json.dumps(sorted(pids)))"
    rc, out, _ = _wsl_exec(distro, ["python3", "-c", py_scan], timeout=8.0)
    if rc != 0 or not out.strip(): return []
    try: return [int(x) for x in json.loads(out.strip().splitlines()[-1]) if int(x) > 1]
    except Exception: return []
def ensure_wsl_keepalive(distro: str, log_cb: Optional[Callable[..., None]] = None) -> int:
    if not distro: return 0
    if pids := _find_keepalive_pids(distro): return pids[0]
    argv = [_wsl_exe(), "-d", distro, "-u", "root", "--", "python3", "-c", "import os, signal, time; os.setsid(); signal.signal(signal.SIGHUP, signal.SIG_IGN); exec('while True:\n time.sleep(3600)')", KEEPALIVE_MARKER]
    subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=CREATE_NO_WINDOW)
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if pids := _find_keepalive_pids(distro):
            if log_cb: log_cb(f"Keepalive active in {distro} (PID {pids[0]}).", "INFO")
            return pids[0]
        time.sleep(0.25)
    return 0
def stop_wsl_keepalive(distro: str, pid: Optional[int] = None, log_cb: Optional[Callable[..., None]] = None) -> bool:
    if not distro: return False
    targets = [int(pid)] if (pid and int(pid) > 1) else _find_keepalive_pids(distro)
    if not targets: return False
    py_kill = "import json, os, signal, sys; hits=0; [hits:=hits+1 for t in json.loads(sys.argv[1]) if os.path.exists(f'/proc/{t}/cmdline') and " + repr(KEEPALIVE_MARKER) + " in open(f'/proc/{t}/cmdline','rb').read().decode('utf-8','ignore').split('\x00') and not os.kill(t, signal.SIGTERM)]; print(hits)"
    rc, out, _ = _wsl_exec(distro, ["python3", "-c", py_kill, json.dumps(targets)], timeout=6.0)
    ok = rc == 0 and int((out.strip() or "0")) > 0
    if ok and log_cb: log_cb(f"Stopped WSL keepalive in {distro}.", "INFO")
    return ok
def shutdown_wsl_if_owned(owned: bool, has_mounts: bool = False, log_cb: Optional[Callable[..., None]] = None) -> dict[str, Any]:
    if not owned or has_mounts: return {"ok": False, "attempted": False, "vm_state": "unknown", "owned_cleared": False, "reason": "Not owned or mounts active"}
    if is_state_corrupt(): return {"ok": False, "attempted": False, "vm_state": "unknown", "owned_cleared": False, "reason": "Persisted state corrupt; refusing shutdown"}
    if load_persisted_mounts(): return {"ok": False, "attempted": False, "vm_state": "unknown", "owned_cleared": False, "reason": "Persisted mounts remain"}
    if log_cb: log_cb("Shutting down WSL VM (owned by this session, zero mounts remain)...", "INFO")
    rc, _, _ = _run_cmd([_wsl_exe(), "--shutdown"], timeout=12.0)
    vstate = is_vmmem_running()
    vm_s = "stopped" if (rc == 0 and vstate is False) else ("running" if vstate is True else "unknown")
    cleared = vm_s == "stopped"
    if cleared: save_vmmem_owned(False)
    return {"ok": cleared, "attempted": True, "vm_state": vm_s, "owned_cleared": cleared, "reason": "WSL VM stopped" if cleared else "WSL VM state not confirmed stopped"}
# === 1.7 WMI STORAGE INVENTORY & PER-DEVICE RECOVERY RECONCILIATION ===
# Links MSFT_Volume to MSFT_Partition via DriveLetter and AccessPaths; reconciles live /proc/mounts per BUSID.
def _query_wmi_all() -> tuple[list[WindowsDiskRecord], list[WindowsPartitionRecord], list[WindowsVolumeRecord], dict[str, str], list[str], list[tuple[str, str]]]:
    sys_drive = (os.environ.get("SystemDrive") or "C:").strip().rstrip(":").upper()
    status = {"Disks": "failed", "Partitions": "failed", "Volumes": "failed", "SystemDrive": "ok" if sys_drive else "failed"}
    errors, disks, orphans, volumes, pnp_usb = [], [], [], [], []
    pythoncom.CoInitialize()
    try:
        loc = win32com.client.Dispatch("WbemScripting.SWbemLocator")
        stor, cim = loc.ConnectServer(".", "root\\Microsoft\\Windows\\Storage"), loc.ConnectServer(".", "root\\cimv2")
        pnp_map: dict[int, str] = {}
        try:
            for dd in cim.ExecQuery("SELECT Index, PNPDeviceID FROM Win32_DiskDrive"):
                if (idx := int(getattr(dd, "Index", -1))) >= 0 and (pnp := str(getattr(dd, "PNPDeviceID", "") or "").strip()): pnp_map[idx] = pnp
        except Exception as exc: errors.append(f"Win32_DiskDrive: {exc}")
        try:
            for ent in cim.ExecQuery("SELECT DeviceID, Name FROM Win32_PnPEntity WHERE DeviceID LIKE 'USB\\\\VID_%'"):
                if (did := str(getattr(ent, "DeviceID", "") or "").strip().upper()) and "&MI_" not in did: pnp_usb.append((did, str(getattr(ent, "Name", "") or "").strip()))
        except Exception as exc: errors.append(f"Win32_PnPEntity: {exc}")
        _dl = lambda v: chr(c).upper() if (isinstance(v, int) and 65 <= (c := v) <= 90) or (str(v or "").strip().rstrip(":").isdigit() and 65 <= (c := int(str(v).strip().rstrip(':'))) <= 90) else (t if len(t := str(v or "").strip().rstrip(":").upper()) == 1 and t.isalpha() else "")
        _np = lambda v: str(v or "").strip().rstrip("\\").lower()
        _DT = {0:"Unknown",1:"No Root Dir",2:"Removable",3:"Fixed",4:"Network",5:"CD-ROM",6:"RAM Disk"}
        vol_by_letter, vol_by_path = {}, {}
        try:
            for v in stor.ExecQuery("SELECT DriveLetter, FileSystemLabel, FileSystem, Size, SizeRemaining, Path, HealthStatus, DriveType FROM MSFT_Volume"):
                dl, vp, dtr = _dl(getattr(v, "DriveLetter", "")), str(getattr(v, "Path", "") or "").strip(), getattr(v, "DriveType", "")
                sr_raw = getattr(v, "SizeRemaining", None)
                vrec: WindowsVolumeRecord = {"DriveLetter": dl, "FileSystemLabel": str(getattr(v, "FileSystemLabel", "") or "").strip(), "FileSystem": str(getattr(v, "FileSystem", "") or "").strip(), "Size": int(getattr(v, "Size", 0) or 0), "SizeRemaining": int(sr_raw) if sr_raw is not None else None, "Path": vp, "HealthStatus": str(getattr(v, "HealthStatus", "") or "").strip(), "DriveType": _DT.get(int(dtr), str(dtr)) if str(dtr).isdigit() else str(dtr or "").strip(), "AssociationStatus": "unassociated"}
                volumes.append(vrec)
                if dl: vol_by_letter[dl] = vrec
                if np := _np(vp): vol_by_path[np] = vrec
            status["Volumes"] = "ok"
        except Exception as exc: errors.append(f"MSFT_Volume: {exc}")
        parts_by_disk: dict[int, list[WindowsPartitionRecord]] = {}
        try:
            for pt in stor.ExecQuery("SELECT DiskNumber, PartitionNumber, DriveLetter, AccessPaths, Offset, Size, GptType, MbrType, IsSystem, IsBoot, IsHidden, IsActive, IsOffline, IsReadOnly FROM MSFT_Partition"):
                dnum, dl = int(getattr(pt, "DiskNumber", -1)), _dl(getattr(pt, "DriveLetter", ""))
                aps = [str(a) for a in (getattr(pt, "AccessPaths", None) or []) if a]
                vref = vol_by_letter.get(dl) or next((vol_by_path[_np(ap)] for ap in aps if _np(ap) in vol_by_path), None)
                if vref: vref["AssociationStatus"] = "matched"
                pno, fs_s, lbl_s = int(getattr(pt, "PartitionNumber", 0) or 0), str((vref or {}).get("FileSystem") or ""), str((vref or {}).get("FileSystemLabel") or "")
                prec: WindowsPartitionRecord = {"DiskNumber": dnum, "PartitionNumber": pno, "Number": pno, "DriveLetter": dl, "AccessPaths": aps, "Offset": int(getattr(pt, "Offset", 0) or 0), "Size": int(getattr(pt, "Size", 0) or 0), "SizeRemaining": (vref or {}).get("SizeRemaining"), "GptType": str(getattr(pt, "GptType", "") or "").strip(), "MbrType": int(getattr(pt, "MbrType", 0) or 0), "FileSystem": fs_s, "FileSystemLabel": lbl_s, "VolumeLabel": lbl_s, "Volumes": [vref] if vref else [], **{k: bool(getattr(pt, k, False)) for k in ("IsSystem", "IsBoot", "IsHidden", "IsActive", "IsOffline", "IsReadOnly")}}
                prec["PartitionType"] = partition_type_label(prec)
                parts_by_disk.setdefault(dnum, []).append(prec)
            status["Partitions"] = "ok"
        except Exception as exc: errors.append(f"MSFT_Partition: {exc}")
        try:
            for d in stor.ExecQuery("SELECT Number, UniqueId, FriendlyName, Model, SerialNumber, BusType, PartitionStyle, Size, IsOffline, IsReadOnly, IsSystem, IsBoot, HealthStatus FROM MSFT_Disk"):
                num, bt, ps = int(getattr(d, "Number", -1)), int(getattr(d, "BusType", 0) or 0), int(getattr(d, "PartitionStyle", 0) or 0)
                plist = sorted(parts_by_disk.pop(num, []), key=lambda x: x["PartitionNumber"])
                fn = str(getattr(d, "FriendlyName", "") or "").strip()
                inc = [k for k in ("Partitions", "Volumes", "SystemDrive") if status.get(k) != "ok"]
                disks.append({"Number": num, "UniqueId": str(getattr(d, "UniqueId", "") or "").strip(), "PNPDeviceID": pnp_map.get(num, ""), "FriendlyName": fn, "SystemDeviceName": fn, "Model": str(getattr(d, "Model", "") or "").strip(), "SerialNumber": _clean_serial(getattr(d, "SerialNumber", "")), "BusType": _BUS_MAP.get(bt, f"Bus-{bt}"), "PartitionStyle": {1: "MBR", 2: "GPT"}.get(ps, "RAW"), "Size": int(getattr(d, "Size", 0) or 0), "IsCurrentSystemDriveDisk": any(pt["DriveLetter"] == sys_drive for pt in plist if pt["DriveLetter"]), "HealthStatus": str(getattr(d, "HealthStatus", "") or "").strip(), "StorageInventoryComplete": not inc, "StorageInventoryIncompleteSources": inc, "PartitionQueryStatus": status["Partitions"], "VolumeQueryStatus": status["Volumes"], "Partitions": plist, **{k: bool(getattr(d, k, False)) for k in ("IsOffline", "IsReadOnly", "IsSystem", "IsBoot")}})
            status["Disks"] = "ok"
            for rem in parts_by_disk.values(): orphans.extend(rem)
        except Exception as exc: errors.append(f"MSFT_Disk: {exc}")
    finally: pythoncom.CoUninitialize()
    return disks, orphans, volumes, status, errors, pnp_usb
def _list_usbip_endpoints() -> tuple[list[UsbIpEndpointRecord], Optional[str]]:
    try: exe = _usbipd_exe()
    except RuntimeError as exc: return [], str(exc)
    rc, out, err = _run_cmd([exe, "list"], timeout=10.0)
    if rc != 0: return [], f"usbipd list failed ({rc}): {err.strip() or out.strip()}"
    return _parse_usbipd_list(out), None
def _live_wsl_sd_mounts(distro: str) -> dict[str, dict[str, str]]:
    if not distro or is_vmmem_running() is not True: return {}
    py_fm = """import glob, json, os, re; res = {}
for ln in open('/proc/mounts'):
 p = ln.split()
 if len(p) >= 2 and p[1].startswith('/mnt/wsl/wsl-sd/'):
  dev = p[0]; bn = os.path.basename(dev); base = re.sub(r'p?\\d+$', '', bn); vp = ser = ''; sp = os.path.realpath(f'/sys/block/{base}/device')
  for _ in range(10):
   if os.path.exists(f'{sp}/idVendor') and os.path.exists(f'{sp}/idProduct'):
    vp = open(f'{sp}/idVendor').read().strip().lower() + ':' + open(f'{sp}/idProduct').read().strip().lower()
    ser = open(f'{sp}/serial').read().strip() if os.path.exists(f'{sp}/serial') else ''; break
   np = os.path.dirname(sp)
   if np == sp: break
   sp = np
  res[p[1]] = {'dev': dev, 'vid_pid': vp, 'serial': ser}
print(json.dumps(res))"""
    rc, out, _ = _wsl_root_ns_python(distro, py_fm, "", timeout=6.0)
    if rc != 0 or not out.strip(): return {}
    try: return json.loads(out.strip().splitlines()[-1])
    except Exception: return {}
def _reconcile_persisted_mounts(eps, log_cb=None):
    saved = load_persisted_mounts()
    att = {str(e.get("busid") or e.get("BusId") or ""): e for e in eps if str(e.get("state") or e.get("State") or "").lower().startswith("attached")}
    if not eps: return [dict(r) for r in saved]
    if not saved and not att: return []
    cache = {}
    live = lambda d: cache[d] if d in cache else cache.setdefault(d, _live_wsl_sd_mounts(d))
    kept = []
    for rec in saved:
        bid, dis = str(rec.get("bus_id") or ""), str(rec.get("distro") or "")
        lm = live(dis); devs = set(rec.get("mounted_devices") or rec.get("linux_devices") or [])
        lps = [mp for mp in (rec.get("mounted_paths") or []) if mp in lm and (not devs or lm[mp].get("dev") in devs)]
        if bid not in att and not lps and rec.get("status") != "pending_cleanup":
            save_one_mount(rec, remove=True); continue
        u = dict(rec); u["recovered"] = True; u["recovery_source"] = "settings_and_live"; u["usbip_detach_state"] = "attached" if bid in att else "detached"
        if lps: u["mounted_paths"] = lps
        save_one_mount(u, remove=False); kept.append(u)
    known = {str(r.get("bus_id") or "") for r in kept}
    untr = {b: e for b, e in att.items() if b not in known}
    if untr:
        dis = str(load_persisted_settings().get("last_distro") or "") or ((lambda r: r[1] or (r[0][0] if r[0] else ""))(get_wsl_distros()))
        lm = live(dis)
        for bid, ep in untr.items():
            vp, ser = str(ep.get("vid_pid") or ""), _clean_serial(ep.get("serial") or "")
            same = [e for e in untr.values() if str(e.get("vid_pid") or "") == vp]
            mps = [mp for mp, info in lm.items() if vp and info.get("vid_pid") == vp and ((ser and _clean_serial(info.get("serial")) == ser) or (len(same) == 1 and not ser))]
            devs = sorted({lm[mp]["dev"] for mp in mps})
            rec = {"bus_id": bid, "distro": dis, "disk_key": "", "disk_number": -1, "disk_name": str(ep.get("description") or "USB Storage"), "vid_pid": vp, "serial": ser, "usb_instance_id": str(ep.get("instance_id") or ""), "read_only": False, "mounted_paths": sorted(mps), "mounted_devices": devs, "linux_devices": devs, "mounted_part_numbers": [], "path_to_device": {mp: lm[mp]["dev"] for mp in mps}, "mount_stats": {}, "usbip_detach_state": "attached", "match_confidence": "unconfirmed", "stage2_verified": False, "status": "active", "cleanup_reason": "", "disk_snapshot": {"FriendlyName": str(ep.get("description") or "USB Storage"), "Number": -1}, "keepalive_pid": None, "mounted_at": time.time(), "recovered": True, "recovery_source": "live_proc_mounts"}
            save_one_mount(rec, remove=False); kept.append(rec)
    return kept
def get_full_inventory(log_cb: Optional[Callable[..., None]] = None, status_cb: Optional[Callable[..., None]] = None) -> InventorySnapshot:
    if status_cb: status_cb("Scanning Windows disks, partitions, volumes, and USB/IP endpoints...")
    disks, orphans, volumes, status, errors, pnp_usb = _query_wmi_all()
    eps, usb_err = _list_usbip_endpoints()
    if usb_err: errors.append(usb_err)
    _enrich_usbip_endpoints(eps, pnp_usb)
    for err in errors:
        if log_cb: log_cb(err, "WARN")
    recovered = _reconcile_persisted_mounts(eps, log_cb)
    return {"disks": disks, "orphan_partitions": orphans, "volumes": volumes, "storage_query_status": status, "storage_query_errors": errors, "usbip_endpoints": eps, "usb_devices": eps, "usbip_available": usb_err is None, "usbip_error": usb_err or "", "wmi_errors": list(errors), "recovered_mounts": recovered, "recovered": recovered}
# === 1.8 STAGE 1: CFGMGR32 PNP PARENT-CHAIN DEVICE MATCHING ===
# Walks CM_Get_Parent from Win32_DiskDrive to USB\VID_xxxx&PID_xxxx. Multi-LUN card readers stay ambiguous until Stage 2.
def identify_all_devices(log_cb: Optional[Callable[..., None]] = None, status_cb: Optional[Callable[..., None]] = None, disks: Optional[list[WindowsDiskRecord]] = None, usb_devices: Optional[list[UsbIpEndpointRecord]] = None) -> DiskMatchMap:
    if status_cb: status_cb("Matching Windows disks to USB/IP BUSIDs via CfgMgr32 PnP parent chains...")
    results: DiskMatchMap = {}; eps = usb_devices or []; bus_owners: dict[str, list[str]] = {}
    for disk in disks or []:
        dk = disk_key(disk); chain = _cm_parent_chain(str(disk.get("PNPDeviceID") or "").strip())
        usb_anc = [n for n in chain if n.upper().startswith("USB\\VID_") and "&MI_" not in n.upper()] or [n for n in chain if n.upper().startswith("USB\\VID_")]
        if not usb_anc: continue
        cand_ids = {usb_anc[0].upper(), usb_anc[-1].upper()}
        vp = _extract_vid_pid(usb_anc[-1]) or _extract_vid_pid(usb_anc[0])
        d_ser = _clean_serial(disk.get("SerialNumber")) or _extract_usb_serial_from_pnp(usb_anc[-1])
        exact_eps = [e for e in eps if str(e.get("instance_id") or e.get("InstanceId") or "").upper() in cand_ids and e.get("match_confidence") != "ambiguous"]
        if len(exact_eps) == 1:
            ep = exact_eps[0]; e_ser = _clean_serial(ep.get("serial"))
            if d_ser and e_ser and d_ser != e_ser: results[dk] = {"busid": "", "vid_pid": vp, "serial": d_ser, "instance_id": usb_anc[-1].upper(), "usb_transport_proven": True, "confidence": "ambiguous", "reason": "Serial mismatch between Windows disk and USB endpoint"}; continue
            bid = str(ep.get("busid") or ep.get("BusId")); bus_owners.setdefault(bid, set()).add(usb_anc[-1].upper())
            results[dk] = {"busid": bid, "vid_pid": vp, "serial": d_ser or e_ser, "instance_id": str(ep.get("instance_id") or usb_anc[-1].upper()), "usb_transport_proven": True, "confidence": "exact", "reason": str(ep.get("description") or "Exact PnP chain match")}; continue
        vp_eps = [e for e in eps if str(e.get("vid_pid") or e.get("VidPid") or "") == vp] if vp else []
        if len(vp_eps) == 1 and vp_eps[0].get("match_confidence") != "ambiguous":
            ep = vp_eps[0]; bid = str(ep.get("busid") or ep.get("BusId")); bus_owners.setdefault(bid, set()).add(usb_anc[-1].upper())
            results[dk] = {"busid": bid, "vid_pid": vp, "serial": d_ser, "instance_id": usb_anc[-1].upper(), "usb_transport_proven": True, "confidence": "unconfirmed", "reason": str(ep.get("description") or "Single VID:PID candidate (unconfirmed)")}
        elif len(vp_eps) > 1 or len(exact_eps) > 1:
            results[dk] = {"busid": "", "vid_pid": vp, "serial": d_ser, "instance_id": usb_anc[-1].upper(), "usb_transport_proven": True, "confidence": "ambiguous", "reason": "Multiple USB/IP endpoints share VID:PID"}
        else:
            results[dk] = {"busid": "", "vid_pid": vp, "serial": d_ser, "instance_id": usb_anc[-1].upper(), "usb_transport_proven": True, "confidence": "none", "reason": "No matching USB/IP endpoint"}
    for bid, dks in bus_owners.items():
        if len(dks) > 1:
            dks = [k for k, v in results.items() if v.get('busid') == bid]
            for dk in dks: results[dk]["busid"] = ""; results[dk]["confidence"] = "ambiguous"; results[dk]["reason"] = "Multiple Windows disks map to same USB/IP endpoint"
    if log_cb: log_cb(f"PnP matching evaluated {len(results)} USB/SD disk(s).", "INFO")
    return results
# === 1.9 STAGE 2: WSL BLOCK-DEVICE VERIFICATION & 3-TIER MOUNT ===
# Captures pre-attach lsblk baseline, verifies new USB block device (VID:PID/serial/size), mounts rw/ro/skip with rollback.
def _wsl_block_inventory(distro: str) -> Optional[dict[str, dict[str, Any]]]:
    py_inv = """import glob, json, os, subprocess
r = subprocess.run(['lsblk', '-J', '-b', '-o', 'NAME,PATH,TYPE,SIZE,FSTYPE,LABEL,TRAN,PARTN'], capture_output=True, text=True)
if r.returncode != 0 or not r.stdout.strip(): raise RuntimeError(r.stderr.strip() or 'lsblk failed')
def usb_meta(bn):
 sp = os.path.realpath(f'/sys/block/{bn}/device'); hctl = os.path.basename(sp); vp = ser = busp = ''
 for _ in range(12):
  if os.path.exists(f'{sp}/idVendor') and os.path.exists(f'{sp}/idProduct'):
   vp = open(f'{sp}/idVendor').read().strip().lower() + ':' + open(f'{sp}/idProduct').read().strip().lower()
   ser = open(f'{sp}/serial').read().strip() if os.path.exists(f'{sp}/serial') else ''; busp = os.path.basename(sp); break
  np = os.path.dirname(sp)
  if np == sp: break
  sp = np
 return vp, ser, busp, hctl
out = {}
for d in json.loads(r.stdout).get('blockdevices') or []:
 path = d.get('path') or ''; bn = os.path.basename(path)
 if not path: continue
 vp, ser, busp, hctl = usb_meta(bn)
 kids = []
 def walk(ch):
  for c in ch or []:
   if c.get('type') == 'part': kids.append(c)
   walk(c.get('children'))
 walk(d.get('children'))
 out[path] = {'path': path, 'name': bn, 'type': d.get('type') or '', 'size': int(d.get('size') or 0), 'fstype': d.get('fstype') or '', 'label': d.get('label') or '', 'tran': d.get('tran') or '', 'vid_pid': vp, 'serial': ser, 'usb_bus_path': busp, 'hctl': hctl, 'parts': kids}
print(json.dumps(out))"""
    rc, out, _ = _wsl_exec(distro, ["python3", "-c", py_inv], timeout=10.0)
    if rc != 0 or not out.strip(): return None
    try: return json.loads(out.strip().splitlines()[-1])
    except Exception: return None
def _slug(text: str) -> str: return re.sub(r"[^A-Za-z0-9._-]+", "-", (text or "").strip()).strip("-._")[:48] or "sd-disk"
def _usbipd_state_devices() -> list[dict[str, Any]]:
    try:
        rc, out, _ = _run_cmd([_usbipd_exe(), "state"], timeout=8.0)
        data = json.loads(out) if rc == 0 and out.strip() else {}
        return data["Devices"] if isinstance(data, dict) and isinstance(data.get("Devices"), list) else []
    except Exception: return []
def close_explorer_paths(needles: list[str]) -> None:
    if os.name != "nt" or not needles: return
    try:
        import urllib.parse; pythoncom.CoInitialize()
        targets = [n.replace("/", "\\").rstrip("\\").casefold() for n in needles if n]
        sh = win32com.client.Dispatch("Shell.Application")
        for w in list(sh.Windows()):
            try:
                if any(t in urllib.parse.unquote(str(getattr(w, "LocationURL", "") or "")).replace("/", "\\").casefold() for t in targets): w.Quit()
            except Exception: pass
    except Exception: pass
_NON_STORAGE_KW = ("keyboard","mouse","hid","audio","headset","webcam","camera","bluetooth","wi-fi","wifi","wlan","ethernet","fingerprint","smartcard")
_RW_FS = {"ext2","ext3","ext4","btrfs","xfs","f2fs","vfat","fat","msdos","exfat","ntfs","ntfs3"}
_RO_FS = {"iso9660","udf","hfsplus"}
def attach_and_mount(log_cb: Optional[Callable[..., None]], status_cb: Optional[Callable[..., None]], disk: WindowsDiskRecord, bus_id: str, distro: str, read_only: bool = False, mount_name: Optional[str] = None, match_record: Optional[DiskMatchRecord] = None, usb_identity: Optional[UsbIpEndpointRecord] = None) -> MountedSessionRecord:
    if not is_admin(): raise RuntimeError("Administrator privileges are required to bind and attach USB devices.")
    if not distro: raise RuntimeError("No target WSL distribution selected.")
    if not re.fullmatch(r"\d+-\d+(?:\.\d+)*", (bus_id or "").strip()): raise RuntimeError(f"Invalid BUSID format: {bus_id}")
    if blk := disk_usb_attach_block_reason(disk, {disk_key(disk): match_record} if match_record else None, allow_manual_busid=True): raise RuntimeError(blk)
    eps, usb_err = _list_usbip_endpoints()
    ep = dict(usb_identity) if isinstance(usb_identity, dict) else {}
    if usb_err is None:
        live_ep = next((e for e in eps if str(e.get("busid") or e.get("BusId")) == bus_id), None)
        if live_ep is None: raise RuntimeError(f"BUSID {bus_id} not found in usbipd list.")
        ep = dict(live_ep)
        st_low = str(ep.get("state") or "").lower()
        if st_low.startswith("attached") and not any(str(r.get("bus_id")) == bus_id for r in load_persisted_mounts()): raise RuntimeError(f"BUSID {bus_id} is already attached.")
        desc_low = str(ep.get("description") or "").lower()
        if any(w in desc_low for w in _NON_STORAGE_KW): raise RuntimeError(f"Refusing non-storage USB device ({ep.get('description')}).")
    pnp_vp = _extract_vid_pid(str(disk.get("PNPDeviceID") or "")) or str((match_record or {}).get("vid_pid") or "")
    ep_vp = str(ep.get("vid_pid") or "")
    if pnp_vp and ep_vp and pnp_vp != ep_vp: raise RuntimeError(f"Conflicting VID:PID between disk ({pnp_vp}) and endpoint ({ep_vp}).")
    exp_vp = ep_vp or pnp_vp
    if not exp_vp: raise RuntimeError("Refusing attach: no trustworthy expected VID:PID available.")
    d_ser = _clean_serial(disk.get("SerialNumber")) or _extract_usb_serial_from_pnp(str(disk.get("PNPDeviceID") or ""))
    e_ser = _clean_serial(ep.get("serial"))
    if d_ser and e_ser and d_ser != e_ser: raise RuntimeError(f"Conflicting serial between disk ({d_ser}) and endpoint ({e_ser}).")
    exp_ser = d_ser or e_ser; exp_size = int(disk.get("Size") or 0)
    ka_pid = ensure_wsl_keepalive(distro, log_cb)
    baseline = _wsl_block_inventory(distro)
    if baseline is None: raise RuntimeError("Failed to capture WSL block-device baseline before usbipd attach.")
    exe = _usbipd_exe(); st_now = str(ep.get("state") or "").lower()
    if st_now in {"not shared", "", "unknown"}:
        rc, out, err = _run_cmd([exe, "bind", "--busid", bus_id], timeout=15.0)
        if rc != 0 and "already shared" not in (err + out).lower(): raise RuntimeError(f"usbipd bind failed: {err.strip() or out.strip()}")
    if not st_now.startswith("attached"):
        if status_cb: status_cb(f"Attaching BUSID {bus_id} to {distro}...")
        rc, out, err = _run_cmd([exe, "attach", "--wsl", "--busid", bus_id], timeout=20.0)
        if rc != 0 and "not shared" in (err + out).lower():
            _run_cmd([exe, "bind", "--busid", bus_id], timeout=15.0)
            rc, out, err = _run_cmd([exe, "attach", "--wsl", "--busid", bus_id], timeout=20.0)
        if rc != 0 and "used by windows" in (err + out).lower():
            dls = [str(x).strip().rstrip(":") + ":" for pt in (disk.get("Partitions") or []) for x in ([v.get("DriveLetter") for v in (pt.get("Volumes") or [])] + [pt.get("DriveLetter")]) if str(x or "").strip()]
            close_explorer_paths(dls); time.sleep(0.6)
            rc, out, err = _run_cmd([exe, "attach", "--wsl", "--busid", bus_id], timeout=20.0)
        if rc != 0 and "already attached" not in (err + out).lower(): raise RuntimeError(f"usbipd attach failed: {err.strip() or out.strip()}")
    def _abort_detach(reason: str) -> None:
        if log_cb: log_cb(reason, 'ERROR')
        d_rc, d_out, d_err = _run_cmd([exe, "detach", "--busid", bus_id], timeout=15.0)
        if d_rc != 0 and "not attached" not in (d_err + d_out).lower():
            save_pending_cleanup({"bus_id": bus_id, "distro": distro, "disk_key": disk_key(disk), "disk_number": int(disk.get("Number", -1)), "disk_name": str(disk.get("FriendlyName") or ""), "vid_pid": exp_vp, "serial": exp_ser, "usb_instance_id": str(ep.get("instance_id") or ""), "read_only": bool(read_only), "mounted_paths": [], "mounted_devices": [], "mounted_part_numbers": [], "path_to_device": {}, "mount_stats": {}, "usbip_detach_state": "attached", "match_confidence": str((match_record or {}).get("confidence") or "manual"), "stage2_verified": False, "disk_snapshot": dict(disk), "keepalive_pid": ka_pid, "mounted_at": time.time()}, reason)
        raise RuntimeError(reason)
    if status_cb: status_cb("Verifying newly attached USB block device in WSL (Stage 2)...")
    deadline = time.monotonic() + 20.0; matched_dev = None
    while time.monotonic() < deadline:
        cur_inv = _wsl_block_inventory(distro) or {}
        new_usb = [v for k, v in cur_inv.items() if k not in baseline and (str(v.get("tran")).lower() == "usb" or v.get("vid_pid"))]
        cands = [v for v in new_usb if v.get("vid_pid") == exp_vp and int(v.get("size") or 0) > 0 and (exp_size <= 0 or int(v.get("size") or 0) == exp_size) and (not exp_ser or _clean_serial(v.get("serial")) == exp_ser)]
        if len(cands) == 1:
            cand = cands[0]
            if (exp_ser or (exp_size > 0 and int(cand.get("size") or 0) == exp_size)) and (cand.get('parts') or cand.get('fstype') or time.monotonic() + 1.0 >= deadline): matched_dev = cand; break
        elif len(cands) > 1: _abort_detach("Stage 2 refused: multiple indistinguishable USB block devices appeared.")
        time.sleep(0.15)
    if matched_dev is None: _abort_detach("Stage 2 refused: no uniquely verified USB block device matched expected VID:PID/serial/size.")
    raw_parts = matched_dev.get("parts") or []
    targets = raw_parts if raw_parts else ([matched_dev] if matched_dev.get("fstype") else [])
    if not targets: _abort_detach("No partitions or filesystem found on verified USB block device.")
    base_slug = _slug(mount_name or str(disk.get("FriendlyName") or "disk-" + str(disk.get("Number", 0))))
    cfg = {"root": WSL_MOUNT_ROOT, "slug": base_slug, "custom": bool((mount_name or "").strip()), "ro": bool(read_only), "rw_fs": sorted(_RW_FS), "ro_fs": sorted(_RO_FS), "targets": targets}
    py_mnt = """import json, os, re, subprocess, sys, time
cfg = json.loads(sys.argv[1])
root, slug, ro = cfg['root'], cfg['slug'], cfg['ro']
rw_fs, ro_fs = set(cfg['rw_fs']), set(cfg['ro_fs'])
mounted, skipped, stats, used = [], {}, {}, set()
def rollback(msg):
 ok_all = True
 for item in reversed(mounted):
  td = item[2]
  subprocess.run(['umount', td], check=False)
  if subprocess.run(['findmnt', '-M', td], capture_output=True).returncode == 0: ok_all = False
  else: subprocess.run(['rmdir', '--ignore-fail-on-non-empty', td], check=False)
 print(json.dumps({'ok': False, 'error': msg, 'rollback_ok': ok_all, 'mounted': mounted}))
 sys.exit(0)
for idx, n in enumerate(cfg['targets'], 1):
 path = n.get('path') or ''; fs = str(n.get('fstype') or '').strip().lower()
 if not fs and n.get('type') == 'part':
  fs = subprocess.run(['blkid', '-p', '-o', 'value', '-s', 'TYPE', path], capture_output=True, text=True).stdout.strip().lower()
 pno_s = str(n.get('partn') or '').strip()
 if not pno_s.isdigit():
  bn = os.path.basename(path); sp = f'/sys/class/block/{bn}/partition'
  pno_s = open(sp).read().strip() if os.path.exists(sp) else '0'
 pno = int(pno_s) if pno_s.isdigit() else 0
 if fs not in rw_fs and fs not in ro_fs:
  if pno > 0: skipped[str(pno)] = {'path': path, 'fs': fs, 'reason': f'Not mounted (unsupported: {fs})' if fs else 'Not mounted (no filesystem)'}
  continue
 pno_s = str(n.get('partn') or '').strip()
 if not pno_s.isdigit():
  bn = os.path.basename(path); sp = f'/sys/class/block/{bn}/partition'
  pno_s = open(sp).read().strip() if os.path.exists(sp) else '0'
 pno = int(pno_s) if pno_s.isdigit() else 0
 raw_l = '' if cfg.get('custom') else (str(n.get('label') or '').strip() or subprocess.run(['blkid', '-o', 'value', '-s', 'LABEL', path], capture_output=True, text=True).stdout.strip())
 cln_l = re.sub(r'[^A-Za-z0-9._-]+', '-', raw_l).strip('-._')[:48]
 b_nm = cln_l if cln_l else (f'{slug}-p{pno or idx}' if len(cfg['targets']) > 1 else slug)
 td = f'{root}/{b_nm}'
 if td in used or os.path.ismount(td): td = f'{root}/{b_nm}-p{pno or idx}'
 used.add(td)
 use_ro = ro or (fs in ro_fs)
 opts = ['ro' if use_ro else 'rw'] + (['uid=1000', 'gid=1000', 'umask=022'] if fs in ('vfat','fat','msdos','exfat','ntfs','ntfs3') else [])
 for _ in range(30):
  if os.path.exists(path): break
  time.sleep(0.1)
 try:
  subprocess.run(['mkdir', '-p', td], check=True)
  subprocess.run(['mount', '-o', ','.join(opts), '-t', fs, path, td], check=True)
  subprocess.run(['findmnt', '-M', td], check=True)
  v = os.statvfs(td); stats[td] = {'total_bytes': v.f_blocks * v.f_frsize, 'free_bytes': v.f_bavail * v.f_frsize}
  mounted.append([path, fs, td, pno])
 except Exception as exc: rollback(f'Mount failed on {path}: {exc}')
if not mounted: rollback('Zero supported partitions could be mounted.')
print(json.dumps({'ok': True, 'mounted': mounted, 'skipped': skipped, 'stats': stats}))"""
    rc, out, err = _wsl_root_ns_python(distro, py_mnt, json.dumps(cfg), timeout=20.0)
    if rc != 0 or not out.strip(): _abort_detach(f"WSL mount probe failed: {err.strip() or out.strip()}")
    res_obj = json.loads(out.strip().splitlines()[-1])
    if not res_obj.get("ok"):
        rem_m = res_obj.get("mounted") or []
        if res_obj.get("rollback_ok"): _abort_detach(str(res_obj.get("error") or "Mount failed"))
        save_pending_cleanup({"bus_id": bus_id, "distro": distro, "disk_key": disk_key(disk), "disk_number": int(disk.get("Number", -1)), "disk_name": str(disk.get("FriendlyName") or ""), "vid_pid": exp_vp, "serial": exp_ser, "usb_instance_id": str(ep.get("instance_id") or ""), "read_only": bool(read_only), "mounted_paths": [x[2] for x in rem_m], "mounted_devices": [x[0] for x in rem_m], "mounted_part_numbers": [int(x[3]) for x in rem_m], "path_to_device": {x[2]: x[0] for x in rem_m}, "mount_stats": {}, "usbip_detach_state": "attached", "match_confidence": str((match_record or {}).get("confidence") or "manual"), "stage2_verified": True, "disk_snapshot": dict(disk), "keepalive_pid": ka_pid, "mounted_at": time.time()}, f"Rollback incomplete: {res_obj.get('error')}")
        raise RuntimeError(f"Mount failed and rollback left active mounts: {res_obj.get('error')}")
    specs = res_obj.get("mounted") or []; skip_obj = dict(res_obj.get("skipped") or {}); stats_obj = dict(res_obj.get("stats") or {})
    if log_cb:
        for k_p, v_s in sorted(skip_obj.items(), key=lambda x: int(x[0])):
            log_cb(f"Skipped Partition {k_p} ({v_s.get('path','')}): {v_s.get('reason','')}.", "INFO")
    m_paths = [x[2] for x in specs]; m_devs = [x[0] for x in specs]; m_pnums = [int(x[3]) for x in specs]
    inst_id = str(ep.get("instance_id") or "")
    if not inst_id:
        live_st = next((d for d in _usbipd_state_devices() if str(d.get("BusId") or "") == bus_id), {})
        inst_id = str(live_st.get("InstanceId") or "")
    entry: MountedSessionRecord = {"bus_id": bus_id, "distro": distro, "disk_key": disk_key(disk), "disk_number": int(disk.get("Number", -1)), "disk_name": str(disk.get("FriendlyName") or ""), "vid_pid": exp_vp, "serial": exp_ser, "usb_instance_id": inst_id, "read_only": bool(read_only), "mounted_paths": m_paths, "mounted_devices": m_devs, "linux_devices": m_devs, "mounted_part_numbers": m_pnums, "path_to_device": dict(zip(m_paths, m_devs)), "skipped_parts": skip_obj, "mount_stats": stats_obj, "mounted_stats": stats_obj, "usbip_detach_state": "attached", "match_confidence": str((match_record or {}).get("confidence") or "manual"), "stage2_verified": True, "status": "active", "cleanup_reason": "", "disk_snapshot": dict(disk), "keepalive_pid": ka_pid, "mounted_at": time.time()}
    save_one_mount(entry, remove=False)
    return entry
# === 1.10 FLUSH, PRE/POST FINDMNT UNMOUNT, PNP EJECT & WSL STOP ===
# Verifies mount source via findmnt before/after umount, detaches USB/IP, and retries CM_Request_Device_EjectW on vetoes.
def _is_valid_child_mount(mp: str) -> bool:
    pp = PurePosixPath(str(mp or ""))
    return pp.is_absolute() and pp.parent == PurePosixPath(WSL_MOUNT_ROOT) and pp.name not in {"", ".", ".."}
def flush_writes(log_cb: Optional[Callable[..., None]], status_cb: Optional[Callable[..., None]], session: MountedSessionRecord, distro: str = "") -> dict[str, Any]:
    td = distro or str(session.get("distro") or "")
    paths = [str(p) for p in (session.get("mounted_paths") or []) if p]
    if status_cb: status_cb(f"Flushing pending writes in {td}...")
    py_s = "import json, subprocess, sys; failed = [p for p in json.loads(sys.argv[1]) if subprocess.run(['sync', '-f', p]).returncode != 0]; r = subprocess.run(['sync']); sys.exit('Failed paths: ' + ', '.join(failed)) if failed else (sys.exit('global sync failed') if r.returncode != 0 else None)"
    rc, out, err = _wsl_root_ns_python(td, py_s, json.dumps(paths), timeout=20.0)
    if rc != 0: raise RuntimeError(f"sync failed: {err.strip() or out.strip()}")
    if log_cb: log_cb("Filesystem buffers flushed.", "INFO")
    return {"ok": True, "flushed_paths": paths}
def safe_unmount(log_cb: Optional[Callable[..., None]], status_cb: Optional[Callable[..., None]], session: MountedSessionRecord, distro: str = "") -> dict[str, Any]:
    td = distro or str(session.get("distro") or ""); bid = str(session.get("bus_id") or "")
    paths = [str(p) for p in (session.get("mounted_paths") or []) if p]
    for mp in paths:
        if not _is_valid_child_mount(mp): raise RuntimeError(f"Refusing invalid mount path: {mp}")
    flush_writes(log_cb, status_cb, session, td)
    if paths:
        p2d = dict(session.get("path_to_device") or {})
        devs = set(session.get("mounted_devices") or session.get("linux_devices") or [])
        py_u = """import json, subprocess, sys
cfg = json.loads(sys.argv[1])
for p in cfg['paths']:
 r = subprocess.run(['findmnt', '-n', '-o', 'SOURCE', '-M', p], capture_output=True, text=True)
 if r.returncode != 0: continue
 src = r.stdout.strip(); exp = cfg['p2d'].get(p, '')
 if (exp and src != exp) or (not exp and cfg['devs'] and src not in cfg['devs']): sys.exit(f'Source mismatch on {p}: {src}')
 subprocess.run(['umount', p], check=True)
 if subprocess.run(['findmnt', '-M', p], capture_output=True).returncode == 0: sys.exit(f'Still mounted: {p}')
 subprocess.run(['rmdir', '--ignore-fail-on-non-empty', p], check=False)"""
        rc, out, err = _wsl_root_ns_python(td, py_u, json.dumps({"paths": paths, "p2d": p2d, "devs": sorted(devs)}), timeout=20.0)
        if rc != 0: raise RuntimeError(f"umount failed: {err.strip() or out.strip()}")
    d_state, warn = "detached", ""
    if bid:
        eps, u_err = _list_usbip_endpoints()
        live = next((e for e in eps if str(e.get("busid") or e.get("BusId")) == bid), None) if u_err is None else None
        if u_err is None and (live is None or not str(live.get("state") or "").lower().startswith("attached")): d_state = "detached"
        else:
            rc, out, err = _run_cmd([_usbipd_exe(), "detach", "--busid", bid], timeout=15.0)
            if rc == 0 or "not attached" in (err + out).lower(): d_state = "detached"
            elif u_err is not None: d_state, warn = "unknown", f"USB/IP detach state unknown ({err.strip() or out.strip()})"
            else: raise RuntimeError(f"usbipd detach failed: {err.strip() or out.strip()}")
    if d_state == "detached":
        stop_wsl_keepalive(td, session.get("keepalive_pid"), log_cb); save_one_mount(session, remove=True)
    else:
        upd = dict(session); upd["mounted_paths"] = []; upd["usbip_detach_state"] = "unknown"; save_one_mount(upd, remove=False)
    return {"ok": d_state == "detached", "bus_id": bid, "unmounted_paths": paths, "usbip_detach_state": d_state, "warning": warn}
def safe_eject(log_cb: Optional[Callable[..., None]], status_cb: Optional[Callable[..., None]], session: MountedSessionRecord, distro: str = "", disk: Optional[WindowsDiskRecord] = None) -> dict[str, Any]:
    um = safe_unmount(log_cb, status_cb, session, distro)
    bid = str(um.get("bus_id") or session.get("bus_id") or "")
    if not um.get("ok"): return {"ok": False, "bus_id": bid, "usbip_detach_state": str(um.get("usbip_detach_state") or "unknown"), "windows_ejected": False, "eject_message": str(um.get("warning") or "Skipped eject because USB/IP detachment was not confirmed.")}
    snap = (disk if isinstance(disk, dict) else None) or (session.get("disk_snapshot") if isinstance(session.get("disk_snapshot"), dict) else {})
    inst_id = str(session.get("usb_instance_id") or snap.get("PNPDeviceID") or "")
    if not inst_id and bid:
        pnp_usb = _query_wmi_all()[5]; t_end = time.monotonic() + 3.0
        while time.monotonic() < t_end and not inst_id:
            eps_e, _ = _list_usbip_endpoints(); _enrich_usbip_endpoints(eps_e, pnp_usb)
            inst_id = str(next((e.get("instance_id") for e in eps_e if str(e.get("busid") or e.get("BusId")) == bid), "") or "")
            if not inst_id: time.sleep(0.25)
    if not inst_id: return {"ok": False, "bus_id": bid, "usbip_detach_state": "detached", "windows_ejected": False, "eject_message": "Detached from WSL, but no Windows PnP InstanceId was available to eject."}
    devinst, deadline = 0, time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if devinst := _cm_locate_devnode(inst_id): break
        time.sleep(0.25)
    if not devinst: return {"ok": False, "bus_id": bid, "usbip_detach_state": "detached", "windows_ejected": False, "eject_message": f"Detached from WSL, but Windows PnP node not found: {inst_id}"}
    rc, veto_t, veto_n = 0, PNP_VETO_TYPE(0), ctypes.create_unicode_buffer(MAX_DEVICE_ID_LEN + 1)
    for attempt in range(6):
        if status_cb and attempt == 0: status_cb("Requesting Windows PnP safe eject...")
        veto_t, veto_n = PNP_VETO_TYPE(0), ctypes.create_unicode_buffer(MAX_DEVICE_ID_LEN + 1)
        rc = _CFGMGR32.CM_Request_Device_EjectW(devinst, ctypes.byref(veto_t), veto_n, MAX_DEVICE_ID_LEN, 0)
        if rc == CR_SUCCESS: return {"ok": True, "bus_id": bid, "usbip_detach_state": "detached", "windows_ejected": True, "eject_message": "Safely ejected."}
        if rc != 0x17 or attempt == 5: break
        time.sleep(0.25)
    return {"ok": False, "bus_id": bid, "usbip_detach_state": "detached", "windows_ejected": False, "eject_message": f"Windows safe-eject vetoed (code=0x{rc:X}, veto={veto_t.value}: {veto_n.value})."}
def stop_wsl_vm(log_cb: Optional[Callable[..., None]] = None, status_cb: Optional[Callable[..., None]] = None, entries: Optional[list[MountedSessionRecord]] = None) -> dict[str, Any]:
    ents = [dict(e) for e in (entries if entries is not None else load_persisted_mounts()) if isinstance(e, dict)]
    rem_mounts = 0; bad_detach = False
    for e in ents:
        dis, paths, bid = str(e.get("distro") or ""), [str(x) for x in (e.get("mounted_paths") or []) if x], str(e.get("bus_id") or "")
        if paths and not all(_is_valid_child_mount(mp) for mp in paths):
            rem_mounts += len(paths); save_pending_cleanup(e, "Invalid mount path during stop_wsl_vm"); continue
        if dis and paths:
            try:
                if status_cb: status_cb(f"Flushing and unmounting {dis} before stopping WSL VM...")
                flush_writes(log_cb, None, e, dis)
                p2d = dict(e.get("path_to_device") or {}); devs = set(e.get("mounted_devices") or e.get("linux_devices") or [])
                py_u = """import json, subprocess, sys
cfg = json.loads(sys.argv[1])
for p in cfg['paths']:
 r = subprocess.run(['findmnt', '-n', '-o', 'SOURCE', '-M', p], capture_output=True, text=True)
 if r.returncode != 0: continue
 src = r.stdout.strip(); exp = cfg['p2d'].get(p, '')
 if (exp and src != exp) or (not exp and cfg['devs'] and src not in cfg['devs']): sys.exit(f'Source mismatch: {p}')
 subprocess.run(['umount', p], check=True)
 if subprocess.run(['findmnt', '-M', p], capture_output=True).returncode == 0: sys.exit(f'Busy: {p}')
 subprocess.run(['rmdir', '--ignore-fail-on-non-empty', p], check=False)"""
                rc, out, err = _wsl_root_ns_python(dis, py_u, json.dumps({"paths": paths, "p2d": p2d, "devs": sorted(devs)}), timeout=10.0)
                if rc != 0: rem_mounts += len(paths); save_pending_cleanup(e, f"Unmount failed: {err.strip() or out.strip()}"); continue
            except Exception as exc:
                rem_mounts += len(paths); save_pending_cleanup(e, f"Pre-stop cleanup failed: {exc}"); continue
        d_ok = True
        if bid:
            rc, out, err = _run_cmd([_usbipd_exe(), "detach", "--busid", bid], timeout=8.0)
            d_ok = (rc == 0) or ("not attached" in (err + out).lower())
        if not d_ok:
            bad_detach = True; upd = dict(e); upd["mounted_paths"] = []; upd["usbip_detach_state"] = "attached"; save_pending_cleanup(upd, "usbipd detach failed during stop_wsl_vm"); continue
        if dis: stop_wsl_keepalive(dis, e.get("keepalive_pid"), log_cb)
        save_one_mount(e, remove=True)
    if rem_mounts > 0 or bad_detach:
        return {"ok": False, "vm_state": "running", "service_state": "skipped", "remaining_mounts": rem_mounts, "message": "Refused wsl --shutdown because mounts or USB/IP attachments remain active."}
    if status_cb: status_cb("Stopping WSL VM and WSL host service...")
    _run_cmd([_wsl_exe(), "--shutdown"], timeout=10.0)
    svc_state = "unknown"
    try:
        import win32serviceutil
        for svc in ("LxssManager", "WslService", "vmcompute"):
            try: win32serviceutil.StopService(svc)
            except Exception: pass
        svc_state = "stopped"
    except Exception:
        for svc in ("LxssManager", "WslService", "vmcompute"): _run_cmd(["net", "stop", svc, "/y"], timeout=8.0)
    for img in ("vmmem.exe", "vmmemWSL.exe"): _run_cmd(["taskkill", "/F", "/IM", img], timeout=5.0)
    vs = is_vmmem_running()
    vm_s = "stopped" if vs is False else ("running" if vs is True else "unknown")
    if vm_s == "stopped": save_vmmem_owned(False)
    return {"ok": vm_s == "stopped", "vm_state": vm_s, "service_state": svc_state, "remaining_mounts": 0, "message": "WSL VM and WSL host service stopped." if vm_s == "stopped" else "WSL VM state could not be confirmed stopped."}
def flush_all_persisted_mounts(log_cb=None):
    flushed = 0
    for entry in load_persisted_mounts():
        if entry.get("status") == "pending_cleanup" or not entry.get("mounted_paths"): continue
        try: flush_writes(log_cb, None, entry, str(entry.get("distro") or "")); flushed += 1
        except Exception: pass
    return flushed
_EXIT_GUARD = threading.Lock(); _EXIT_FLUSHED = False; _WIN_CTRL_HANDLER = None
def _run_exit_flush():
    global _EXIT_FLUSHED
    with _EXIT_GUARD:
        if _EXIT_FLUSHED: return
        _EXIT_FLUSHED = True
    flush_all_persisted_mounts()
def install_graceful_exit_handlers():
    global _WIN_CTRL_HANDLER
    atexit.register(_run_exit_flush)
    for sig_name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        sig = getattr(signal, sig_name, None)
        if sig is None: continue
        prev = signal.getsignal(sig)
        def _handler(signum, frame, _prev=prev):
            _run_exit_flush()
            if callable(_prev): _prev(signum, frame)
            elif _prev == signal.SIG_DFL: raise SystemExit(128 + int(signum))
        try: signal.signal(sig, _handler)
        except Exception: pass
    if os.name == "nt" and _WIN_CTRL_HANDLER is None:
        try:
            ctrl_t = ctypes.WINFUNCTYPE(wt.BOOL, wt.DWORD)
            @ctrl_t
            def _win_ctrl(ctrl_type):
                if int(ctrl_type) in (0, 1, 2, 5, 6): _run_exit_flush()
                return False
            if ctypes.WinDLL("kernel32", use_last_error=True).SetConsoleCtrlHandler(_win_ctrl, True): _WIN_CTRL_HANDLER = _win_ctrl
        except Exception: pass
############################################################################
# SECTION 2: PYQT5 / QT5 GUI FRONTEND (GUI v133)
############################################################################
GUI_VERSION = 133
GUI_RELEASE_DATE = "2026-12-08"
GUI_BUILD_LABEL = f"GUI v{GUI_VERSION} - SYS v{SYS_VERSION} - {GUI_RELEASE_DATE}"
WHOLE_DISK_ROW_HEIGHT = 24  # The top-level disk row; partition rows keep their compact default.
try:
    os.environ.setdefault("QT_ENABLE_HIGHDPI_SCALING", "1")
    from PyQt5.QtCore import QPoint, QRect, Qt, QThread, QTimer, pyqtSignal as Signal, QSize
    from PyQt5.QtGui import QColor, QFont, QIcon, QPainter, QPen, QPixmap, QPolygon
    from PyQt5.QtWidgets import (QAction, 
        QApplication, QCheckBox, QComboBox, QFrame, QGroupBox,
        QHBoxLayout, QHeaderView, QLabel, QLineEdit, QListWidget,
        QListWidgetItem, QMainWindow, QMenu, QMessageBox, QPushButton,
        QPlainTextEdit, QProgressBar, QSizePolicy, QVBoxLayout, QWidget,
        QAbstractItemView, QTreeWidget, QTreeWidgetItem,
    )
except Exception as exc:
    print("Could not load the locally bundled PyQt5 GUI dependencies.")
    print(f"Details: {exc}")
    print(f"Expected wheels in: {DEPENDENCIES}")
    input("Press Enter to close...")
    raise
# === 2.1 PROCEDURAL SD-CARD + WSL ICON RENDERER (16..128 PX) ===
# Draws navy SD card (#153657), 4 gold pins (#f0b938), and stretched white WSL badge across 6 icon sizes.
def _build_app_icon() -> QIcon:
    ico = QIcon()
    for sz in (16, 24, 32, 48, 64, 128):
        pm = QPixmap(sz, sz); pm.fill(Qt.transparent); pt = QPainter(pm); pt.setRenderHint(QPainter.Antialiasing, True)
        x0, y0, x1, y1, notch = max(1, int(sz*0.06)), max(1, int(sz*0.04)), sz - max(1, int(sz*0.06)), sz - max(1, int(sz*0.04)), max(3, int(sz*0.20))
        pt.setBrush(QColor("#153657")); pt.setPen(QPen(QColor("#0b1f33"), max(1, sz//24)))
        pt.drawPolygon(QPolygon([QPoint(x0,y0), QPoint(x1-notch,y0), QPoint(x1,y0+notch), QPoint(x1,y1), QPoint(x0,y1)]))
        pt.setPen(Qt.NoPen); pt.setBrush(QColor("#f0b938"))
        [pt.drawRect(x0+int((x1-x0)*(0.11+i*0.16)), y0+max(2,int((y1-y0)*0.06)), max(2,int((x1-x0)*0.11)), max(2,int((y1-y0)*0.16))) for i in range(4)]
        cy = y0 + (y1 - y0) * 0.63; pt.save(); pt.translate(0, cy); pt.scale(1.0, 1.28); pt.translate(0, -cy)
        pt.setPen(QColor("#ffffff")); pt.setFont(QFont("Segoe UI", max(6, int(sz*0.25)), QFont.Black))
        pt.drawText(QRect(x0, int(y0+(y1-y0)*0.32), x1-x0, int((y1-y0)*0.62)), Qt.AlignCenter, "WSL"); pt.restore(); pt.end(); ico.addPixmap(pm)
    return ico
# === 2.2 BACKGROUND QTHREAD WORKER, BUSY OVERLAY & DEVICE TREE ===
# Keeps WMI, usbipd, and WSL calls off the main UI thread; DeviceTreeWidget auto-fits the Description column.
class Worker(QThread):
    completed = Signal(object)
    failed = Signal(str)
    log_event = Signal(str, str)
    status_event = Signal(str)
    def __init__(self, function: Callable[..., Any], *args: Any):
        super().__init__()
        self.function: Callable[..., Any] = function
        self.args: tuple[Any, ...] = args
    def run(self):
        task_name = getattr(self.function, "__name__", "background task")
        profile_scan = task_name in {"get_full_inventory", "identify_all_devices"}
        worker_started = time.perf_counter()
        try:
            result = self.function(self.log_event.emit, self.status_event.emit, *self.args)
            self.completed.emit(result)
        except Exception as exc:
            self.failed.emit(f"{exc}\n\n{traceback.format_exc()}")
        finally:
            if profile_scan:
                worker_total = time.perf_counter() - worker_started
                report_saved = write_scan_timing_report(task_name, worker_total)
                detail = "details saved to status.log" if report_saved else "timing file could not be written"
                summary = f"[TIMING] {task_name}: {worker_total:.2f}s; {detail}"
                self.log_event.emit(summary, "INFO")
class BusyOverlay(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAttribute(Qt.WA_StyledBackground, True)
        self.setStyleSheet('background: rgba(28, 42, 56, 76);')
        outer = QVBoxLayout(self); outer.setContentsMargins(0, 0, 0, 0); outer.setAlignment(Qt.AlignCenter)
        panel = QFrame(self); panel.setObjectName('busyPanel'); panel.setFixedWidth(280)
        panel.setStyleSheet('QFrame#busyPanel { background: #ffffff; border: 1px solid #9aabba; border-radius: 10px; } QProgressBar { background: #e8edf2; border: 1px solid #b8c4d0; border-radius: 5px; } QProgressBar::chunk { background: #315f88; border-radius: 4px; }')
        inside = QVBoxLayout(panel); inside.setContentsMargins(24, 20, 24, 20); inside.setSpacing(12); inside.setAlignment(Qt.AlignCenter)
        self.label = QLabel('Working...', panel); self.label.setAlignment(Qt.AlignCenter)
        self.label.setStyleSheet('QLabel { color: #263747; background: transparent; border: 0; font-size: 11pt; font-weight: 600; }')
        self.bar = QProgressBar(panel); self.bar.setRange(0, 0); self.bar.setTextVisible(False); self.bar.setFixedSize(224, 12)
        inside.addWidget(self.label, 0, Qt.AlignCenter); inside.addWidget(self.bar, 0, Qt.AlignCenter); outer.addWidget(panel, 0, Qt.AlignCenter)
        self.hide()
    def set_running(self, running: bool, message: str = 'Working...'):
        self.label.setText(message)
        self.show() if running else self.hide()
        if running: self.raise_()
class DeviceTreeWidget(QTreeWidget):
    DESCRIPTION_COLUMN, MIN_DESCRIPTION_WIDTH = 6, 180
    def resizeEvent(self, event):
        super().resizeEvent(event)
        QTimer.singleShot(0, lambda: self.fit_description_column(True))
    def fit_description_column(self, preserve_manual: bool = False):
        if self.columnCount() <= self.DESCRIPTION_COLUMN or (vw := self.viewport().width()) <= 0: return
        hdr = self.header(); cur = hdr.sectionSize(self.DESCRIPTION_COLUMN)
        other = sum(hdr.sectionSize(c) for c in range(self.columnCount()) if c != self.DESCRIPTION_COLUMN)
        floor = max(self.MIN_DESCRIPTION_WIDTH, cur) if preserve_manual else self.MIN_DESCRIPTION_WIDTH
        if (target := max(floor, vw - other - 2)) != cur: self.setColumnWidth(self.DESCRIPTION_COLUMN, target)
# === 2.3 MAIN WINDOW LAYOUT, CONTROLS & MOUNTED FOLDER LIST ===
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"{APP_NAME} - {GUI_BUILD_LABEL}")
        self.resize(1280, 720)
        self.setMinimumSize(900, 520)
        self.distro = ""
        self.distros: list[str] = []
        self.inventory: list[WindowsDiskRecord] = []
        self.orphan_partitions: list[WindowsPartitionRecord] = []
        self.volumes: list[WindowsVolumeRecord] = []
        self.storage_query_status: dict[str, str] = {}
        self.storage_query_errors: list[str] = []
        self.usb_devices: list[UsbIpEndpointRecord] = []
        self.match_results: DiskMatchMap = {}
        self.pending_disk: WindowsDiskRecord | None = None
        self.pending_disk_busid = ""
        self.pending_disk_link_kind = ""
        self.mounted: dict[str, MountedSessionRecord] = {}
        self.vmmem_owned_by_us = False
        self.worker: Worker | None = None
        self._distro_worker: Worker | None = None
        self._distro_user_picked = False
        self._prewarm_state = None
        self.pending_task = None
        self._scan_started_at: float | None = None
        self._busy = False
        self._startup_auto_opened = False
        self._allow_close = False
        self._quitting_unmount = False
        self._usbip_available = True
        self._usbip_error = ""
        self._status_log_path = BASE_DIR / "status.log"
        try: self._status_log_path.write_text("", encoding="utf-8")
        except Exception: pass
        self._hotplug_timer = QTimer(self)
        self._hotplug_timer.setSingleShot(True)
        self._hotplug_timer.timeout.connect(self._on_hotplug_debounced)
        self._build_ui()
        self.busy_overlay = BusyOverlay(self)
        self.busy_overlay.setGeometry(self.centralWidget().geometry())
        QTimer.singleShot(100, self.startup)
    def _build_ui(self):
        content = QWidget()
        self.setCentralWidget(content)
        layout = QVBoxLayout(content)
        layout.setContentsMargins(7, 5, 7, 5)
        layout.setSpacing(4)
        self.controls_group = QGroupBox("Controls and mounted WSL folders")
        controls_layout = QVBoxLayout(self.controls_group)
        controls_layout.setContentsMargins(7, 7, 7, 5)
        controls_layout.setSpacing(4)
        actions = QHBoxLayout()
        actions.setContentsMargins(0, 0, 0, 0)
        actions.setSpacing(6)
        self.attach_button = QPushButton("Attach && Mount disk")
        self.attach_button.setObjectName("primary")
        self.rescan_button = QPushButton("Rescan")
        self.flush_button = QPushButton("Flush Writes")
        self.unmount_button = QPushButton("Unmount")
        self.eject_button = QPushButton("Safely eject")
        buttons = [self.attach_button, self.rescan_button, self.flush_button,
                   self.unmount_button, self.eject_button]
        tips = [
            "Attach the selected USB device to WSL and mount all supported partitions on the manually selected Windows disk. This action is never triggered by scanning.",
            "Refresh all Windows-reported disks, partitions and volumes, then resolve BUSIDs only where Windows provides direct evidence. No background rescanning is performed.",
            "Flush pending WSL filesystem and block-device writes while leaving the USB device attached and mounted.",
            "Flush writes, unmount managed filesystems in WSL and detach USB/IP so Windows and File Explorer can use the device again. The hardware is not physically ejected.",
            "Flush writes, unmount from WSL, detach USB/IP, then ask Windows to safely remove the hardware. Windows may refuse if a file or process is still using it.",
        ]
        for button, tip in zip(buttons, tips):
            button.setToolTip(tip)
            button.setAutoDefault(False)
            button.setDefault(False)
            button.setAutoRepeat(False)
            button.setFixedHeight(27 + WHOLE_DISK_ROW_HEIGHT)
            button.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
            actions.addWidget(button, 1)
        self.attach_button.clicked.connect(self.attach_clicked)
        self.rescan_button.clicked.connect(lambda _checked=False: self.scan(manual=True))
        self.flush_button.clicked.connect(self.flush_clicked)
        self.unmount_button.clicked.connect(self.unmount_clicked)
        self.eject_button.clicked.connect(self.eject_clicked)
        controls_layout.addLayout(actions)
        fields = QHBoxLayout()
        fields.setSpacing(7)
        bus_label = QLabel("BUSID")
        bus_label.setObjectName("fieldLabel")
        fields.addWidget(bus_label)
        self.bus_input = QLineEdit()
        self.bus_input.setPlaceholderText("#-#")
        self.bus_input.setFixedWidth(64)
        self.bus_input.setToolTip("USB/IP BUSID for the selected whole disk. It is filled automatically only when Windows directly identifies the disk's USB device; otherwise enter it manually.")
        self.bus_input.textChanged.connect(self._bus_text_changed)
        fields.addWidget(self.bus_input)
        distro_label = QLabel("WSL distribution")
        distro_label.setObjectName("fieldLabel")
        fields.addWidget(distro_label)
        self.distro_combo = QComboBox()
        self.distro_combo.setMinimumWidth(165); self.distro_combo.setMaximumWidth(260); self.distro_combo.setSizeAdjustPolicy(QComboBox.AdjustToContents)
        self.distro_combo.setToolTip("Select which installed WSL distribution receives the USB device and mounts its filesystems.")
        self.distro_combo.currentTextChanged.connect(self._distro_changed)
        fields.addWidget(self.distro_combo)
        mount_label = QLabel("Mount name")
        mount_label.setObjectName("fieldLabel")
        fields.addWidget(mount_label)
        self.mount_name_input = QLineEdit()
        self.mount_name_input.setPlaceholderText("Auto (disk name)")
        self.mount_name_input.setFixedWidth(130)
        self.mount_name_input.setToolTip("Optional subfolder name under /mnt/wsl/wsl-sd/ (leave empty to use the disk name automatically).")
        self.mount_name_input.textChanged.connect(lambda _t="": self._save_current_settings())
        fields.addWidget(self.mount_name_input)
        self.options_btn = QPushButton("Options"); self.options_btn.setFixedWidth(92); self.options_menu = QMenu(self.options_btn); self.options_menu.setToolTipsVisible(True); self.options_btn.setToolTip("Configure mount and exit options (saved automatically in settings.json).")
        self.options_menu.setStyleSheet("QMenu { background: #dcecff; border: 1px solid #85acd5; padding: 3px; } QMenu::item { background: #dcecff; color: #202832; font-weight: 600; padding: 5px 14px; } QMenu::item:selected { background: #cde3ff; color: #202832; } QMenu::separator { border: none; border-top: 1px solid #85acd5; height: 1px; margin: 4px 8px; }")
        def _mk_opt(lbl, tip): (self.options_menu.addSeparator() if self.options_menu.actions() else None); a = self.options_menu.addAction(lbl); a.setCheckable(True); a.setToolTip(tip); a.toggled.connect(lambda c, l=lbl: self._setting_toggled(c, l)); return a
        self.read_only = _mk_opt("Read-only", "Mount supported filesystems read-only to protect the card from writes.")
        self.mount_no_ask = _mk_opt("Mount without asking", "Skip the Attach & Mount disk confirmation dialog when attaching a selected whole disk.")
        self.quit_ignores_mounts = _mk_opt("Quit ignores mounts", "Close the window without asking for confirmation when WSL mounts are still active (keeps WSL alive).")
        self.auto_open_mounts = _mk_opt("Automatically open mounts", "Automatically open mounted partition folders in File Explorer after mounting.")
        self.auto_open_startup_mounts = _mk_opt("Open mounts on startup", "Automatically open recovered mounted partition folders in File Explorer when starting the app.")
        self.auto_close_mounts = _mk_opt("Automatically close mounts", "Automatically unmount and detach active WSL mounts when closing the app (still asks confirmation unless Quit ignores mounts is also checked).")
        self.options_menu.addSeparator()
        self.stop_wsl_action = self.options_menu.addAction(self.style().standardIcon(self.style().StandardPixmap.SP_MessageBoxWarning), 'Stop WSL VM')
        self.stop_wsl_action.setToolTip('Attempt a quick flush/unmount, then force-stop the WSL VM and stop the WSL host service (terminates all running WSL distros/terminals on this PC).')
        self.stop_wsl_action.triggered.connect(self.stop_wsl_clicked)
        self.options_btn.setMenu(self.options_menu); fields.addWidget(self.options_btn)
        fields.addStretch(1)
        controls_layout.addLayout(fields)
        self.folders_group = QGroupBox(
            "MOUNTED WSL FOLDERS (double-click a path to open it in File Explorer)"
        )
        folders_layout = QVBoxLayout(self.folders_group)
        folders_layout.setContentsMargins(6, 6, 6, 5)
        folders_layout.setSpacing(2)
        self.folder_list = QListWidget()
        folder_line_height = max(18, self.folder_list.fontMetrics().lineSpacing() + 4)
        self.folder_list.setFixedHeight(82 + folder_line_height)
        self.folder_list.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.folder_list.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOn)
        self.folder_list.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self.folder_list.setToolTip("Double-click a mounted path to open it in File Explorer. Select a row to target Flush Writes, Unmount, or Safely eject.")
        self.folder_list.itemDoubleClicked.connect(self._open_mounted_folder)
        self.folder_list.currentItemChanged.connect(lambda *_: self._update_controls())
        folders_layout.addWidget(self.folder_list)
        controls_layout.addWidget(self.folders_group)
        layout.addWidget(self.controls_group, 0)
        self.storage_group = QGroupBox("DEVICES")
        storage_layout = QVBoxLayout(self.storage_group)
        storage_layout.setContentsMargins(6, 6, 6, 5)
        storage_layout.setSpacing(2)
        self.storage_message = QLabel("Select a whole Windows disk. A BUSID is filled only when Windows directly identifies its USB device; otherwise enter the BUSID manually.")
        self.storage_message.setObjectName("hint")
        self.storage_message.setMaximumHeight(20)
        storage_layout.addWidget(self.storage_message)
        self.device_tree = DeviceTreeWidget(self.storage_group)
        self.device_tree.setColumnCount(7)
        self.device_tree.setHeaderLabels(["Disk / partition", "BUSID", "Letter(s)", "Size", "Filesystem", "Partition type", "Description"])
        header_item = self.device_tree.headerItem()
        header_tooltips = [
            "A disk reported by Windows, one of its partitions, or a separately reported Windows volume.",
            "USB/IP BUSID shown only when Windows directly identifies the whole disk USB device. Partitions do not carry BUSIDs.",
            "Windows drive letter(s) assigned to the disk partitions/volumes, when available.",
            "Capacity reported by Windows for the disk or partition.",
            "Filesystem reported by Windows, when available.",
            "Partition-table or partition-type information reported by Windows.",
            "Short Windows disk identity or partition volume label.",
        ]
        for col, tip in enumerate(header_tooltips):
            header_item.setToolTip(col, tip)
        self.device_tree.setAlternatingRowColors(True)
        self.device_tree.setRootIsDecorated(True)
        self.device_tree.setItemsExpandable(True)
        self.device_tree.setUniformRowHeights(False)
        self.device_tree.setSelectionMode(QAbstractItemView.SingleSelection)
        self.device_tree.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.device_tree.setAllColumnsShowFocus(False)
        self.device_tree.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOn)
        self.device_tree.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self.device_tree.setFrameShape(QFrame.NoFrame)
        self.device_tree.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self.device_tree.currentItemChanged.connect(self._device_tree_item_selected)
        self.device_tree.setToolTip("Click a disk or partition to select the whole disk. Right-click any row to Attach & Mount disk or open it in File Explorer.")
        self.device_tree.setContextMenuPolicy(Qt.CustomContextMenu)
        self.device_tree.customContextMenuRequested.connect(self._device_tree_context_menu)
        storage_layout.addWidget(self.device_tree, 1)
        layout.addWidget(self.storage_group, 1)
        self.log_group = QGroupBox("STATUS")
        log_layout = QVBoxLayout(self.log_group)
        log_layout.setContentsMargins(6, 6, 6, 5)
        self.log_box = QPlainTextEdit()
        self.log_box.setReadOnly(True)
        self.log_box.setLineWrapMode(QPlainTextEdit.WidgetWidth)
        self.log_box.setMaximumBlockCount(3000)
        self.log_box.setUndoRedoEnabled(False)
        self.log_box.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOn)
        self.log_box.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.log_box.setCursorWidth(0)
        self.log_box.setTextInteractionFlags(Qt.TextSelectableByMouse | Qt.TextSelectableByKeyboard)
        self.log_box.setFocusPolicy(Qt.StrongFocus)
        self.log_box.setToolTip("Activity history. Select and copy any status or diagnostic lines; new entries are appended automatically.")
        log_layout.addWidget(self.log_box)
        layout.addWidget(self.log_group, 0)
        self.setStyleSheet("QMainWindow,QWidget{background:#edf0f3;color:#202832;font-family:'Segoe UI';}QGroupBox{background:#edf0f3;border:1px solid #bdc7d1;border-radius:5px;margin-top:10px;padding-top:3px;font-weight:600;}QGroupBox::title{subcontrol-origin:margin;left:8px;padding:0 8px;background:#edf0f3;}QLineEdit,QComboBox,QListWidget,QPlainTextEdit{background:#fff;border:1px solid #c5ced7;border-radius:3px;}QLineEdit,QComboBox{padding:2px 6px;}QLabel#fieldLabel{font-weight:700;background:transparent;border:0;}QLabel#hint{background:transparent;border:0;color:#536779;padding-left:2px;}QTreeWidget::item:selected,QTreeWidget::item:selected:!active{background:#315f88;color:#fff;}QPushButton{background:#fff;border:1px solid #aebac6;border-radius:4px;padding:1px 5px;}QPushButton:hover{background:#e2edf8;}QPushButton:disabled{color:#929ba5;background:#e8ebee;}QMessageBox QPushButton{min-width:120px;min-height:38px;padding:6px 16px;font-size:11pt;}QPushButton#primary{background:#dcecff;border:1px solid #85acd5;font-weight:700;}QCheckBox{background:transparent;spacing:5px;}QCheckBox::indicator{width:15px;height:15px;border:1px solid #7f8e9d;border-radius:2px;background:#fff;}QCheckBox::indicator:checked{background:#315f88;border:1px solid #244e73;}QToolTip{color:#263747;background:#fff9df;border:1px solid #c5b27a;padding:5px 7px;}QScrollBar:vertical{width:12px;background:#e8edf2;margin:1px;border-radius:4px;}QScrollBar::handle:vertical{background:#8799aa;min-height:24px;border-radius:4px;}QScrollBar::add-line:vertical,QScrollBar::sub-line:vertical,QScrollBar::add-line:horizontal,QScrollBar::sub-line:horizontal{height:0;width:0;}QScrollBar:horizontal{height:12px;background:#e8edf2;margin:1px;border-radius:4px;}QScrollBar::handle:horizontal{background:#8799aa;min-width:24px;border-radius:4px;}")
        app_font = QFont("Segoe UI", 10)
        app_font.setStyleHint(QFont.SansSerif)
        QApplication.instance().setFont(app_font)
        status_font = QFont("Segoe UI", 11)
        status_font.setStyleHint(QFont.SansSerif)
        self.log_box.setFont(status_font)
        self.log_box.document().setDefaultFont(status_font)
        self.log_box.setStyleSheet("QPlainTextEdit { font-family: 'Segoe UI'; font-size: 11pt; font-weight: 400; }")
        self.log_box.setContentsMargins(0, 0, 0, 0)
        self.log_box.document().setDocumentMargin(0)
        log_line_height = self.log_box.fontMetrics().lineSpacing()
        self.log_box.setFixedHeight(log_line_height * 8 + 10)
        self.log_box.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.log_group.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.log_group.setFixedHeight(self.log_box.height() + 40)
    # === 2.4 DEVICE TREE RENDERING, SELECTION & EXPLORER CONTEXT MENU ===
    def _clear_disk_tree(self):
        self.device_tree.clear()
    def _set_top_level_tree_row_size(self, item):
        item.setSizeHint(0, QSize(260, WHOLE_DISK_ROW_HEIGHT))
    def _set_storage_message(self, message: str):
        self.storage_message.setTextFormat(Qt.PlainText)
        self.storage_message.setText(str(message))
    @staticmethod
    def _unique_text(values):
        seen = set()
        result = []
        for value in values:
            text = str(value or "").strip()
            key = text.casefold()
            if text and key not in seen:
                seen.add(key)
                result.append(text)
        return result
    def _disk_status_description(self, disk: WindowsDiskRecord) -> str:
        parts = [lbl for key, lbl in (('IsCurrentSystemDriveDisk', 'Windows system-drive disk'), ('IsBoot', 'Boot disk'), ('IsSystem', 'System disk'), ('IsOffline', 'Offline'), ('IsReadOnly', 'Read-only')) if disk.get(key)]
        if (health := str(disk.get('HealthStatus') or '').strip()) and health.casefold() not in {'healthy', 'unknown'}: parts.append(f'Health: {health}')
        if (ops := self._unique_text(disk.get('OperationalStatus') or [])) and ops != ['Online']: parts.append('Status: ' + ', '.join(ops))
        if disk.get('PartitionQueryStatus') not in {None, 'ok', 'success'}: parts.append('Partition details unavailable')
        if disk.get('VolumeQueryStatus') not in {None, 'ok', 'success'}: parts.append('Volume details unavailable')
        if not disk.get('IsAttachEligible'): parts.append(str(disk.get('AttachBlockReason') or 'Not eligible for USB/IP attachment'))
        return ' - '.join(parts) or '-'
    def _partition_status_description(self, part: WindowsPartitionRecord) -> str:
        flags = [lbl for key, lbl in (('IsActive', 'Active'), ('IsBoot', 'Boot'), ('IsHidden', 'Hidden'), ('IsOffline', 'Offline'), ('IsReadOnly', 'Read-only'), ('IsShadowCopy', 'Shadow copy'), ('IsDAX', 'DAX'), ('NoDefaultDriveLetter', 'No default drive letter')) if part.get(key)]
        return ' - '.join(flags) or '-'
    def _add_disk_tree_rows(self, parent_item, disk: WindowsDiskRecord, device: dict | None, extra_description: str = '', link_kind: str = ''):
        busid = str((device or {}).get('BusId') or '').strip()
        size_gb = int(disk.get('Size') or 0) / (1024 ** 3)
        base_name = str(disk.get('SystemDeviceName') or disk.get('FriendlyName') or disk.get('Model') or 'Windows disk').strip()
        dno = disk.get("Number"); disk_text = f"Disk {dno if isinstance(dno, int) and dno >= 0 else '?'} - {base_name}"
        usb_name = str((device or {}).get('Description') or '').strip()
        nu, nd = re.sub(r'[^a-z0-9]+', ' ', usb_name.casefold()).strip(), re.sub(r'[^a-z0-9]+', ' ', base_name.casefold()).strip()
        if is_informative_device_name(usb_name) and nu != nd and nu not in nd and nd not in nu:
            disk_text += f' - {usb_name}'
        m_ent = self.mounted.get(busid) if busid else None
        m_paths = list(m_ent.get("mounted_paths") or []) if isinstance(m_ent, dict) else []
        m_nums = list(m_ent.get("mounted_part_numbers") or []) if isinstance(m_ent, dict) else []
        m_map = dict(zip(m_nums, [mp.rsplit('/', 1)[-1] for mp in m_paths])); s_map = dict(m_ent.get("skipped_parts") or {}) if isinstance(m_ent, dict) else {}
        sparts = sorted(disk.get('Partitions') or [], key=lambda x: int(x.get('Number') or 0))
        dltrs = self._unique_text([v.get('DriveLetter') for pt in sparts for v in (pt.get('Volumes') or [])] + [pt.get('DriveLetter') for pt in sparts])
        ddrv = (', ').join([mp.rsplit('/', 1)[-1] for mp in m_paths]) if m_paths else ((', ').join(x.rstrip(':')+':' for x in dltrs) or '-')
        desc = str(extra_description or disk.get('Description') or self._disk_status_description(disk))
        pstyle = str(disk.get('PartitionStyle') or 'Unknown')+' - '+str(disk.get('BusType') or 'Unknown')
        disk_item = QTreeWidgetItem(parent_item, [disk_text, busid or '-', ddrv, str(round(size_gb, 2))+' GB', '-', pstyle, desc])
        disk_item.setData(0, Qt.UserRole, dict(kind='disk', disk=disk, device=device, link_kind=link_kind))
        self._set_top_level_tree_row_size(disk_item)
        for part in sparts:
            pvols = list(part.get('Volumes') or [])
            fss = self._unique_text([v.get('FileSystem') for v in pvols] + [part.get('FileSystem')])
            lbls = self._unique_text([v.get('FileSystemLabel') for v in pvols] + [part.get('VolumeLabel')])
            ltrs = self._unique_text([v.get('DriveLetter') for v in pvols] + [part.get('DriveLetter')])
            bits = [x for x in (self._partition_status_description(part), 'Label: ' + ', '.join(lbls) if lbls else '') if x and x != '-']
            for v in pvols:
                vs, vr, vh = int(v.get('Size') or 0), int(v.get('SizeRemaining') or 0), str(v.get('HealthStatus') or '').strip()
                if vs or vr or vh:
                    bits.append(' / '.join(x for x in (f'Volume {vs / (1024 ** 3):.2f} GB' if vs else '', f'{vr / (1024 ** 3):.2f} GB free' if vr else '', vh) if x))
            pno_i = int(part.get('Number') or 0)
            sk_i = s_map.get(str(pno_i))
            if isinstance(sk_i, dict):
                fss = [fs_label(str(sk_i.get('fs') or ''))]
                if sk_i.get('reason'): bits.append(str(sk_i['reason']))
            p_mounted = bool(m_ent) and (pno_i in m_nums if m_nums else True)
            m_lbl = m_map.get(pno_i, '')
            drv_txt = m_lbl or ((', ').join(x.rstrip(':')+':' for x in ltrs) or '-')
            ptitle = 'Partition '+str(pno_i) + ((' - '+drv_txt) if drv_txt != '-' else str())
            p_item = QTreeWidgetItem(disk_item, [ptitle, '-', drv_txt, str(round(int(part.get('Size') or 0)/(1024**3),2))+' GB', (', ').join(fss) or '-', partition_type_label(part), (' - ').join(bits) or '-'])
            p_item.setData(0, Qt.UserRole, dict(kind='partition', disk=disk, part=part, device=device, link_kind=link_kind)); p_item.setSizeHint(0, QSize(260, 20))
            if drv_txt == '-' and not p_mounted: [p_item.setForeground(c, QColor("#8c96a0")) for c in range(7)]
        disk_item.setExpanded(bool(busid))
        return disk_item
    def _add_orphan_partition_row(self, part: WindowsPartitionRecord):
        dl = str(part.get('DriveLetter') or str()).strip().rstrip(':')
        pno, dno, sz = part.get('Number', '?'), part.get('DiskNumber', '?'), int(part.get('Size') or 0) / (1024 ** 3)
        drv = (dl + ':') if dl else '-'
        pt = 'Partition '+str(pno)+' - Disk '+str(dno)+' (unassociated)'
        item = QTreeWidgetItem(self.device_tree, [pt, '-', drv, str(round(sz, 2))+' GB', str(part.get('FileSystem') or '-'), partition_type_label(part), self._partition_status_description(part)])
        item.setData(0, Qt.UserRole, dict(kind='orphan_partition', part=part)); item.setSizeHint(0, QSize(260, 20))
        if drv == '-': [item.setForeground(c, QColor("#8c96a0")) for c in range(7)]
    def _populate_disks(self):
        self._clear_disk_tree()
        live_numbers: set[int] = {int(d.get("Number", -1)) for d in self.inventory if int(d.get("Number", -1)) >= 0}
        shown_numbers: set[int] = set()
        display_disks = []
        for disk in self.inventory:
            device, link_kind = resolve_disk_usb_link(disk, self.usb_devices, self.match_results)
            display_disks.append((disk, device, link_kind))
        for entry in self.mounted.values():
            snapshot = entry.get("disk_snapshot")
            busid = str(entry.get("bus_id") or "").strip()
            if not isinstance(snapshot, dict):
                continue
            number = int(snapshot.get("Number", -1))
            if number >= 0 and (number in shown_numbers or number in live_numbers):
                continue
            device = {"BusId": busid} if busid else None
            snapshot = dict(snapshot)
            snapshot.setdefault("IsAttachEligible", False)
            snapshot.setdefault("AttachBlockReason", "Recovered snapshot; live disk eligibility not verified")
            self._add_disk_tree_rows(
                self.device_tree, snapshot, device,
                extra_description="Recovered disk snapshot", link_kind="recovered" if busid else "",
            )
            if number >= 0:
                shown_numbers.add(number)
        display_disks.sort(key=lambda row: disk_sort_key(row[0], self.match_results))
        for disk, device, link_kind in display_disks:
            number = int(disk.get("Number", -1))
            self._add_disk_tree_rows(self.device_tree, disk, device, link_kind=link_kind)
            if number >= 0:
                shown_numbers.add(number)
        for part in self.orphan_partitions:
            self._add_orphan_partition_row(part)
        header = self.device_tree.header()
        header.setStretchLastSection(False)
        for col in range(7):
            header.setSectionResizeMode(col, QHeaderView.Interactive)
        self.device_tree.setColumnWidth(0, 260)
        self.device_tree.setColumnWidth(1, 76)
        self.device_tree.setColumnWidth(2, 120)
        self.device_tree.setColumnWidth(3, 82)
        self.device_tree.setColumnWidth(4, 132)
        self.device_tree.setColumnWidth(5, 132)
        self.device_tree.setColumnWidth(6, 300)
        QTimer.singleShot(0, self.device_tree.fit_description_column)
        if display_disks:
            self._set_storage_message(
                "Disks with a confirmed BUSID are expanded automatically; "
                "expand any other disk row to view its partitions."
            )
        if not display_disks and not self.volumes and not self.orphan_partitions and not self.mounted:
            if self.storage_query_status.get("Disks") == "failed":
                self._set_storage_message("Windows disk inventory is unavailable; no empty-inventory conclusion was made. See Status / activity for details.")
            else:
                self._set_storage_message("Windows reported no disk, partition or volume objects.")
        self._apply_full_cell_tooltips()
        self._update_controls()
    def _apply_full_cell_tooltips(self) -> None:
        def _walk(item: QTreeWidgetItem) -> None:
            for col in range(self.device_tree.columnCount()):
                val = item.text(col)
                item.setToolTip(col, f"Right-click for more options\n{val or chr(8212)}")
            for idx in range(item.childCount()): _walk(item.child(idx))
        for idx in range(self.device_tree.topLevelItemCount()): _walk(self.device_tree.topLevelItem(idx))
    def _select_disk_action(self, disk: WindowsDiskRecord, device: dict | None, row=None, link_kind: str = ""):
        if self.worker is not None or self.pending_task is not None: return
        dnum = disk.get("Number", "?")
        if not is_usb_attach_eligible_disk(disk, self.match_results, allow_manual_busid=True):
            self.pending_disk = None; self.pending_disk_busid = ""; self.pending_disk_link_kind = "none"; self.bus_input.blockSignals(True); self.bus_input.clear(); self.bus_input.blockSignals(False)
            self._set_storage_message(f"Disk {dnum} cannot be attached: {disk_usb_attach_block_reason(disk, self.match_results)}"); self._update_controls(); return
        m = self.match_results.get(disk_key(disk)) or {}
        conf = link_kind if link_kind in {"exact","unconfirmed","ambiguous","none","recovered"} else str(m.get("confidence") or "none")
        disk_busid = str((device or {}).get("busid") or (device or {}).get("BusId") or m.get("busid") or "").strip() if conf in {"exact", "unconfirmed", "recovered"} else ""
        self.pending_disk = disk; self.pending_disk_busid = disk_busid; self.pending_disk_link_kind = conf if (disk_busid or conf == "ambiguous") else "none"
        self.bus_input.blockSignals(True); self.bus_input.setText(disk_busid); self.bus_input.blockSignals(False)
        if row is not None: self.device_tree.setCurrentItem(row)
        if conf == "exact" and disk_busid: msg = f"Selected Disk {dnum}. Exact PnP match to BUSID {disk_busid}."
        elif conf == "unconfirmed" and disk_busid: msg = f"Selected Disk {dnum}. Unconfirmed VID:PID match to BUSID {disk_busid} (confirmation required)."
        elif conf == "ambiguous": msg = f"Selected Disk {dnum}. Ambiguous USB match - enter and confirm the intended BUSID manually."
        elif conf == "recovered" and disk_busid: msg = f"Recovered Disk {dnum} on BUSID {disk_busid}."
        else: msg = f"Selected Disk {dnum}. Enter the intended USB/IP BUSID above."
        self._set_storage_message(msg); self._update_controls()
    def _device_tree_item_selected(self, item, _column=0):
        if item is None:
            return
        payload = item.data(0, Qt.UserRole)
        if not isinstance(payload, dict):
            return
        kind = payload.get("kind")
        if kind in {"orphan_partition", "orphan_volume"}:
            self.pending_disk = None
            self.pending_disk_busid = ""
            self.pending_disk_link_kind = "unselected"
            self.bus_input.blockSignals(True)
            self.bus_input.clear()
            self.bus_input.blockSignals(False)
            if kind == "orphan_volume":
                volume = payload.get("volume") or {}
                drive = str(volume.get("DriveLetter") or "").strip()
                label = str(volume.get("FileSystemLabel") or "").strip()
                name = label or (f"{drive}:" if drive else "unnamed volume")
                self._set_storage_message(
                    f"Selected standalone volume '{name}'. Windows did not provide a unique physical-disk association; this row is informational and cannot be attached by itself."
                )
            else:
                part = payload.get("part") or {}
                self._set_storage_message(
                    f"Selected unassociated Partition {part.get('Number', '?')} on Disk {part.get('DiskNumber', '?')}. No unique parent disk is available as an attachment target."
                )
            self._update_controls()
            return
        if kind in {"partition", "volume"}:
            parent_payload = payload
            parent_item = item.parent()
            while parent_item is not None:
                candidate = parent_item.data(0, Qt.UserRole)
                if isinstance(candidate, dict) and candidate.get("kind") == "disk":
                    parent_payload = candidate
                    break
                parent_item = parent_item.parent()
            if isinstance(parent_payload, dict) and parent_payload.get("kind") == "disk":
                parent_disk = parent_payload.get("disk") or payload.get("disk") or {}
                disk_number = parent_disk.get("Number", "?")
                self._select_disk_action(
                    parent_disk, parent_payload.get("device"), None,
                    str(parent_payload.get("link_kind") or ""),
                )
                if kind == "partition":
                    part_number = (payload.get("part") or {}).get("Number", "?")
                    self._set_storage_message(
                        f"Selected Partition {part_number} on Disk {disk_number}. "
                        + (f"Attach & Mount disk will use the whole Disk {disk_number}; no partition-only mount is available."
                           if is_usb_attach_eligible_disk(parent_disk, self.match_results)
                           else "The parent disk is visible for inventory but is not eligible for USB/IP attachment.")
                    )
            return
        if kind == "disk" and isinstance(payload.get("disk"), dict):
            self._select_disk_action(
                payload["disk"], payload.get("device"), item,
                str(payload.get("link_kind") or ""),
            )
    def _resolve_tree_item_explorer_targets(self, item) -> list[tuple[str, str]]:
        if item is None or not isinstance((pl := item.data(0, Qt.UserRole)), dict): return []
        k = pl.get('kind')
        bid = str((pl.get('device') or {}).get('BusId') or str()).strip()
        ent = self.mounted.get(bid) if bid else None
        if isinstance(ent, dict) and (paths := list(ent.get('mounted_paths') or [])):
            dis = str(ent.get('distro') or self.distro or str())
            if k == 'partition':
                pno = int((pl.get('part') or {}).get('Number') or 0)
                pmap = dict(zip(list(ent.get('mounted_part_numbers') or []), paths))
                sel = [pmap[pno]] if pno in pmap else paths
                return [('Open '+t.split('/')[-1]+' in File Explorer', '\\'*2 + 'wsl.localhost\\' + dis + t.replace('/', '\\')) for t in sel]
            return [('Open '+t.split('/')[-1]+' in File Explorer', '\\'*2 + 'wsl.localhost\\' + dis + t.replace('/', '\\')) for t in paths]
        if k in ('partition', 'orphan_partition'):
            pt = pl.get('part') or {}
            dls = self._unique_text([v.get('DriveLetter') for v in (pt.get('Volumes') or [])] + [pt.get('DriveLetter')])
            return [('Open '+d.rstrip(':')+': in File Explorer', d.rstrip(':')+':\\') for d in dls if len(d.rstrip(':')) == 1 and d.rstrip(':').isalpha()]
        if k == 'orphan_volume':
            dl = str((pl.get('volume') or {}).get('DriveLetter') or str()).strip().rstrip(':')
            return [('Open '+dl+': in File Explorer', dl+':\\')] if len(dl) == 1 and dl.isalpha() else []
        if k == 'disk':
            sparts = sorted((pl.get('disk') or {}).get('Partitions') or [], key=lambda x: int(x.get('Number') or 0))
            dls = self._unique_text([v.get('DriveLetter') for pt in sparts for v in (pt.get('Volumes') or [])] + [pt.get('DriveLetter') for pt in sparts])
            return [('Open '+d.rstrip(':')+': in File Explorer', d.rstrip(':')+':\\') for d in dls if len(d.rstrip(':')) == 1 and d.rstrip(':').isalpha()]
        return []
    def _device_tree_context_menu(self, pos):
        item = self.device_tree.itemAt(pos)
        if item is not None: self.device_tree.setCurrentItem(item); self._device_tree_item_selected(item)
        menu = QMenu(self)
        menu.setStyleSheet("QMenu { background: #dcecff; border: 1px solid #85acd5; padding: 2px; } QMenu::item { background: #dcecff; color: #202832; font-weight: 700; padding: 4px 14px; } QMenu::item:selected { background: #cde3ff; color: #202832; } QMenu::item:disabled { background: #dcecff; color: #8c96a0; font-weight: 700; } QMenu::separator { border: none; border-top: 1px solid #85acd5; height: 1px; margin: 4px 8px; }")
        a1 = menu.addAction(self.attach_button.text()); a1.setEnabled(self.attach_button.isEnabled())
        targets = self._resolve_tree_item_explorer_targets(item)
        act_map = {(menu.addSeparator(), menu.addAction(lbl))[1]: ep for lbl, ep in targets} if targets else dict()
        if not targets:
            menu.addSeparator()
            rt = (' '.join(item.text(c) for c in (0, 4, 5)).lower()) if item is not None else str()
            is_lx = any(w in rt for w in ("linux", "ext2", "ext3", "ext4", "btrfs", "xfs", "f2fs", "zfs", "swap"))
            ad = menu.addAction("Linux based, can't open in File Explorer" if is_lx else "Can't open in File Explorer"); ad.setEnabled(False)
        ch = menu.exec_(self.device_tree.viewport().mapToGlobal(pos))
        if ch == a1 and a1.isEnabled(): self.attach_clicked()
        elif ch in act_map:
            try: os.startfile(act_map[ch])
            except Exception as exc: QMessageBox.warning(self, APP_NAME, "Could not open File Explorer:" + '\n' + str(exc))
    def _bus_text_changed(self, _text: str = ""):
        if self.pending_disk is not None:
            current = self.bus_input.text().strip()
            if current != self.pending_disk_busid:
                self.pending_disk_busid = current
                self.pending_disk_link_kind = "manual" if current else "none"
                disk_number = self.pending_disk.get("Number", "?")
                if current:
                    self._set_storage_message(
                        f"BUSID {current} entered for Disk {disk_number}. "
                        "Windows has not verified this disk-to-device association."
                    )
                else:
                    self._set_storage_message(
                        f"Disk {disk_number} selected. Enter the intended USB/IP BUSID above."
                    )
        self._update_controls()
    def _save_current_settings(self):
        cn = self.mount_name_input.text().strip()
        save_persisted_settings({
            "last_distro": self.distro,
            "read_only_default": self.read_only.isChecked(),
            "mount_without_asking": self.mount_no_ask.isChecked(),
            "quit_ignores_mounts": self.quit_ignores_mounts.isChecked(),
            "auto_open_mounts": self.auto_open_mounts.isChecked(),
            "auto_open_startup_mounts": self.auto_open_startup_mounts.isChecked(),
            "auto_close_mounts": self.auto_close_mounts.isChecked(),
            "custom_name": cn if cn else "no",
        })
    def _setting_toggled(self, checked: bool, label: str = ''):
        self._save_current_settings()
        if label:
            st = "ON" if checked else "OFF"
            self.log(f'Option {label!r}: {st}.', 'INFO')
    def _prewarm_distro(self, d: str):
        if not d or os.name != 'nt' or self._quitting_unmount: return
        old = self._prewarm_state
        if old and old[0] == d: return
        self._prewarm_state = (d, 0)
        def _run():
            if old and old[1] and not any(str(e.get('distro') or '') == old[0] for e in self.mounted.values()):
                try: stop_wsl_keepalive(old[0], old[1])
                except Exception: pass
            if self._quitting_unmount or self.distro != d: return
            pid = ensure_wsl_keepalive(d)
            try: _wsl_exec(d, ['modprobe', 'vhci_hcd'], timeout=6.0)
            except Exception: pass
            if self.distro == d and not self._quitting_unmount: self._prewarm_state = (d, pid) if pid else None
        t = threading.Thread(target=_run, daemon=True); self._prewarm_thread = t; t.start()
    def _distro_changed(self, value: str):
        self._distro_user_picked = True
        self.distro = value.strip()
        if self.distro:
            self._save_current_settings()
            self.log(f"Selected WSL distribution '{self.distro}'.", "INFO")
            self._prewarm_distro(self.distro)
    def _update_controls(self):
        idle = (not self._busy and self.worker is None and self.pending_task is None)
        has_mount = bool(self.mounted)
        busid = self.bus_input.text().strip()
        valid_bus = bool(re.fullmatch(r"\d+-\d+(?:\.\d+)*", busid))
        pending_attachable = bool(self.pending_disk is not None and is_usb_attach_eligible_disk(self.pending_disk, self.match_results, allow_manual_busid=True))
        already_mounted = busid in self.mounted
        self.attach_button.setEnabled(idle and bool(self.distro) and pending_attachable and valid_bus and not already_mounted)
        self.rescan_button.setEnabled(idle)
        self.bus_input.setEnabled(idle)
        self.distro_combo.setEnabled(idle)
        current_entry = self._current_mounted_entry() if has_mount else None
        stale_record = bool(current_entry and current_entry.get("recovery_record_only"))
        self.flush_button.setEnabled(idle and has_mount and not stale_record)
        self.unmount_button.setEnabled(idle and has_mount)
        self.eject_button.setEnabled(idle and has_mount)
        self.options_btn.setEnabled(idle)
        self.stop_wsl_action.setEnabled(idle)
        cur_bid = str((current_entry or {}).get('bus_id') or '').strip()
        self.attach_button.setText(f'Attach && Mount disk ({busid})' if (pending_attachable and valid_bus) else 'Attach && Mount disk')
        self.unmount_button.setText(f'Unmount ({cur_bid})' if cur_bid else 'Unmount')
        self.eject_button.setText(f'Safely eject ({cur_bid})' if cur_bid else 'Safely eject')
        self.mount_name_input.setEnabled(idle)
    def _append_activity(self, line: str):
        try:
            with open(self._status_log_path, "a", encoding="utf-8") as _lf: _lf.write(line + "\n")
        except Exception: pass
        clean_line = re.sub(r"[\r\n]+", " ", str(line)).strip()
        self.log_box.appendPlainText(clean_line)
        # Bold highlight for manual-rescan hotplug prompt without leaking Bold to subsequent lines
        c = self.log_box.textCursor(); c.movePosition(c.MoveOperation.End); c.select(c.SelectionType.BlockUnderCursor); fmt = c.charFormat(); fmt.setFontWeight(QFont.Weight.Bold if "USB device change detected - press Rescan when ready." in clean_line else QFont.Weight.Normal); c.setCharFormat(fmt); fmt.setFontWeight(QFont.Weight.Normal); self.log_box.setCurrentCharFormat(fmt)
        scrollbar = self.log_box.verticalScrollBar()
        scrollbar.setValue(scrollbar.maximum())
    def log(self, message: str, level: str = "INFO"):
        self._append_activity(f"{time.strftime('%H:%M:%S')} [{level}] {message}")
    def set_status(self, message: str):
        self._append_activity(f"{time.strftime('%H:%M:%S')} [STATUS] {message}")
    def _set_busy(self, busy: bool):
        self._busy = bool(busy)
        if self._busy:
            self.busy_overlay.setGeometry(self.centralWidget().geometry())
            self.busy_overlay.set_running(True, "Working…")
            self.busy_overlay.raise_()
        else:
            self.busy_overlay.set_running(False)
        self._update_controls()
    def start_task(self, function: Callable[..., Any], success: Callable[..., Any], *args: Any) -> None:
        if self.worker is not None:
            if self.pending_task is None:
                self.pending_task = (function, success, args)
            self._set_busy(True)
            return
        self._set_busy(True)
        worker = Worker(function, *args)
        self.worker = worker
        worker.log_event.connect(self.log)
        worker.status_event.connect(self.set_status)
        worker.completed.connect(success)
        worker.failed.connect(self.task_failed)
        worker.finished.connect(self.task_finished)
        worker.start()
    def task_failed(self, message: str):
        short = message.split("\n\n", 1)[0]
        self.log(short, "ERROR")
        self.set_status("Operation failed - see activity log.")
        QMessageBox.warning(self, APP_NAME, short)
    def task_finished(self):
        if self.worker:
            self.worker.deleteLater()
        self.worker = None
        if self.pending_task is not None:
            function, success, args = self.pending_task
            self.pending_task = None
            self._set_busy(True)
            QTimer.singleShot(0, lambda: self.start_task(function, success, *args))
        else:
            self._set_busy(False)
    # === 2.5 STARTUP OWNERSHIP CHECK, MANUAL RESCAN & STAGE 1/2 HANDLERS ===
    # Checks is_vmmem_running() before touching WSL; restores all 8 INI-style settings & custom mount_name with signals blocked.
    def startup(self):
        if os.name != "nt":
            QMessageBox.critical(self, APP_NAME, "This application requires Windows.")
            return
        if not is_admin():
            self.log(
                "Running without administrator privileges. Read-only inventory may still work, "
                "but usbipd bind requires elevation; use an elevated launch before attaching a new device.",
                "WARN",
            )
        try:
            json_ok, json_err = check_state_file_access()
            if not json_ok:
                self.log(f"State file access warning ({APP_STATE_FILE.name}): {json_err}", "WARN")
            persisted_mounts = load_persisted_mounts()
            persisted_owned = load_vmmem_owned()
            saved_settings = load_persisted_settings()
            v_state = is_vmmem_running()
            if v_state is False:
                self.vmmem_owned_by_us = True
                save_vmmem_owned(True)
            else:
                self.vmmem_owned_by_us = bool(persisted_owned or persisted_mounts)
            for cb, key in ((self.read_only,"read_only_default"),(self.mount_no_ask,"mount_without_asking"),(self.quit_ignores_mounts,"quit_ignores_mounts"),(self.auto_open_mounts,"auto_open_mounts"),(self.auto_open_startup_mounts,"auto_open_startup_mounts"),(self.auto_close_mounts,"auto_close_mounts")):
                cb.blockSignals(True)
                cb.setChecked(_as_bool_setting(saved_settings.get(key)))
                cb.blockSignals(False)
            saved_cn = str(saved_settings.get("custom_name") or "").strip()
            self.mount_name_input.blockSignals(True)
            self.mount_name_input.setText("" if saved_cn.lower() == "no" else saved_cn)
            self.mount_name_input.blockSignals(False)
            saved_distro = str(saved_settings.get("last_distro") or "").strip()
            init_distros = list(dict.fromkeys([d for d in [saved_distro] + [x.get("distro") for x in persisted_mounts if x.get("distro")] if d]))
            self.distros = init_distros
            self.distro_combo.blockSignals(True)
            self.distro_combo.clear()
            self.distro_combo.addItems(self.distros)
            if saved_distro in self.distros:
                self.distro_combo.setCurrentIndex(self.distro_combo.findText(saved_distro))
            self.distro_combo.blockSignals(False)
            self.distro = self.distro_combo.currentText().strip()
            self._distro_saved = saved_distro
            self._distro_t0 = time.perf_counter()
            wd = Worker(lambda _l, _s: get_wsl_distros())
            self._distro_worker = wd
            wd.completed.connect(self._on_distros_ready)
            wd.failed.connect(self._on_distros_failed)
            wd.finished.connect(lambda: (setattr(self, "_distro_worker", None), wd.deleteLater()))
            wd.start()
            self.set_status("Running the startup inventory once - press Rescan to refresh later.")
            self.scan(manual=False)
        except Exception as exc:
            self.log(str(exc), "ERROR")
            self.set_status("Startup check failed - see activity log.")
            QMessageBox.warning(self, APP_NAME, str(exc))
    def _on_distros_ready(self, res):
        el = time.perf_counter() - self._distro_t0
        ok = write_scan_timing_report("startup_wsl_dropdown", el)
        self.log(f"[TIMING] Startup WSL dropdown discovery: {el:.2f}s; { 'details saved to status.log' if ok else 'timing file could not be written' }", "INFO")
        self.distros, dflt = res
        pref = self._distro_saved if self._distro_saved in self.distros else dflt
        cur = self.distro_combo.currentText().strip()
        self.distro_combo.blockSignals(True)
        self.distro_combo.clear()
        self.distro_combo.addItems(self.distros)
        target = cur if (self._distro_user_picked and cur in self.distros) else pref
        idx = self.distro_combo.findText(target)
        if idx >= 0:
            self.distro_combo.setCurrentIndex(idx)
        self.distro_combo.blockSignals(False)
        self.distro = self.distro_combo.currentText().strip()
        self._update_controls()
        if self.distros:
            self.log(f"WSL distribution selected: '{self.distro}'.", "INFO")
            self._prewarm_distro(self.distro)
    def _on_distros_failed(self, msg):
        el = time.perf_counter() - self._distro_t0
        write_scan_timing_report("startup_wsl_dropdown", el)
        short = msg.split("\n\n", 1)[0]
        self.log(f"WSL distributions could not be enumerated: {short}", "WARN")
        self._update_controls()
    def _finish_scan_timing(self):
        started = self._scan_started_at
        if started is None:
            return
        self._scan_started_at = None
        elapsed = time.perf_counter() - started
        report_saved = write_scan_timing_report("end_to_end_scan", elapsed)
        detail = "recorded in status.log" if report_saved else "timing file could not be written"
        self.log(f"[TIMING] Complete scan (inventory + PnP): {elapsed:.2f}s; {detail}", "INFO")
    def scan(self, manual: bool = True):
        if self.worker is not None or self.pending_task is not None: return
        if self.worker is not None or self.pending_task is not None:
            return
        self._scan_started_at = time.perf_counter()
        if manual:
            self.set_status("Rescan requested - refreshing Windows storage and USB/IP inventory.")
        self.start_task(get_full_inventory, self.scan_completed)
    def scan_completed(self, data: InventorySnapshot) -> None:
        if isinstance(data, dict):
            self.inventory = list(data.get("disks") or [])
            self.orphan_partitions = list(data.get("orphan_partitions") or [])
            self.volumes = list(data.get("volumes") or [])
            self.storage_query_status = dict(data.get("storage_query_status") or {})
            self.storage_query_errors = list(data.get("storage_query_errors") or [])
            self.usb_devices = list(data.get("usbip_endpoints") or data.get("usb_devices") or [])
            self._usbip_available = bool(data.get("usbip_available", True))
            self._usbip_error = str(data.get("usbip_error") or "")
            recovered = list(data.get("recovered_mounts") or data.get("recovered") or [])
        else:
            self.inventory = list(data or []); self.orphan_partitions = []; self.volumes = []; self.storage_query_status = {}; self.storage_query_errors = []; self.usb_devices = []; self._usbip_available = False; self._usbip_error = "Invalid inventory snapshot"; recovered = []
        rec_by_bid = {str(e["bus_id"]): e for e in recovered if isinstance(e, dict) and e.get("bus_id")}
        if self._usbip_available: self.mounted = rec_by_bid
        else:
            merged = {str(k): v for k, v in self.mounted.items()}
            merged.update(rec_by_bid); self.mounted = merged
        self.match_results = {}; self._reset_pending()
        self._refresh_mounted_folders()
        if not self._startup_auto_opened:
            self._startup_auto_opened = True
            # Controlled independently by Open mounts on startup option
            if self.auto_open_startup_mounts.isChecked():
                for entry in recovered: self._open_entry_folders(entry)
        if self.inventory or self.usb_devices:
            self._set_storage_message("Reading every Windows-reported disk and partition. Internal/system disks remain visible but cannot be attached to WSL.")
            self.start_task(identify_all_devices, self.identification_completed, self.inventory, self.usb_devices)
        else:
            self._populate_disks()
            self.set_status("Windows storage scan complete.")
    def identification_completed(self, results: DiskMatchMap) -> None:
        self.match_results = results or {}
        attachable_count = 0
        required_storage_sources = ("Disks", "Partitions", "Volumes", "SystemDrive")
        incomplete_storage_sources = [
            name for name in required_storage_sources
            if self.storage_query_status.get(name) not in {"ok", "success"}
        ]
        storage_inventory_complete = not incomplete_storage_sources
        for disk in self.inventory:
            match = self.match_results.get(disk_key(disk)) or {}
            disk["StorageInventoryComplete"] = storage_inventory_complete
            disk["StorageInventoryIncompleteSources"] = list(incomplete_storage_sources)
            disk["UsbTransportProven"] = bool(match.get("usb_transport_proven"))
            disk["IsAttachEligible"] = is_usb_attach_eligible_disk(disk, self.match_results)
            disk["AttachBlockReason"] = disk_usb_attach_block_reason(disk, self.match_results)
            if disk["IsAttachEligible"]:
                attachable_count += 1
        self._select_default_candidate()
        self._populate_disks()
        self._update_controls()
        self._finish_scan_timing()
        partition_count = sum(len(disk.get("Partitions") or []) for disk in self.inventory) + len(self.orphan_partitions)
        volume_count = len(self.volumes)
        incomplete = [name for name, state in self.storage_query_status.items() if state not in {"ok", "success"}]
        if incomplete:
            self.set_status(
                f"Windows storage inventory PARTIAL: {len(self.inventory)} disk(s), {partition_count} partition(s), "
                f"{volume_count} volume(s); unavailable sources: {', '.join(incomplete)}."
            )
        else:
            self.set_status(
                f"Windows storage inventory complete: {len(self.inventory)} disk(s), {partition_count} partition(s), "
                f"{volume_count} volume(s); {attachable_count} USB/SD disk(s) eligible for attachment."
            )
    def _select_default_candidate(self):
        self.pending_disk = None
        self.pending_disk_busid = ""
        self.pending_disk_link_kind = ""
        self.bus_input.clear()
        if self.mounted:
            entry = next(iter(self.mounted.values()))
            busid = str(entry.get("bus_id") or "")
            snapshot = entry.get("disk_snapshot")
            if busid:
                self.bus_input.setText(busid)
            if isinstance(snapshot, dict):
                self.pending_disk = snapshot
            self._set_storage_message(
                f"Recovered BUSID {busid or 'unknown'} from an earlier session. "
                "Use Unmount or Safely eject to return it to Windows. No new device is selected for mounting."
            )
            return
        self._set_storage_message(
            "Startup scan complete. Nothing is selected or mounted automatically. "
            "All Windows disks, partitions and volumes are shown. Select an eligible external USB/SD disk; enter its BUSID if Windows cannot identify it directly."
        )
    def _open_entry_folders(self, entry: MountedSessionRecord) -> None:
        if not isinstance(entry, dict) or entry.get("recovery_record_only"): return
        dis = str(entry.get("distro") or self.distro or "")
        for target in (entry.get("mounted_paths") or []):
            if not target: continue
            win_path = rf"\\wsl.localhost\{dis}" + str(target).replace("/", "\\")
            try: os.startfile(win_path)
            except Exception as exc: self.log(f"Could not auto-open {win_path}: {exc}", "WARN")
    def _open_mounted_folder(self, item: QListWidgetItem):
        val = item.data(Qt.UserRole)
        path = str(val[0] if isinstance(val, tuple) else (val or ""))
        if path:
            try:
                os.startfile(path)
            except Exception as exc:
                QMessageBox.warning(self, APP_NAME, f"Could not open the WSL folder:\n{exc}")
    def _refresh_mounted_folders(self):
        self.folder_list.clear()
        for entry in self.mounted.values():
            distro = entry.get("distro") or self.distro
            paths = list(entry.get("mounted_paths") or [])
            if entry.get("recovery_record_only"):
                item = QListWidgetItem(f"Previous session record for BUSID {entry.get('bus_id')} - live WSL mount not confirmed; use Unmount to reconcile")
                item.setFlags(Qt.ItemIsEnabled)
                self.folder_list.addItem(item)
            elif not paths:
                item = QListWidgetItem(f"BUSID {entry.get('bus_id')} is attached to WSL (no managed partition mount found)")
                item.setFlags(Qt.ItemIsEnabled)
                self.folder_list.addItem(item)
            stats_map = entry.get('mount_stats') or entry.get('mounted_stats') or {}
            for target in paths:
                win_path = rf"\\wsl.localhost\{distro}" + target.replace("/", "\\")
                st = stats_map.get(target) if isinstance(stats_map, dict) else None
                sp = (' '*3 + '[' + str(round(st['free']/(1024**3), 2)) + ' GB free / ' + str(round(st['total']/(1024**3), 2)) + ' GB]') if isinstance(st, dict) and st.get('total') else str()
                item = QListWidgetItem(f"{target}    →    {win_path}{sp}")
                item.setData(Qt.UserRole, (win_path, str(entry.get("bus_id") or "")))
                self.folder_list.addItem(item)
        if not self.folder_list.count():
            item = QListWidgetItem("No managed WSL mounts currently active")
            item.setFlags(Qt.ItemIsEnabled)
            self.folder_list.addItem(item)
        self.folder_list.scrollToBottom()
    # === 2.6 ATTACH, FLUSH, UNMOUNT, SAFELY EJECT & STOP WSL VM ACTIONS ===
    def attach_clicked(self):
        if self.worker is not None or self.pending_task is not None: return
        if not self.pending_disk: QMessageBox.information(self, APP_NAME, "Select an eligible external USB/SD whole disk first."); return
        if not is_usb_attach_eligible_disk(self.pending_disk, self.match_results, allow_manual_busid=True): QMessageBox.warning(self, APP_NAME, "Selected disk is not eligible for USB/IP attachment."); return
        busid = self.bus_input.text().strip()
        if busid in self.mounted and self.mounted[busid].get("status") != "pending_cleanup": QMessageBox.information(self, APP_NAME, f"BUSID {busid} is already attached and mounted in WSL."); return
        if not re.fullmatch(r"\d+-\d+(?:\.\d+)*", busid): QMessageBox.warning(self, APP_NAME, "Enter a valid BUSID, e.g. 2-3 or 2-1.3."); return
        m_rec = self.match_results.get(disk_key(self.pending_disk))
        conf = self.pending_disk_link_kind or "none"
        needs_confirm = (not self.mount_no_ask.isChecked()) or (conf != "exact") or (not self._usbip_available)
        if needs_confirm:
            warn = ""
            if not self._usbip_available: warn += "\n\nWARNING: usbipd list failed transiently; live USB/IP endpoint state could not be verified."
            elif conf == "unconfirmed": warn += "\n\nIMPORTANT: Single VID:PID match only (unconfirmed PnP parent chain). Confirm before attaching."
            elif conf != "exact": warn += "\n\nIMPORTANT: Manual/unverified BUSID association. Confirm you verified the physical USB device."
            if QMessageBox.question(self, APP_NAME, "Attach the entire USB device to WSL and mount all supported partitions on the selected disk?" + warn, QMessageBox.Yes | QMessageBox.No, QMessageBox.No) != QMessageBox.Yes: return
        usb_id = next((x for x in self.usb_devices if str(x.get("busid") or x.get("BusId")) == busid), None)
        self.start_task(attach_and_mount, self.mount_completed, self.pending_disk, busid, self.distro, self.read_only.isChecked(), (self.mount_name_input.text().strip() or None), m_rec, usb_id)
    def mount_completed(self, entry: MountedSessionRecord) -> None:
        self.mounted[str(entry["bus_id"])] = entry
        self.pending_disk = None; self.pending_disk_busid = ""; self.pending_disk_link_kind = ""; self.bus_input.clear()
        self._refresh_mounted_folders()
        self._populate_disks()
        self._set_storage_message(f"Mounted supported partitions from selected Disk {entry.get('disk_number', '?')} via BUSID {entry['bus_id']} in {entry.get('distro', self.distro)}.")
        self.set_status("Mounted successfully - supported filesystem folders for the selected whole disk are available above.")
        self.log(f"Mounted paths: {', '.join(entry.get('mounted_paths') or [])}.", "INFO")
        self._update_controls()
        if self.auto_open_mounts.isChecked(): self._open_entry_folders(entry)
    def _current_mounted_entry(self) -> MountedSessionRecord | None:
        it = self.folder_list.currentItem()
        val = it.data(Qt.UserRole) if it is not None else None
        bid = val[1] if isinstance(val, tuple) and len(val) > 1 else ""
        return self.mounted.get(bid) or next(iter(self.mounted.values()), None)
    def flush_clicked(self):
        if self.worker is not None or self.pending_task is not None:
            return
        entry = self._current_mounted_entry()
        if not entry:
            QMessageBox.information(self, APP_NAME, "No managed WSL mount is currently active.")
            return
        self.start_task(flush_writes, self.flush_completed, entry, entry.get("distro") or self.distro)
    def flush_completed(self, _result):
        self.set_status("Writes flushed. The device remains mounted and attached to WSL.")
    def _close_explorer_wsl_paths(self, entry: MountedSessionRecord | None) -> None:
        if not isinstance(entry, dict): return
        dis = str(entry.get('distro') or self.distro or '')
        mps = [mp.replace('/', '\\').rstrip('\\') for mp in (entry.get('mounted_paths') or []) if mp]
        base = '\\\\wsl.localhost\\' + dis + '\\mnt\\wsl\\wsl-sd'
        close_explorer_paths(['\\\\wsl.localhost\\' + dis + mp for mp in mps] + [base])
    def unmount_clicked(self):
        if self.worker is not None or self.pending_task is not None:
            return
        entry = self._current_mounted_entry()
        if not entry:
            QMessageBox.information(self, APP_NAME, "No managed WSL mount is currently active.")
            return
        self._close_explorer_wsl_paths(entry)
        self.start_task(safe_unmount, self.unmount_completed, entry, entry.get("distro") or self.distro)
    def _reset_pending(self, lk='none'):
        self.pending_disk=None; self.pending_disk_busid=''; self.pending_disk_link_kind=lk; self.bus_input.blockSignals(True); self.bus_input.clear(); self.bus_input.blockSignals(False)
    def _post_detach_ui(self, bid, det):
        self._prewarm_state=None; self._prewarm_distro(self.distro)
        if det: self.mounted.pop(bid, None)
        elif bid in self.mounted: self.mounted[bid]={**self.mounted[bid],'mounted_paths':[],'usbip_detach_state':'unknown'}
        self._reset_pending(); self._refresh_mounted_folders(); self._populate_disks()
    def unmount_completed(self, res):
        ok=bool(res.get('ok')); self._post_detach_ui(str(res.get('bus_id') or ''), ok); w=str(res.get('warning') or 'USB/IP detachment state is unknown.')
        self.set_status('Unmounted from WSL and detached; the device is back under Windows control.' if ok else w)
        if not ok: QMessageBox.warning(self, APP_NAME, w)
        self._update_controls()
    def eject_clicked(self):
        if self.worker is not None or self.pending_task is not None:
            return
        entry = self._current_mounted_entry()
        if not entry:
            QMessageBox.information(self, APP_NAME, "No managed WSL mount is currently active.")
            return
        self._close_explorer_wsl_paths(entry)
        self.start_task(safe_eject, self.eject_completed, entry, entry.get("distro") or self.distro)

    def stop_wsl_clicked(self):
        if getattr(self, '_prewarm_thread', None) and self._prewarm_thread.is_alive(): QApplication.processEvents(); self._prewarm_thread.join(timeout=4.0)
        if self.worker is not None or self.pending_task is not None: return
        extra = ('\n\nWARNING: ' + str(len(self.mounted)) + ' active/stuck mount(s) will be forcefully dropped; unsaved writes may be lost if WSL is hung.') if self.mounted else ''
        ans = QMessageBox.warning(self, APP_NAME, 'Stop the WSL VM and stop the WSL host service?\n\nThis will immediately terminate ALL running WSL distributions and terminals on this PC.' + extra, QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if ans != QMessageBox.Yes: return
        entries = list(self.mounted.values())
        for ent in entries: self._close_explorer_wsl_paths(ent)
        self.start_task(stop_wsl_vm, self.stop_wsl_completed, entries)

    def stop_wsl_completed(self, res: dict[str, Any]) -> None:
        ok = bool(res.get("ok")) if isinstance(res, dict) else bool(res)
        msg = str(res.get("message") or "WSL VM and WSL host service stopped.") if isinstance(res, dict) else "WSL VM and WSL host service stopped."
        if ok:
            self.mounted.clear(); self.vmmem_owned_by_us = False; self._prewarm_state = None
        else:
            self.mounted = {str(r["bus_id"]): r for r in load_persisted_mounts() if isinstance(r, dict) and r.get("bus_id")}
            QMessageBox.warning(self, APP_NAME, msg)
        self.pending_disk = None; self.pending_disk_busid = ""; self.pending_disk_link_kind = "none"; self.bus_input.clear()
        self._refresh_mounted_folders(); self._populate_disks(); self._update_controls(); self.set_status(msg)
    def eject_completed(self, res):
        self._post_detach_ui(str(res.get('bus_id') or ''), res.get('usbip_detach_state')=='detached')
        ej=bool(res.get('windows_ejected')); em=str(res.get('eject_message') or 'Windows could not safely eject the device.')
        self.set_status('Safely ejected from WSL and Windows. The device can now be physically removed.' if ej else em)
        if not ej: QMessageBox.warning(self, APP_NAME, em)
        self._update_controls()
    # === 2.7 HOTPLUG STATUS HINT & CONTROLLED CLOSE EVENT STATE MACHINE ===
    # WM_DEVICECHANGE only updates status text (no auto-rescan); closeEvent unmounts sequentially without UI freeze.
    def nativeEvent(self, event_type, message):
        if os.name == "nt" and bytes(event_type) == b"windows_generic_MSG":
            try:
                msg = wt.MSG.from_address(int(message))
                if msg.message == 0x0219 and int(msg.wParam) in (0x8000, 0x8004, 0x0007):
                    if hasattr(self, "_hotplug_timer"):
                        self._hotplug_timer.start(1800)
            except Exception:
                pass
        return super().nativeEvent(event_type, message)
    def _on_hotplug_debounced(self):
        self.set_status("USB device change detected - press Rescan when ready.")
    def resizeEvent(self, event):
        super().resizeEvent(event)
        overlay = getattr(self, "busy_overlay", None)
        central = self.centralWidget()
        if overlay is not None and central is not None:
            overlay.setGeometry(central.geometry())
            if overlay.isVisible():
                overlay.raise_()
    def closeEvent(self, event):
        _close_t0 = time.perf_counter()
        try:
            if hasattr(self, "_hotplug_timer"): self._hotplug_timer.stop()
            if self._allow_close:
                if self.worker and self.worker.isRunning(): self.worker.wait(4000)
                if self._distro_worker and self._distro_worker.isRunning(): self._distro_worker.wait(2000)
                event.accept(); return
            if self._quitting_unmount or (self.worker and self.worker.isRunning()):
                QMessageBox.information(self, APP_NAME, "Wait for the current operation to finish before closing.")
                event.ignore(); return
            entries = list(self.mounted.values())
            if entries:
                do_um = self.auto_close_mounts.isChecked()
                if not self.quit_ignores_mounts.isChecked():
                    cnt = len(entries)
                    box = QMessageBox(QMessageBox.Warning, APP_NAME, f"{cnt} USB device{'s' if cnt != 1 else ''} {'are' if cnt != 1 else 'is'} still attached/mounted.", QMessageBox.NoButton, self)
                    b_um = box.addButton("Unmount && Quit", QMessageBox.AcceptRole)
                    b_kp = box.addButton("Keep Mounted && Quit", QMessageBox.DestructiveRole)
                    b_cn = box.addButton(QMessageBox.Cancel)
                    b_um.setMinimumWidth(160); b_kp.setMinimumWidth(195); b_cn.setMinimumWidth(110)
                    box.setDefaultButton(b_um if do_um else b_kp); box.adjustSize(); box.exec_()
                    if box.clickedButton() == b_um: do_um = True
                    elif box.clickedButton() == b_kp: do_um = False
                    else: event.ignore(); return
                if do_um:
                    event.ignore(); self._quitting_unmount = True; self._update_controls()
                    def _abort_quit(msg: str):
                        self._quitting_unmount = False; self._update_controls(); self.set_status(msg)
                    def _um_done(res: dict[str, Any]):
                        self.unmount_completed(res)
                        if not res.get("ok"): _abort_quit(str(res.get("warning") or "Close aborted: unmount incomplete.")); return
                        _um_next()
                    def _um_next():
                        nxt = self._current_mounted_entry()
                        if nxt:
                            self._close_explorer_wsl_paths(nxt)
                            self.start_task(safe_unmount, _um_done, nxt, nxt.get("distro") or self.distro)
                        else:
                            if getattr(self, "_prewarm_thread", None) and self._prewarm_thread.is_alive(): self._prewarm_thread.join(timeout=4.0)
                            if self._prewarm_state and self._prewarm_state[1]:
                                try: stop_wsl_keepalive(*self._prewarm_state)
                                except Exception: pass
                                self._prewarm_state = None
                            def _f1(_l,_s):
                                if getattr(self,'_prewarm_thread',None) and self._prewarm_thread.is_alive(): self._prewarm_thread.join(timeout=4.0)
                                if self._prewarm_state and self._prewarm_state[1]:
                                    try: stop_wsl_keepalive(*self._prewarm_state)
                                    except Exception: pass
                                shutdown_wsl_if_owned(self.vmmem_owned_by_us, bool(self.mounted), _l)
                            self.start_task(_f1, lambda _r: (setattr(self,'_prewarm_state',None), setattr(self,'_quitting_unmount',False), setattr(self,'_allow_close',True), self.close()))
                    _um_next(); return
            event.ignore(); self._quitting_unmount = True; self._update_controls()
            def _f2(_l,_s):
                for ent in entries:
                    if ent.get('status')=='pending_cleanup' or ent.get('recovery_record_only'): continue
                    td=str(ent.get('distro') or self.distro or '')
                    try: flush_writes(_l,None,ent,td)
                    except Exception as exc: _l(f'Flush on close warning: {exc}','WARN')
                    if td:
                        pid=ensure_wsl_keepalive(td,_l)
                        if pid: ent['keepalive_pid']=pid; save_one_mount(ent)
                if getattr(self,'_prewarm_thread',None) and self._prewarm_thread.is_alive(): self._prewarm_thread.join(timeout=4.0)
                if self._prewarm_state and self._prewarm_state[1] and not any(str(e.get('distro') or '')==self._prewarm_state[0] for e in self.mounted.values()):
                    try: stop_wsl_keepalive(*self._prewarm_state)
                    except Exception: pass
                shutdown_wsl_if_owned(self.vmmem_owned_by_us, bool(self.mounted), _l)
            self.start_task(_f2, lambda _r: (setattr(self,'_prewarm_state',None), setattr(self,'_quitting_unmount',False), setattr(self,'_allow_close',True), self.close())); return
        finally:
            _close_dt = time.perf_counter() - _close_t0
            write_scan_timing_report("close_event", _close_dt)
            print(f"[TIMING] Window close (X clicked -> exit): {_close_dt:.3f}s", flush=True)
# === 2.8 APPLICATION ENTRYPOINT & UAC RELAUNCH ===
def main() -> int:
    elevation_warning = ""
    if os.name == "nt" and not is_admin():
        if relaunch_elevated(sys.argv[0], sys.argv[1:]):
            return 0
        elevation_warning = (
            "Automatic administrator elevation was cancelled or could not be started. "
            "Continuing with the current permissions; usbipd bind may fail until the app is relaunched elevated."
        )
    install_graceful_exit_handlers()
    QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
    QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)
    if hasattr(Qt, "HighDpiScaleFactorRoundingPolicy"):
        QApplication.setHighDpiScaleFactorRoundingPolicy(Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    app = QApplication(sys.argv)
    app.setWindowIcon(_build_app_icon())
    app.setApplicationName(APP_NAME)
    app.setStyle("Fusion")
    app.setFont(QFont("Segoe UI", 10))
    window = MainWindow()
    window.show()
    if elevation_warning:
        QTimer.singleShot(0, lambda message=elevation_warning: window.log(message, "WARN"))
    return app.exec_()
if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception:
        traceback.print_exc()
        input("Unexpected error. Press Enter to close...")
