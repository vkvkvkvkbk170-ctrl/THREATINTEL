"""Device Scanner: malware scan of a folder on this PC plus read-only security checks.
Runs in a background thread and the page polls for progress. Nothing is deleted;
flagged files can be moved to a quarantine folder."""
import hashlib
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

from flask import current_app

from integrations import clamav, yara_engine

MAX_FILES = 500          # files per single-folder scan
FULL_MAX_FILES = 3000    # files for the whole-device scan
MAX_FILE_MB = 25         # bigger files are skipped (clamd stream limit is 25 MB by default)
WORKERS = 8              # files scanned at the same time (clamd handles about 10)
CACHE_HOURS = 24         # clean files are not rescanned for this long if they did not change
# Media and font files are skipped: they are large, slow to scan and are not run as programs.
SKIP_EXT = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".ico", ".mp3", ".mp4", ".mkv", ".avi", ".mov", ".wav", ".flac", ".m4a", ".ttf", ".woff", ".woff2"}
_JOBS = {}
_LOCK = threading.Lock()
SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3, "ok": 4}
LABELS = {"downloads": "Downloads", "desktop": "Desktop", "documents": "Documents", "temp": "Temp", "startup": "Startup programs"}


# ------------------------------------------------------------------ folders
def _presets():
    home = Path.home()
    items = {"downloads": home / "Downloads", "desktop": home / "Desktop", "documents": home / "Documents",
             "temp": Path(os.environ.get("TEMP") or (home / "AppData" / "Local" / "Temp"))}
    if os.environ.get("APPDATA"):
        items["startup"] = Path(os.environ["APPDATA"]) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
    return items


def preset_list():
    return [{"key": k, "label": LABELS[k], "path": str(p)} for k, p in _presets().items()]


def resolve_folder(preset, custom):
    custom = (custom or "").strip().strip('"')
    if custom:
        p = Path(custom).expanduser()
    else:
        presets = _presets()
        if preset not in presets:
            raise ValueError("Choose a folder preset or type a folder path.")
        p = presets[preset]
    try:
        p = p.resolve()
        ok = p.is_dir()
    except OSError:
        ok = False
    if not ok:
        raise ValueError("That folder does not exist or cannot be opened.")
    return p


def _collect(folders, job, max_files):
    files, limit, seen = [], MAX_FILE_MB * 1048576, set()
    for folder in folders:
        for root, _dirs, names in os.walk(folder, followlinks=False):
            for n in names:
                p = Path(root) / n
                try:
                    if p.is_symlink() or not p.is_file():
                        continue
                    if p.stat().st_size > limit:
                        job["skipped"] += 1
                        continue
                except OSError:
                    job["skipped"] += 1
                    continue
                if p.suffix.lower() in SKIP_EXT:
                    job["skipped_types"] += 1
                    continue
                if _key(p) in seen:
                    continue
                if len(files) >= max_files:
                    job["truncated"] = True
                    return files
                seen.add(_key(p))
                files.append(p)
    return files


# ------------------------------------------------------------------ helpers
def categorize(sig):
    s = (sig or "").lower()
    tokens = re.split(r"[^a-z0-9]+", s)
    if "eicar" in s or ".test." in s:
        return "Test file (EICAR)"
    for word, label in (("ransom", "Ransomware"), ("trojan", "Trojan"), ("backdoor", "Trojan"), ("worm", "Worm"), ("virus", "Virus")):
        if word in s:
            return label
    if "pua" in tokens or "adware" in s or "miner" in s:
        return "Potentially unwanted"
    return "Other malware"


def _key(p):
    return os.path.normcase(os.path.normpath(str(p)))


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1048576), b""):
            h.update(chunk)
    return h.hexdigest()


def _add(job, title, severity, detail, fix=""):
    job["findings"].append({"title": title, "severity": severity, "detail": detail, "fix": fix})


# ------------------------------------------------------------------ jobs
def start_job(app, kind, preset="", custom=""):
    if kind not in ("malware", "vuln", "full"):
        raise ValueError("Unknown scan type.")
    folders = []
    if kind == "malware":
        folders = [resolve_folder(preset, custom)]
    elif kind == "full":
        folders = [p.resolve() for p in _presets().values() if p.is_dir()]
    with _LOCK:
        if any(j["state"] == "running" for j in _JOBS.values()):
            raise ValueError("A scan is already running. Wait for it to finish.")
        while len(_JOBS) >= 10:
            _JOBS.pop(next(iter(_JOBS)))
        job = {"id": uuid.uuid4().hex[:12], "kind": kind, "state": "running", "progress": "Starting...", "done": 0, "total": 0,
               "findings": [], "skipped": 0, "skipped_types": 0, "cached": 0, "errors": 0, "truncated": False, "error": None, "summary": "",
               "folder": "; ".join(str(f) for f in folders), "checks": [], "started": time.time()}
        _JOBS[job["id"]] = job
    if kind == "malware":
        target, args = _run_malware, (app, job, folders)
    elif kind == "full":
        target, args = _run_full, (app, job, folders)
    else:
        target, args = _run_vuln, (job,)
    threading.Thread(target=target, args=args, daemon=True).start()
    return job["id"]


def get_job(jid):
    with _LOCK:
        job = _JOBS.get(jid)
        return dict(job, findings=list(job["findings"])) if job else None


# ------------------------------------------------------------------ malware scan
def _cache_file(app):
    return Path(app.instance_path) / "scan_cache.json"


def _load_cache(app):
    try:
        data = json.loads(_cache_file(app).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    limit = time.time() - CACHE_HOURS * 3600
    return {k: v for k, v in data.items() if isinstance(v, list) and len(v) == 3 and v[2] > limit}


def _save_cache(app, cache):
    try:
        _cache_file(app).parent.mkdir(parents=True, exist_ok=True)
        _cache_file(app).write_text(json.dumps(cache), encoding="utf-8")
    except OSError:
        pass


def _stamp(path):
    st = Path(path).stat()
    return [st.st_size, int(st.st_mtime)]


def _scan_one(app, path, program, yara_on):
    """Runs in a worker thread. Returns (list of (engine, signature), number of engine errors)."""
    hits, errs = [], 0
    with app.app_context():
        if not program:
            r = clamav.scan_file(path)
            if r.get("verdict") == "DETECTED":
                hits.append(("ClamAV", r.get("signature")))
            elif r["status"] != "OK":
                errs += 1
        if yara_on:
            r = yara_engine.scan_file(path)
            if r["status"] == "OK" and (r.get("verdict") == "DETECTED" or r.get("signature")):
                hits.append(("YARA", r.get("signature") or "YARA rule match"))
    return hits, errs


def _clamscan_folder(cfg, folders):
    proc = subprocess.run([cfg["CLAMAV_PATH"], "-r", "--no-summary", "--infected", "--stdout", f"--max-filesize={MAX_FILE_MB}M",
                           "--max-scansize=100M"] + [str(f) for f in folders], capture_output=True, text=True, timeout=1800, shell=False)
    if proc.returncode not in (0, 1):
        raise RuntimeError("clamscan reported an error: " + ((proc.stderr or proc.stdout).strip()[:150] or f"exit code {proc.returncode}"))
    hits = []
    for line in (proc.stdout or "").splitlines():
        m = re.match(r"^(.*): (.*) FOUND$", line.strip())
        if m:
            hits.append((m.group(1), m.group(2).strip()))
    return hits


def _run_malware(app, job, folders, final=True):
    with app.app_context():
        try:
            if not clamav.status()["configured"]:
                raise RuntimeError("ClamAV is NOT_CONFIGURED. Set CLAMAV_HOST or CLAMAV_PATH in the .env file.")
            job["progress"] = "Listing files..."
            files = _collect(folders, job, MAX_FILES if len(folders) == 1 else FULL_MAX_FILES)
            job["total"] = len(files)
            flagged = {}

            def hit(path, engine, sig):
                d = flagged.setdefault(_key(path), {"path": str(path), "sigs": [], "engines": []})
                if engine not in d["engines"]:
                    d["engines"].append(engine)
                if sig and sig not in d["sigs"]:
                    d["sigs"].append(sig)

            program = not app.config.get("CLAMAV_HOST")
            if program and files:
                job["progress"] = "Running clamscan. Loading the signature database can take a minute..."
                for path, sig in _clamscan_folder(app.config, folders):
                    hit(path, "ClamAV", sig)
            yara_on = yara_engine.status()["configured"]
            cache = _load_cache(app)
            todo = []
            for path in files:
                try:
                    if cache.get(_key(path), [None, None])[:2] == _stamp(path) and _key(path) not in flagged:
                        job["cached"] += 1
                        continue
                except OSError:
                    pass
                todo.append(path)
            job["total"], job["done"] = len(todo), 0
            with ThreadPoolExecutor(max_workers=WORKERS) as pool:
                futures = {pool.submit(_scan_one, app, p, program, yara_on): p for p in todo}
                for fut in as_completed(futures):
                    path = futures[fut]
                    job["done"] += 1
                    job["progress"] = f"Scanned {job['done']} of {len(todo)} files ({job['cached']} unchanged files skipped)"
                    try:
                        hits, errs = fut.result()
                    except Exception:  # noqa: BLE001
                        job["errors"] += 1
                        continue
                    job["errors"] += errs
                    for engine, sig in hits:
                        hit(path, engine, sig)
                    if not hits and not errs and _key(path) not in flagged:
                        try:
                            cache[_key(path)] = _stamp(path) + [time.time()]
                        except OSError:
                            pass
            _save_cache(app, cache)
            n = 0
            for d in flagged.values():
                n += 1
                try:
                    size, sha = Path(d["path"]).stat().st_size, _sha256(d["path"])
                except OSError:
                    size, sha = 0, ""
                job["findings"].append({"id": n, "path": d["path"], "size": size, "sha256": sha, "engines": d["engines"],
                                        "signature": ", ".join(d["sigs"]) or "detected",
                                        "category": categorize(d["sigs"][0] if d["sigs"] else ""), "quarantined": None})
            job["findings"].sort(key=lambda f: (f["category"], f["path"]))
            job["summary"] = (f"{len(flagged)} flagged file(s) out of {len(files)} checked." if flagged
                              else f"No detections in {len(files)} checked file(s). This does not prove the folder is safe.")
            if final:
                job["state"] = "done"
        except subprocess.TimeoutExpired:
            job["error"] = "clamscan did not finish in 30 minutes. Try a smaller folder."
            job["state"] = "error" if final else job["state"]
        except Exception as exc:  # noqa: BLE001 - report to the page, never crash the thread silently
            job["error"] = str(exc)[:200] or exc.__class__.__name__
            job["state"] = "error" if final else job["state"]


def _run_full(app, job, folders):
    """Whole-device scan: malware scan of the usual user folders, then the security checks."""
    _run_malware(app, job, folders, final=False)
    malware_error, job["error"] = job["error"], None
    sub = {"findings": [], "state": "running", "progress": "", "done": 0, "total": 0, "summary": ""}
    job["progress"], job["done"], job["total"] = "Running security checks...", 0, 0
    _run_vuln(sub)
    job["checks"] = sub["findings"]
    job["summary"] = ((f"Malware scan did not run: {malware_error}" if malware_error else job["summary"]) + " Security checks: " + sub["summary"]).strip()
    job["state"] = "done"


def quarantine(jid, fid):
    """Moves one flagged file (only one found by a scan in this session) into instance/quarantine."""
    job = get_job(jid)
    f = next((x for x in (job or {}).get("findings", []) if x.get("id") == fid), None)
    if not job or job["kind"] != "malware" or not f:
        raise ValueError("That finding was not found.")
    src = Path(f["path"])
    if not src.is_file():
        raise ValueError("The file no longer exists.")
    qdir = Path(current_app.instance_path) / "quarantine"
    qdir.mkdir(parents=True, exist_ok=True)
    dest = qdir / f"{time.strftime('%Y%m%d-%H%M%S')}_{(f['sha256'] or 'file')[:12]}_{src.name}.quarantine"
    shutil.move(str(src), str(dest))
    Path(str(dest) + ".origin.txt").write_text(f"Original path: {src}\nSignature: {f['signature']}\n", encoding="utf-8")
    with _LOCK:
        for x in _JOBS[jid]["findings"]:
            if x.get("id") == fid:
                x["quarantined"] = str(dest)
    return str(dest)


# ------------------------------------------------------------------ vulnerability checks
def _ps(script, timeout=40):
    exe = shutil.which("powershell") or shutil.which("pwsh")
    if not exe:
        return None, "PowerShell was not found."
    try:
        p = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; " + script],
                           capture_output=True, text=True, timeout=timeout, shell=False)
    except subprocess.TimeoutExpired:
        return None, "The check timed out."
    except OSError as exc:
        return None, exc.__class__.__name__
    if p.returncode != 0:
        return None, ((p.stderr or p.stdout).strip().splitlines() or ["failed"])[0][:160]
    return p.stdout.strip(), ""


def _psjson(script, timeout=40):
    out, err = _ps(script + " | ConvertTo-Json -Compress", timeout)
    if out is None:
        return None, err
    if not out:
        return [], ""
    try:
        data = json.loads(out)
    except ValueError:
        return None, "Unreadable answer."
    return (data if isinstance(data, list) else [data]), ""


def _chk_defender(job):
    d, err = _psjson("Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge")
    if d is None or not d:
        return _add(job, "Windows Defender", "info", f"Could not read Defender status ({err or 'no data'}). Another antivirus may be managing this PC.")
    s = d[0]
    if not s.get("AntivirusEnabled") or not s.get("RealTimeProtectionEnabled"):
        _add(job, "Windows Defender protection", "high", "Antivirus or real-time protection is turned off.",
             "Open Windows Security > Virus & threat protection and turn real-time protection on (unless another antivirus is active).")
    else:
        _add(job, "Windows Defender protection", "ok", "Antivirus and real-time protection are on.")
    age = s.get("AntivirusSignatureAge")
    if isinstance(age, int) and age > 7:
        _add(job, "Defender signatures", "medium", f"Signatures are {age} days old.", "Windows Security > Virus & threat protection > Protection updates > Check for updates.")
    elif isinstance(age, int):
        _add(job, "Defender signatures", "ok", f"Signatures are {age} day(s) old.")


def _chk_firewall(job):
    d, err = _psjson("Get-NetFirewallProfile | Select-Object Name,@{n='On';e={[string]$_.Enabled}}")
    if not d:
        return _add(job, "Windows Firewall", "info", f"Could not read the firewall status ({err or 'no data'}).")
    off = [p["Name"] for p in d if str(p.get("On")).lower() not in ("true", "1")]
    if off:
        _add(job, "Windows Firewall", "high", "Firewall is off for: " + ", ".join(off) + ".", "Windows Security > Firewall & network protection > turn the profile on.")
    else:
        _add(job, "Windows Firewall", "ok", "Firewall is on for all network profiles.")


def _chk_updates(job):
    d, err = _psjson("$s = New-Object -ComObject Microsoft.Update.Session; $r = $s.CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0'); $r.Updates | Select-Object -First 20 Title", 120)
    if d is None:
        return _add(job, "Windows updates", "info", f"Could not check for updates ({err}). You may be offline.")
    if d:
        _add(job, "Windows updates", "medium", f"{len(d)} update(s) waiting, for example: {d[0].get('Title', '')[:90]}", "Settings > Windows Update > Install updates and restart.")
    else:
        _add(job, "Windows updates", "ok", "No pending updates were found.")


def _chk_uac(job):
    out, err = _ps("(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System').EnableLUA")
    if out is None:
        return _add(job, "User Account Control (UAC)", "info", f"Could not read the setting ({err}).")
    if out.strip() == "0":
        _add(job, "User Account Control (UAC)", "high", "UAC is turned off.", "Search 'Change User Account Control settings' and move the slider up from Never notify.")
    else:
        _add(job, "User Account Control (UAC)", "ok", "UAC is on.")


def _chk_rdp(job):
    out, err = _ps("(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server').fDenyTSConnections")
    if out is None:
        return _add(job, "Remote Desktop", "info", f"Could not read the setting ({err}).")
    if out.strip() == "0":
        _add(job, "Remote Desktop", "medium", "Remote Desktop connections are allowed to this PC.", "Settings > System > Remote Desktop > turn it off if you do not need it.")
    else:
        _add(job, "Remote Desktop", "ok", "Remote Desktop is off.")


def _chk_smb1(job):
    out, err = _ps("(Get-SmbServerConfiguration).EnableSMB1Protocol")
    if out is None:
        return _add(job, "SMB1 protocol", "info", "Could not check SMB1. This check needs an administrator PowerShell.")
    if out.strip().lower() == "true":
        _add(job, "SMB1 protocol", "high", "The old SMB1 protocol is enabled (used by WannaCry-type worms).", "Admin PowerShell: Set-SmbServerConfiguration -EnableSMB1Protocol $false")
    else:
        _add(job, "SMB1 protocol", "ok", "SMB1 is disabled.")


def _chk_bitlocker(job):
    out, err = _ps("(Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus.ToString()")
    if out is None:
        return _add(job, "Disk encryption (BitLocker)", "info", "Could not check BitLocker. It needs an administrator PowerShell, and Windows Home does not include it.")
    if out.strip().lower() == "on":
        _add(job, "Disk encryption (BitLocker)", "ok", "The system drive is encrypted.")
    else:
        _add(job, "Disk encryption (BitLocker)", "low", "The system drive is not encrypted, so data can be read if the laptop is stolen.", "Settings > Privacy & security > Device encryption, or BitLocker where available.")


RISKY = {21: ("FTP", "high"), 23: ("Telnet", "high"), 5900: ("VNC", "high"), 135: ("RPC", "low"), 139: ("NetBIOS", "low"), 445: ("SMB file sharing", "low"),
         3389: ("Remote Desktop", "medium"), 5985: ("WinRM", "medium"), 1433: ("SQL Server", "medium"), 3306: ("MySQL", "medium"),
         5432: ("PostgreSQL", "medium"), 6379: ("Redis", "medium"), 27017: ("MongoDB", "medium")}


def _chk_ports(job):
    d, err = _psjson("Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,@{n='Proc';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}}")
    if not d:
        return _add(job, "Listening ports", "info", f"Could not list listening ports ({err or 'none found'}).")
    exposed = {}
    for c in d:
        if c.get("LocalAddress") not in ("127.0.0.1", "::1"):
            exposed.setdefault(c.get("LocalPort"), c.get("Proc") or "unknown")
    risky = [(p, exposed[p]) for p in sorted(exposed, key=lambda x: (x is None, x)) if p in RISKY]
    for port, proc in risky:
        name, sev = RISKY[port]
        _add(job, f"Port {port} open ({name})", sev, f"Reachable from other devices. Process: {proc}.",
             "Normal on Windows for file sharing, and blocked on Public networks by the firewall." if sev == "low" else "Close the service if you do not use it, or block the port in Windows Firewall.")
    _add(job, "Listening ports", "info" if risky else "ok", f"{len(exposed)} port(s) accept connections from other devices; {len(risky)} are in the risky list.")


def _chk_pip(job):
    try:
        p = subprocess.run([sys.executable, "-m", "pip_audit", "--format", "json", "--progress-spinner", "off"], capture_output=True, text=True, timeout=240, shell=False)
    except subprocess.TimeoutExpired:
        return _add(job, "Python packages", "info", "pip-audit timed out.")
    except OSError as exc:
        return _add(job, "Python packages", "info", f"Could not run pip-audit ({exc.__class__.__name__}).")
    if "No module named pip_audit" in (p.stderr or ""):
        return _add(job, "Python packages", "info", "pip-audit is not installed.", "In the venv run: pip install pip-audit")
    try:
        deps = json.loads(p.stdout)["dependencies"]
    except (ValueError, KeyError):
        return _add(job, "Python packages", "info", "pip-audit gave no result. It needs an internet connection.")
    bad = [d for d in deps if d.get("vulns")]
    for d in bad:
        ids = ", ".join(v["id"] for v in d["vulns"][:4])
        fixes = sorted({f for v in d["vulns"] for f in v.get("fix_versions", [])})
        _add(job, f"Vulnerable package: {d['name']} {d.get('version', '')}", "medium", f"Known issues: {ids}.",
             f"pip install --upgrade {d['name']}" + (f"  (fixed in {fixes[-1]})" if fixes else ""))
    if not bad:
        _add(job, "Python packages", "ok", f"No known vulnerabilities in {len(deps)} installed package(s).")


CHECKS = [("Windows Defender", _chk_defender), ("firewall", _chk_firewall), ("Windows updates", _chk_updates), ("UAC", _chk_uac),
          ("Remote Desktop", _chk_rdp), ("SMB1", _chk_smb1), ("BitLocker", _chk_bitlocker), ("listening ports", _chk_ports),
          ("Python packages", _chk_pip)]


def _run_vuln(job):
    job["total"] = len(CHECKS)
    if os.name != "nt":
        _add(job, "Windows checks", "info", "The Windows checks only run on Windows. Only the Python package check will run.")
    for i, (label, fn) in enumerate(CHECKS, 1):
        job["progress"], job["done"] = f"Checking {label}...", i - 1
        if os.name != "nt" and fn is not _chk_pip:
            continue
        try:
            fn(job)
        except Exception as exc:  # noqa: BLE001
            _add(job, label, "info", f"This check failed ({exc.__class__.__name__}).")
    job["findings"].sort(key=lambda f: SEV_ORDER[f["severity"]])
    c = {s: sum(1 for f in job["findings"] if f["severity"] == s) for s in SEV_ORDER}
    job["summary"] = f"{c['high']} high, {c['medium']} medium, {c['low']} low. {c['ok']} check(s) passed. This is a settings check, not a full CVE scan."
    job["done"], job["state"] = len(CHECKS), "done"
