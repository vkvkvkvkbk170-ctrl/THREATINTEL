"""Static analysis only. Nothing here runs, installs, imports or extracts the sample.

Each analyzer returns (details, indicators, limitations):
  details    - list of [label, value] rows for the result page
  indicators - list of {"severity": high|medium|low|info, "text": ...}
  limitations - what could not be checked
"""
import re
import struct
import zipfile
from datetime import datetime, timezone

from scanner.classification import indicator
from utils.file_metadata import EXPECTED_FAMILY, TEXT_EXTS, detect_type, entropy

READ_LIMIT = 8 * 1024 * 1024


def read_limited(path, limit=READ_LIMIT):
    with open(path, "rb") as fh:
        return fh.read(limit)


# ----------------------------------------------------------------- generic checks
def check_name_and_type(name, ext, family):
    out = []
    parts = name.lower().split(".")
    if len(parts) >= 3 and parts[-1] in ("exe", "scr", "bat", "cmd", "js", "vbs", "ps1", "com", "pif") and parts[-2] in (
            "pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "zip", "mp3", "mp4"):
        out.append(indicator("high", f"Double extension '.{parts[-2]}.{parts[-1]}' - a program pretending to be a {parts[-2].upper()} file."))
    expected = EXPECTED_FAMILY.get(ext)
    if expected and family != expected:
        if family == "pe":
            out.append(indicator("high", f"The name says .{ext} but the content is a Windows executable."))
        elif family not in ("unknown", "binary"):
            out.append(indicator("medium", f"The name says .{ext} but the content looks like a different format ({family})."))
        else:
            out.append(indicator("low", f"The content does not match the usual signature of a .{ext} file."))
    if ext in TEXT_EXTS and family == "pe":
        out.append(indicator("high", f"A Windows executable is hidden behind a .{ext} name."))
    if ext in TEXT_EXTS and family in ("elf",):
        out.append(indicator("high", f"A Linux executable is hidden behind a .{ext} name."))
    return out


SCRIPT_PATTERNS = [
    (r"(?i)powershell(?:\.exe)?[^\n]{0,80}-(?:enc|encodedcommand|e)\s+[A-Za-z0-9+/=]{20,}", "high", "PowerShell with an encoded command"),
    (r"(?i)-(?:windowstyle|w)\s+hidden", "medium", "Hidden PowerShell window"),
    (r"(?i)\b(?:invoke-expression|iex)\b", "medium", "Runs text as code (Invoke-Expression)"),
    (r"(?i)downloadstring|downloadfile|invoke-webrequest|invoke-restmethod|bitsadmin|certutil[^\n]{0,40}-urlcache", "high", "Downloads content from the internet"),
    (r"(?i)frombase64string|atob\(|base64\.b64decode|b64decode\(", "medium", "Decodes Base64 data"),
    (r"(?i)\beval\s*\(|new\s+Function\s*\(|document\.write\s*\(\s*unescape|String\.fromCharCode\([^)]{40,}", "medium", "Dynamic code evaluation / obfuscation"),
    (r"(?i)\bWScript\.Shell\b|\bActiveXObject\b|\bShell\.Application\b", "high", "Starts programs through Windows scripting objects"),
    (r"(?i)subprocess\.(?:Popen|call|run|check_output)|os\.system\s*\(|os\.popen\s*\(", "low", "Starts other programs"),
    (r"(?i)\bexec\s*\(\s*(?:compile|base64|zlib|bytes)", "high", "Executes decoded or compiled code"),
    (r"(?i)reg(?:\.exe)?\s+add\s+[^\n]*\\run\b|schtasks\s+/create|\bnet\s+user\b[^\n]*\s/add", "high", "Persistence or account changes (autorun, scheduled task, new user)"),
    (r"(?i)vssadmin[^\n]*delete\s+shadows|wbadmin\s+delete|bcdedit[^\n]*recoveryenabled\s+no", "high", "Deletes backups / shadow copies (ransomware behaviour)"),
    (r"(?i)Set-MpPreference[^\n]*-Disable|netsh\s+advfirewall[^\n]*off|sc\s+stop\s+WinDefend", "high", "Turns off Windows security features"),
    (r"(?i)\bMZ\b.{0,10}This program cannot be run", "high", "Embedded Windows executable text"),
    (r"(?i)(?:https?://)?(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/", "low", "Contains a direct IP address URL"),
]


def analyze_script(data):
    text = data.decode("utf-8", "ignore") if data[:2] not in (b"\xff\xfe", b"\xfe\xff") else data.decode("utf-16", "ignore")
    out, seen = [], set()
    for pattern, sev, label in SCRIPT_PATTERNS:
        if re.search(pattern, text) and label not in seen:
            seen.add(label)
            out.append(indicator(sev, label))
    longest = max((len(line) for line in text.splitlines()), default=0)
    if longest > 3000:
        out.append(indicator("medium", f"Contains a very long line ({longest} characters), common in obfuscated scripts."))
    return [["Lines", str(text.count("\n") + 1)], ["Longest line", f"{longest} characters"]], out, []


def analyze_pdf(data):
    out, hits = [], {}
    for key, sev, label in ((b"/JavaScript", "medium", "Embedded JavaScript"), (b"/JS", "medium", "Embedded JavaScript"),
                            (b"/OpenAction", "medium", "Runs an action when opened"), (b"/AA", "low", "Automatic actions"),
                            (b"/Launch", "high", "Can launch programs"), (b"/EmbeddedFile", "medium", "Contains an embedded file"),
                            (b"/RichMedia", "medium", "Rich media (Flash) content"), (b"/XFA", "low", "XFA form"), (b"/URI", "info", "Contains links")):
        n = data.count(key)
        if n and label not in hits:
            hits[label] = n
            out.append(indicator(sev, f"{label} ({key.decode()} x{n})"))
    pages = len(re.findall(rb"/Type\s*/Page[^s]", data))
    return [["Pages (approximate)", str(pages)], ["Encrypted", "yes" if b"/Encrypt" in data else "no"]], out, ["PDF streams are not decompressed, so hidden objects can be missed."]


def analyze_ole(data):
    out = []
    low = data.lower()
    if b"vba" in low or b"_vba_project" in low:
        out.append(indicator("medium", "Contains VBA macro storage."))
    for kw in (b"autoopen", b"auto_open", b"document_open", b"workbook_open", b"autoexec"):
        if kw in low:
            out.append(indicator("high", f"Macro runs automatically ({kw.decode()})."))
            break
    for kw in (b"shell", b"wscript.shell", b"powershell", b"urldownloadtofile", b"createobject"):
        if kw in low:
            out.append(indicator("high", f"Macro text mentions '{kw.decode()}'."))
            break
    return [["Format", "OLE compound file"]], out, ["OLE streams are not parsed; the check is a text search."]


DANGEROUS_IN_ARCHIVE = (".exe", ".dll", ".scr", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".jar", ".msi", ".lnk", ".hta", ".com", ".apk")


def analyze_zip(path, ext):
    """Reads the file list only. Nothing is extracted."""
    out, rows, limits = [], [], []
    try:
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
            total = sum(i.file_size for i in infos)
            comp = sum(i.compress_size for i in infos) or 1
            names = [i.filename for i in infos]
            rows += [["Entries", str(len(infos))], ["Uncompressed size", f"{total / 1048576:.1f} MB"]]
            if len(infos) > 20000:
                out.append(indicator("medium", f"Very many entries ({len(infos)})."))
            if total / comp > 200 and total > 50 * 1048576:
                out.append(indicator("high", f"Compression ratio {total // comp}:1 - possible zip bomb. It was not extracted."))
            if any(i.flag_bits & 0x1 for i in infos):
                out.append(indicator("medium", "Contains password-protected entries (hides content from scanners)."))
                limits.append("Encrypted entries cannot be inspected.")
            if any(n.startswith("/") or ".." in n.replace("\\", "/").split("/") for n in names):
                out.append(indicator("high", "An entry uses a path that tries to escape the extraction folder."))
            bad = [n for n in names if n.lower().endswith(DANGEROUS_IN_ARCHIVE)]
            if bad and ext not in ("jar", "apk"):
                out.append(indicator("medium", f"Contains {len(bad)} executable or script file(s), for example '{bad[0][:80]}'."))
            if "word/vbaProject.bin" in names or "xl/vbaProject.bin" in names or any(n.endswith("vbaProject.bin") for n in names):
                out.append(indicator("medium", "Office document contains macros (vbaProject.bin)."))
            if any("externalLinks" in n for n in names):
                out.append(indicator("low", "Office document links to external workbooks."))
            rows.append(["Sample entries", ", ".join(n[:50] for n in names[:6])])
    except zipfile.BadZipFile:
        out.append(indicator("medium", "The ZIP structure is damaged or malformed."))
    except (OSError, NotImplementedError, RuntimeError) as exc:
        limits.append(f"Archive could not be read ({exc.__class__.__name__}).")
    return rows, out, limits


# ------------------------------------------------------------------- PE (Windows)
SUSPICIOUS_APIS = {
    "injection": {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "QueueUserAPC", "SetThreadContext", "NtCreateThreadEx"},
    "keylog / spy": {"SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyboardState", "GetClipboardData"},
    "anti-debug": {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugStringA"},
    "download / network": {"URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenUrlA", "InternetOpenUrlW", "WinHttpOpen", "InternetReadFile"},
    "crypto (ransomware)": {"CryptEncrypt", "CryptGenKey", "BCryptEncrypt", "CryptAcquireContextA", "CryptAcquireContextW"},
    "persistence": {"RegSetValueExA", "RegSetValueExW", "CreateServiceA", "CreateServiceW", "RegCreateKeyExA", "RegCreateKeyExW"},
    "privilege": {"AdjustTokenPrivileges", "LookupPrivilegeValueA", "OpenProcessToken"},
    "dynamic loading": {"LoadLibraryA", "LoadLibraryW", "GetProcAddress", "LdrLoadLibrary"},
}
MACHINES = {0x14C: "x86 (32-bit)", 0x8664: "x64 (64-bit)", 0xAA64: "ARM64", 0x1C0: "ARM", 0x1C4: "ARM (Thumb-2)", 0x200: "Itanium"}
SUBSYSTEMS = {1: "Native (driver)", 2: "Windows GUI", 3: "Windows console", 5: "OS/2", 7: "POSIX", 9: "Windows CE", 10: "EFI application", 14: "Xbox"}


def parse_pe(data):
    """Small PE reader (no libraries). Raises ValueError for anything malformed."""
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("Missing MZ header.")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe + 24 > len(data) or data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("Invalid or truncated PE signature.")
    machine, nsec, stamp, _sp, _ns, optsize, chars = struct.unpack_from("<HHIIIHH", data, pe + 4)
    opt = pe + 24
    if opt + 2 > len(data):
        raise ValueError("Truncated optional header.")
    magic = struct.unpack_from("<H", data, opt)[0]
    plus = magic == 0x20B
    if magic not in (0x10B, 0x20B):
        raise ValueError("Unknown optional header type.")
    entry = struct.unpack_from("<I", data, opt + 16)[0]
    subsystem = struct.unpack_from("<H", data, opt + 68)[0]
    nrva = struct.unpack_from("<I", data, opt + (108 if plus else 92))[0]
    dd = opt + (112 if plus else 96)
    dirs = []
    for i in range(min(nrva, 16)):
        if dd + 8 * i + 8 <= len(data):
            dirs.append(struct.unpack_from("<II", data, dd + 8 * i))
    sections = []
    sec_off = opt + optsize
    for i in range(min(nsec, 96)):
        o = sec_off + 40 * i
        if o + 40 > len(data):
            break
        name = data[o:o + 8].split(b"\0")[0].decode("latin-1", "replace")
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, o + 8)
        flags = struct.unpack_from("<I", data, o + 36)[0]
        sections.append({"name": name, "vsize": vsize, "vaddr": vaddr, "rawsize": rawsize, "rawptr": rawptr, "flags": flags})

    def rva_to_off(rva):
        for s in sections:
            if s["vaddr"] <= rva < s["vaddr"] + max(s["vsize"], s["rawsize"]):
                return s["rawptr"] + (rva - s["vaddr"])
        return None

    def cstr(off, limit=256):
        if off is None or off >= len(data):
            return ""
        end = data.find(b"\0", off, off + limit)
        return data[off:end if end != -1 else off + limit].decode("latin-1", "replace")

    imports = {}
    if len(dirs) > 1 and dirs[1][0]:
        off = rva_to_off(dirs[1][0])
        step = 8 if plus else 4
        count = 0
        while off is not None and off + 20 <= len(data) and count < 400:
            oft, _t, _f, name_rva, ft = struct.unpack_from("<IIIII", data, off)
            if not (oft or name_rva or ft):
                break
            dll = cstr(rva_to_off(name_rva)).lower()
            funcs = []
            t = rva_to_off(oft or ft)
            n = 0
            while t is not None and t + step <= len(data) and n < 1500:
                val = struct.unpack_from("<Q" if plus else "<I", data, t)[0]
                if not val:
                    break
                if not val >> (63 if plus else 31):
                    name_off = rva_to_off(val & 0x7FFFFFFF)
                    if name_off is not None:
                        funcs.append(cstr(name_off + 2, 128))
                t += step
                n += 1
            imports[dll or f"(unnamed {count})"] = [f for f in funcs if f]
            off += 20
            count += 1
    sig = dirs[4] if len(dirs) > 4 else (0, 0)
    end_of_sections = max((s["rawptr"] + s["rawsize"] for s in sections), default=0)
    return {"machine": machine, "stamp": stamp, "chars": chars, "subsystem": subsystem, "entry": entry, "sections": sections,
            "imports": imports, "sig_size": sig[1], "overlay": max(0, len(data) - end_of_sections - sig[1]) if end_of_sections else 0,
            "is_dll": bool(chars & 0x2000), "plus": plus}


def analyze_pe(data):
    out, limits = [], ["Authenticode signatures are detected but not cryptographically verified."]
    try:
        info = parse_pe(data)
    except (ValueError, struct.error) as exc:
        return [["PE parsing", f"failed: {exc}"]], [indicator("medium", f"Malformed PE file: {exc}")], limits, {}
    when = None
    if info["stamp"]:
        try:
            when = datetime.fromtimestamp(info["stamp"], timezone.utc)
        except (OverflowError, OSError, ValueError):
            when = None
    rows = [["Architecture", MACHINES.get(info["machine"], f"Machine 0x{info['machine']:04x}")],
            ["Type", "DLL (library)" if info["is_dll"] else "Executable"],
            ["Subsystem", SUBSYSTEMS.get(info["subsystem"], str(info["subsystem"]))],
            ["Compile timestamp", when.strftime("%Y-%m-%d %H:%M UTC") if when else "not set"],
            ["Sections", ", ".join(s["name"] or "(blank)" for s in info["sections"]) or "none"],
            ["Imported libraries", ", ".join(sorted(info["imports"])[:30]) or "none"],
            ["Digital signature block", f"present ({info['sig_size']} bytes), not verified" if info["sig_size"] else "none"]]
    if when and when > datetime.now(timezone.utc):
        out.append(indicator("medium", "Compile timestamp is in the future (forged or tampered)."))
    if not info["sections"] or len(info["sections"]) > 12:
        out.append(indicator("medium", f"Unusual number of sections ({len(info['sections'])})."))
    packed = []
    for s in info["sections"]:
        chunk = data[s["rawptr"]:s["rawptr"] + min(s["rawsize"], 2 * 1024 * 1024)] if s["rawsize"] else b""
        if len(chunk) > 4096 and entropy(chunk) > 7.2:
            packed.append(s["name"] or "(blank)")
        if s["name"].lower().startswith(("upx", ".aspack", ".themida", ".vmp", ".petite", ".mpress")):
            out.append(indicator("medium", f"Packer section name '{s['name']}'."))
        if s["flags"] & 0x20000000 and s["flags"] & 0x80000000:
            out.append(indicator("medium", f"Section '{s['name'] or '(blank)'}' is both writable and executable."))
    if packed:
        out.append(indicator("medium", "High-entropy section(s) suggest packed or encrypted code: " + ", ".join(packed[:5]) + "."))
    all_funcs = {f for fs in info["imports"].values() for f in fs}
    if info["imports"] and len(all_funcs) < 6 and not info["is_dll"]:
        out.append(indicator("low", "Very few imports - typical of packed programs."))
    groups = [g for g, names in SUSPICIOUS_APIS.items() if all_funcs & names]
    shown = {g: sorted(all_funcs & SUSPICIOUS_APIS[g]) for g in groups}
    if "injection" in groups:
        out.append(indicator("high", "Imports process-injection functions: " + ", ".join(shown["injection"][:5]) + "."))
    if "keylog / spy" in groups:
        out.append(indicator("medium", "Imports keyboard/clipboard monitoring functions."))
    if len(groups) >= 4:
        out.append(indicator("medium", "Imports from many risky API categories: " + ", ".join(groups) + "."))
    elif groups:
        out.append(indicator("info", "API categories present: " + ", ".join(groups) + "."))
    if info["overlay"] > 1024 * 1024:
        out.append(indicator("low", f"Large appended data after the program ({info['overlay'] // 1024} KB)."))
    if not info["sig_size"]:
        out.append(indicator("info", "Not digitally signed."))
    imports = {k: v[:60] for k, v in list(info["imports"].items())[:40]}
    return rows, out, limits, {"architecture": MACHINES.get(info["machine"], "Unknown"), "imports": imports,
                               "signed": bool(info["sig_size"])}


def analyze_jar(path):
    rows, out, limits = [], [], ["Java class files are not decompiled."]
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            classes = [n for n in names if n.endswith(".class")]
            rows += [["Class files", str(len(classes))], ["Total entries", str(len(names))]]
            if "META-INF/MANIFEST.MF" in names:
                text = zf.read("META-INF/MANIFEST.MF")[:20000].decode("utf-8", "replace")
                for line in text.splitlines():
                    if line.startswith(("Main-Class", "Implementation-Title", "Implementation-Version", "Created-By", "Premain-Class", "Agent-Class")):
                        k, _, v = line.partition(":")
                        rows.append([k.strip(), v.strip()[:100]])
            else:
                out.append(indicator("low", "No META-INF/MANIFEST.MF."))
            signed = any(n.startswith("META-INF/") and n.endswith((".RSA", ".DSA", ".EC", ".SF")) for n in names)
            rows.append(["Signature files", "present (not verified)" if signed else "none"])
            if any(n.endswith((".exe", ".dll")) for n in names):
                out.append(indicator("medium", "Contains a Windows executable inside the JAR."))
            if not classes:
                out.append(indicator("low", "No class files found."))
    except zipfile.BadZipFile:
        out.append(indicator("medium", "The JAR/ZIP structure is damaged."))
    except OSError as exc:
        limits.append(f"Could not read archive ({exc.__class__.__name__}).")
    return rows, out, limits
