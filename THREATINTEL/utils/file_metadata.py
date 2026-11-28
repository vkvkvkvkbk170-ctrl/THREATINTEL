"""File type from magic bytes (never from the name), entropy and basic file metadata."""
import math
from datetime import datetime, timezone
from pathlib import Path

# (magic, label, family)
SIGNATURES = [
    (b"MZ", "Windows executable (PE: EXE/DLL/SYS)", "pe"),
    (b"%PDF-", "PDF document", "pdf"),
    (b"PK\x03\x04", "ZIP container (ZIP/JAR/APK/DOCX/XLSX)", "zip"),
    (b"PK\x05\x06", "Empty ZIP archive", "zip"),
    (b"Rar!\x1a\x07\x01\x00", "RAR 5 archive", "rar"),
    (b"Rar!\x1a\x07\x00", "RAR archive", "rar"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE compound file (DOC/XLS/MSI)", "ole"),
    (b"\x7fELF", "Linux executable (ELF)", "elf"),
    (b"\xca\xfe\xba\xbe", "Java class / Mach-O universal binary", "class"),
    (b"#!", "Script with interpreter line", "script"),
    (b"\xff\xd8\xff", "JPEG image", "image"),
    (b"\x89PNG", "PNG image", "image"),
    (b"GIF8", "GIF image", "image"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive", "archive"),
    (b"\x1f\x8b", "GZIP archive", "archive"),
]
TEXT_EXTS = {"js", "py", "ps1", "bat", "txt", "cmd", "vbs"}
EXPECTED_FAMILY = {"exe": "pe", "dll": "pe", "sys": "pe", "pdf": "pdf", "zip": "zip", "jar": "zip", "apk": "zip",
                   "docx": "zip", "xlsx": "zip", "doc": "ole", "xls": "ole", "msi": "ole", "rar": "rar"}


def detect_type(head, ext=""):
    """Returns (label, family)."""
    for magic, label, family in SIGNATURES:
        if head.startswith(magic):
            return label, family
    if ext in TEXT_EXTS:
        try:
            head.decode("utf-8")
            return f"Plain text / script (.{ext})", "text"
        except UnicodeDecodeError:
            try:
                head.decode("utf-16")
                return f"UTF-16 text / script (.{ext})", "text"
            except UnicodeDecodeError:
                return f"Binary data with a .{ext} name", "binary"
    return "Unrecognised signature", "unknown"


def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    return round(-sum((c / total) * math.log2(c / total) for c in counts if c), 3)


def basic_metadata(path, ext):
    p = Path(path)
    stat = p.stat()
    with open(p, "rb") as fh:
        head = fh.read(64)
        fh.seek(0)
        sample = fh.read(2 * 1024 * 1024)
    label, family = detect_type(head, ext)
    return {
        "size_bytes": stat.st_size, "signature": label, "family": family, "entropy": entropy(sample),
        "modified_utc": datetime.fromtimestamp(stat.st_mtime, timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "note": "Timestamps belong to the uploaded copy, not the original file.",
    }


def fmt_size(n):
    n = float(n)
    for unit in ("bytes", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{int(n)} bytes" if unit == "bytes" else f"{n:.1f} {unit}"
        n /= 1024
