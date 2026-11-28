"""Validation of everything that comes from the user: files, hashes, URLs."""
import os
import re
import uuid
from pathlib import Path
from urllib.parse import urlparse

from werkzeug.utils import secure_filename


class ValidationError(ValueError):
    """The message is safe to show to the user."""


HASH_LENGTHS = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}


def clean_filename(raw):
    name = secure_filename(os.path.basename(raw or "").replace("\x00", ""))
    if not name or name.startswith("."):
        raise ValidationError("The file name is not valid.")
    return name[:120]


def extension_of(name):
    return Path(name).suffix.lower().lstrip(".")


def check_upload(file_storage, allowed_exts, max_bytes):
    """Returns (clean_name, extension, size). Never trusts the name or the browser's content type."""
    if file_storage is None or not getattr(file_storage, "filename", ""):
        raise ValidationError("Choose a file first.")
    name = clean_filename(file_storage.filename)
    ext = extension_of(name)
    if ext not in allowed_exts:
        raise ValidationError(f"Files of type .{ext or '(none)'} are not accepted here. Allowed: " + ", ".join("." + e for e in allowed_exts) + ".")
    stream = file_storage.stream
    stream.seek(0, os.SEEK_END)
    size = stream.tell()
    stream.seek(0)
    if size <= 0:
        raise ValidationError("The file is empty (0 bytes).")
    if size > max_bytes:
        raise ValidationError(f"The file is {size / 1048576:.1f} MB. The limit is {max_bytes // 1048576} MB.")
    return name, ext, size


def save_upload(file_storage, upload_dir):
    """Saves under a random name with a harmless extension so it can never be run by accident."""
    upload_dir = Path(upload_dir)
    upload_dir.mkdir(parents=True, exist_ok=True)
    path = upload_dir / (uuid.uuid4().hex + ".upload")
    file_storage.save(str(path))
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def normalize_hash(raw):
    """Returns (algorithm, lowercase_hash)."""
    value = (raw or "").strip().lower()
    if not value:
        raise ValidationError("Paste a hash first.")
    if len(value) > 200 or re.search(r"\s", value):
        raise ValidationError("A hash is a single word with no spaces.")
    if not re.fullmatch(r"[0-9a-f]+", value):
        raise ValidationError("A hash may only contain the characters 0-9 and a-f.")
    algo = HASH_LENGTHS.get(len(value))
    if not algo:
        raise ValidationError(f"This has {len(value)} characters. MD5 has 32, SHA-1 has 40 and SHA-256 has 64.")
    return algo, value


def normalize_url(raw):
    url = (raw or "").strip()
    if not url:
        raise ValidationError("Enter a URL first.")
    if len(url) > 2048:
        raise ValidationError("The URL is longer than 2048 characters.")
    if re.search(r"\s|[\x00-\x1f]", url):
        raise ValidationError("A URL cannot contain spaces or control characters.")
    if "://" not in url:
        url = "http://" + url
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValidationError("Only http:// and https:// URLs can be analysed.")
    try:
        host = parsed.hostname
        parsed.port
    except ValueError:
        raise ValidationError("The URL is not valid.")
    if not host:
        raise ValidationError("The URL has no host name.")
    return url
