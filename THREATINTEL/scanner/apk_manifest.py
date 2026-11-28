"""Reads an Android binary manifest (AXML) without any Android tools. Nothing is installed or run."""
import struct

MAX_STRINGS = 200_000


def _read_pool(data, pos):
    chunk_size = struct.unpack_from("<I", data, pos + 4)[0]
    hsize = struct.unpack_from("<H", data, pos + 2)[0]
    count, _styles, flags, strings_start = struct.unpack_from("<IIII", data, pos + 8)
    if count > MAX_STRINGS:
        raise ValueError("String pool is too large.")
    utf8 = bool(flags & 0x100)
    offsets = struct.unpack_from(f"<{count}I", data, pos + hsize)
    base = pos + strings_start
    end = pos + chunk_size
    out = []
    for off in offsets:
        p = base + off
        if p >= end:
            out.append("")
            continue
        if utf8:
            n = data[p]; p += 1 + (1 if n & 0x80 else 0)           # character count (skipped)
            length = data[p]; p += 1
            if length & 0x80:
                length = ((length & 0x7F) << 8) | data[p]; p += 1
            out.append(data[p:p + length].decode("utf-8", "replace"))
        else:
            n = struct.unpack_from("<H", data, p)[0]; p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", data, p)[0]; p += 2
            out.append(data[p:p + n * 2].decode("utf-16-le", "replace"))
    return out


def parse_axml(data):
    """Returns a list of (tag, {attribute: value}). Raises ValueError for anything that is not AXML."""
    if len(data) < 16 or struct.unpack_from("<H", data, 0)[0] != 0x0003:
        raise ValueError("Not a binary Android manifest.")
    strings, elements = [], []
    pos = struct.unpack_from("<H", data, 2)[0]
    while pos + 8 <= len(data):
        ctype, hsize, size = struct.unpack_from("<HHI", data, pos)
        if size < 8 or pos + size > len(data) + 3:
            break
        if ctype == 0x0001:
            strings = _read_pool(data, pos)
        elif ctype == 0x0102 and strings:
            _ns, name, astart, asize, acount = struct.unpack_from("<iiHHH", data, pos + 16)
            attrs = {}
            base = pos + 16 + astart
            for i in range(min(acount, 200)):
                a = base + i * (asize or 20)
                if a + 20 > len(data):
                    break
                _ans, aname, raw, _sz, _res, dtype, value = struct.unpack_from("<iiiHBBI", data, a)
                key = strings[aname] if 0 <= aname < len(strings) else str(aname)
                if raw != -1 and 0 <= raw < len(strings):
                    val = strings[raw]
                elif dtype == 0x03 and value < len(strings):
                    val = strings[value]
                elif dtype == 0x12:
                    val = bool(value)
                elif dtype in (0x10, 0x11):
                    val = value
                else:
                    val = value
                attrs[key] = val
            tag = strings[name] if 0 <= name < len(strings) else str(name)
            elements.append((tag, attrs))
        pos += size
    if not elements:
        raise ValueError("The manifest has no elements.")
    return elements


DANGEROUS = {
    "READ_SMS": "read text messages", "RECEIVE_SMS": "intercept incoming text messages", "SEND_SMS": "send text messages",
    "READ_CALL_LOG": "read call history", "RECORD_AUDIO": "record audio", "CAMERA": "use the camera",
    "ACCESS_FINE_LOCATION": "read precise location", "READ_CONTACTS": "read contacts",
    "READ_EXTERNAL_STORAGE": "read shared storage", "WRITE_EXTERNAL_STORAGE": "write shared storage",
    "REQUEST_INSTALL_PACKAGES": "install other apps", "SYSTEM_ALERT_WINDOW": "draw over other apps",
    "BIND_ACCESSIBILITY_SERVICE": "control the screen through accessibility", "BIND_DEVICE_ADMIN": "act as device administrator",
    "RECEIVE_BOOT_COMPLETED": "start at boot", "READ_PHONE_STATE": "read phone identity", "CALL_PHONE": "place calls",
    "MANAGE_EXTERNAL_STORAGE": "access all files", "QUERY_ALL_PACKAGES": "list all installed apps",
    "BIND_NOTIFICATION_LISTENER_SERVICE": "read notifications", "PACKAGE_USAGE_STATS": "see app usage",
}


def summarize(elements):
    info = {"package": None, "version_name": None, "version_code": None, "min_sdk": None, "target_sdk": None, "debuggable": False,
            "permissions": [], "activities": 0, "services": 0, "receivers": 0, "providers": 0}
    for tag, a in elements:
        if tag == "manifest":
            info["package"], info["version_name"], info["version_code"] = a.get("package"), a.get("versionName"), a.get("versionCode")
        elif tag == "uses-sdk":
            info["min_sdk"], info["target_sdk"] = a.get("minSdkVersion"), a.get("targetSdkVersion")
        elif tag == "uses-permission" and a.get("name"):
            info["permissions"].append(str(a["name"]))
        elif tag == "application":
            info["debuggable"] = bool(a.get("debuggable"))
        elif tag in ("activity", "activity-alias"):
            info["activities"] += 1
        elif tag == "service":
            info["services"] += 1
        elif tag == "receiver":
            info["receivers"] += 1
        elif tag == "provider":
            info["providers"] += 1
    info["permissions"] = sorted(set(info["permissions"]))
    return info


def permission_findings(perms):
    """Returns (list of (severity, text))."""
    short = {p.rsplit(".", 1)[-1] for p in perms}
    out = []
    if {"RECEIVE_SMS", "READ_SMS"} & short and "INTERNET" in short:
        out.append(("high", "Can read or intercept text messages and has internet access (typical of banking trojans and OTP stealers)."))
    if "SEND_SMS" in short and {"READ_CONTACTS", "READ_SMS", "RECEIVE_SMS"} & short:
        out.append(("high", "Can send texts and read contacts/messages (typical of SMS spreaders)."))
    if "BIND_ACCESSIBILITY_SERVICE" in short:
        out.append(("high", "Requests accessibility control, which malware abuses to click and read the screen."))
    if "SYSTEM_ALERT_WINDOW" in short and ({"BIND_ACCESSIBILITY_SERVICE", "REQUEST_INSTALL_PACKAGES"} & short):
        out.append(("high", "Can draw over other apps and take control or install apps (overlay attack pattern)."))
    if "REQUEST_INSTALL_PACKAGES" in short:
        out.append(("medium", "Can install other apps (possible dropper)."))
    if "BIND_DEVICE_ADMIN" in short:
        out.append(("medium", "Requests device administrator rights."))
    if "RECORD_AUDIO" in short and "CAMERA" in short and "INTERNET" in short:
        out.append(("medium", "Can record audio and video and has internet access."))
    if "READ_CALL_LOG" in short and "INTERNET" in short:
        out.append(("medium", "Can read the call log and has internet access."))
    risky = [k for k in DANGEROUS if k in short]
    if len(risky) >= 8:
        out.append(("medium", f"Requests {len(risky)} sensitive permissions."))
    return out
