"""File Scanner: hashes, real file type, metadata, static indicators, engine lookups."""
from pathlib import Path

from scanner import static_analysis as sa
from scanner.common import file_engines, finish, new_result
from utils.file_metadata import basic_metadata, fmt_size
from utils.hashing import file_hashes


def scan_file(path, original_name, ext):
    path = Path(path)
    hashes = file_hashes(path)
    meta = basic_metadata(path, ext)
    family = meta["family"]
    data = sa.read_limited(path)

    indicators = sa.check_name_and_type(original_name, ext, family)
    rows, limits = [], []
    if family == "pe":
        r, i, l, _extra = sa.analyze_pe(data)
    elif family == "pdf":
        r, i, l = sa.analyze_pdf(data)
    elif family == "ole":
        r, i, l = sa.analyze_ole(data)
    elif family in ("zip",):
        r, i, l = sa.analyze_jar(path) if ext == "jar" else sa.analyze_zip(path, ext)
    elif family in ("text", "script") or ext in ("js", "py", "ps1", "bat", "txt"):
        r, i, l = sa.analyze_script(data)
    else:
        r, i, l = [], [], []
    rows, indicators, limits = r, indicators + i, l
    if meta["entropy"] > 7.5 and family in ("text", "script", "unknown", "binary"):
        indicators.append({"severity": "medium", "text": f"Very high entropy ({meta['entropy']}) - content looks encrypted or compressed."})
    if family == "rar":
        limits.append("RAR contents cannot be listed without extra tools; only the signature was checked.")
    if len(data) < meta["size_bytes"]:
        limits.append(f"Only the first {len(data) // 1048576} MB was analysed statically; hashes cover the whole file.")

    engines = file_engines(path, hashes["sha256"])
    result = new_result("file", original_name, hashes["sha256"])
    result["sections"] = [
        {"title": "File information", "rows": [["File name", original_name], ["File size", fmt_size(meta["size_bytes"])],
                                                ["File type (from content)", meta["signature"]], ["Extension", "." + ext],
                                                ["Entropy", f"{meta['entropy']} of 8"], ["Last modified (uploaded copy)", meta["modified_utc"] + " UTC"],
                                                ["Scan timestamp", result["timestamp"] + " UTC"]]},
        {"title": "Hashes", "rows": [["MD5", hashes["md5"]], ["SHA-1", hashes["sha1"]], ["SHA-256", hashes["sha256"]]]},
    ]
    if rows:
        result["sections"].append({"title": "Format details", "rows": rows})
    result["limitations_list"] = limits
    result["warnings"].extend(limits)
    result["_db"] = {"file_analysis": {"file_name": original_name, "file_size": meta["size_bytes"], "detected_type": meta["signature"],
                                       "extension": ext, "md5": hashes["md5"], "sha1": hashes["sha1"], "sha256": hashes["sha256"],
                                       "entropy": meta["entropy"], "metadata": {"details": rows}}}
    return finish(result, engines, indicators, f"Static analysis of '{original_name}' ({meta['signature']}).")
