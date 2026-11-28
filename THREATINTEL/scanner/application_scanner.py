"""Application Scanner: EXE/DLL/MSI/SYS, APK and JAR files. Static only: nothing is run, installed or unpacked to disk."""
import zipfile
from pathlib import Path

from scanner import apk_manifest as apk
from scanner import static_analysis as sa
from scanner.classification import indicator
from scanner.common import file_engines, finish, new_result
from utils.file_metadata import basic_metadata, fmt_size
from utils.hashing import file_hashes


def _apk(path):
    rows, out, limits, extra = [], [], [], {"permissions": [], "package": None, "version": None}
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            if "AndroidManifest.xml" not in names:
                return [["APK structure", "AndroidManifest.xml is missing"]], [indicator("high", "No AndroidManifest.xml - this is not a valid APK.")], limits, extra
            if not any(n.endswith(".dex") for n in names):
                out.append(indicator("medium", "No classes.dex bytecode found."))
            info = zf.getinfo("AndroidManifest.xml")
            if info.file_size > 8 * 1024 * 1024:
                out.append(indicator("medium", "The manifest is unusually large."))
            else:
                try:
                    summary = apk.summarize(apk.parse_axml(zf.read("AndroidManifest.xml")))
                    extra.update(permissions=summary["permissions"], package=summary["package"], version=summary["version_name"])
                    rows += [["Package name", str(summary["package"])], ["Version name", str(summary["version_name"])],
                             ["Version code", str(summary["version_code"])], ["Min SDK", str(summary["min_sdk"])],
                             ["Target SDK", str(summary["target_sdk"])],
                             ["Components", f"{summary['activities']} activities, {summary['services']} services, {summary['receivers']} receivers, {summary['providers']} providers"],
                             ["Permissions requested", str(len(summary["permissions"]))]]
                    if summary["debuggable"]:
                        out.append(indicator("medium", "The app is marked debuggable."))
                    for sev, text in apk.permission_findings(summary["permissions"]):
                        out.append(indicator(sev, text))
                except (ValueError, KeyError, IndexError) as exc:
                    limits.append(f"The binary manifest could not be fully read ({str(exc)[:80]}).")
                    out.append(indicator("low", "The Android manifest is malformed or obfuscated."))
            signed = any(n.startswith("META-INF/") and n.endswith((".RSA", ".DSA", ".EC")) for n in names)
            rows.append(["Signing block", "certificate file present (not verified)" if signed else "no META-INF certificate"])
            if not signed:
                out.append(indicator("low", "No v1 signature certificate in META-INF (may use v2+ signing, which is not checked)."))
            rows.append(["DEX files", str(sum(1 for n in names if n.endswith(".dex")))])
            nested = [n for n in names if n.lower().endswith((".apk", ".dex", ".jar", ".so")) and n.startswith(("assets/", "res/raw/"))]
            if nested:
                out.append(indicator("medium", f"Hides code in assets (for example '{nested[0][:60]}') - possible dropper."))
            total = sum(i.file_size for i in zf.infolist())
            comp = sum(i.compress_size for i in zf.infolist()) or 1
            if total / comp > 200 and total > 100 * 1048576:
                out.append(indicator("high", "Extreme compression ratio (possible zip bomb)."))
    except zipfile.BadZipFile:
        out.append(indicator("high", "Corrupted or invalid ZIP structure for an APK."))
    except OSError as exc:
        limits.append(f"Archive read error ({exc.__class__.__name__}).")
    limits.append("DEX bytecode, native libraries and v2+ signatures are not analysed.")
    return rows, out, limits, extra


def scan_application(path, original_name, ext):
    path = Path(path)
    hashes = file_hashes(path)
    meta = basic_metadata(path, ext)
    data = sa.read_limited(path)
    indicators = sa.check_name_and_type(original_name, ext, meta["family"])
    extra = {}
    if ext in ("exe", "dll", "sys"):
        platform = "Windows"
        if meta["family"] != "pe":
            rows, ind, limits = [["PE parsing", "skipped - not a PE file"]], [], ["The file is not a Windows PE file, so no PE analysis was possible."]
        else:
            rows, ind, limits, extra = sa.analyze_pe(data)
    elif ext == "msi":
        platform = "Windows installer"
        rows, ind, limits = sa.analyze_ole(data) if meta["family"] == "ole" else ([], [indicator("medium", "Not a valid MSI (OLE) file.")], [])
        limits = limits + ["MSI tables and embedded custom actions are not parsed."]
    elif ext == "apk":
        platform = "Android"
        rows, ind, limits, extra = _apk(path)
    elif ext == "jar":
        platform = "Java"
        rows, ind, limits = sa.analyze_jar(path)
    else:
        platform, rows, ind, limits = "Unknown", [], [], []
    indicators += ind
    engines = file_engines(path, hashes["sha256"], use_yara=True)

    arch = extra.get("architecture") or ("Dalvik / ART" if ext == "apk" else "JVM bytecode" if ext == "jar" else "n/a")
    signed = extra.get("signed")
    sig_text = ("Signature block present (not cryptographically verified)" if signed
                else "No digital signature" if ext in ("exe", "dll", "sys") and extra else "Not checked for this format")
    result = new_result("application", original_name, hashes["sha256"])
    result["sections"] = [
        {"title": "Application identification", "rows": [["File name", original_name], ["Platform", platform], ["Architecture", arch],
                                                         ["File type (from content)", meta["signature"]], ["File size", fmt_size(meta["size_bytes"])],
                                                         ["SHA-256", hashes["sha256"]], ["Digital signature", sig_text],
                                                         ["Scan timestamp", result["timestamp"] + " UTC"]]},
    ]
    if rows:
        result["sections"].append({"title": f"{platform} analysis", "rows": rows})
    perms = extra.get("permissions") or []
    if perms:
        result["sections"].append({"title": "Requested permissions", "rows": [[p.rsplit(".", 1)[-1], apk.DANGEROUS.get(p.rsplit(".", 1)[-1], "")] for p in perms]})
    imports = extra.get("imports") or {}
    if imports:
        result["sections"].append({"title": "Imported libraries", "rows": [[dll, f"{len(fn)} functions"] for dll, fn in list(imports.items())[:40]]})
    limits = limits or []
    result["limitations_list"] = limits
    result["warnings"].extend(limits)
    result["_db"] = {"application_analysis": {"file_name": original_name, "platform": platform, "file_size": meta["size_bytes"],
                                              "sha256": hashes["sha256"], "architecture": arch, "package_name": extra.get("package"),
                                              "version_name": extra.get("version"), "permissions": perms,
                                              "imports": {k: len(v) for k, v in imports.items()}, "signature_info": sig_text}}
    return finish(result, engines, indicators, f"Static application scan ({platform}) of '{original_name}'. Nothing was executed.")
