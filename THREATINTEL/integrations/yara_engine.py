"""YARA (optional): needs the yara-python package and your own rule files (YARA_RULES_PATH)."""
import importlib.util
from pathlib import Path

from flask import current_app

from integrations import engine_result

NAME = "YARA"
_cache = {"key": None, "rules": None}


def _installed():
    return importlib.util.find_spec("yara") is not None


def _rule_files(path_text):
    p = Path(path_text)
    if p.is_file():
        return [p]
    if p.is_dir():
        return sorted([*p.glob("*.yar"), *p.glob("*.yara")])
    return []


def status():
    path = current_app.config.get("YARA_RULES_PATH")
    files = _rule_files(path) if path else []
    if not path:
        state, detail = "NOT_CONFIGURED", "Optional. Set YARA_RULES_PATH in the .env file (and run: pip install yara-python)."
    elif not _installed():
        state, detail = "NOT_CONFIGURED", "The yara-python package is not installed. Run: pip install yara-python"
    elif not files:
        state, detail = "NOT_CONFIGURED", "No .yar or .yara files found at YARA_RULES_PATH."
    else:
        state, detail = "CONFIGURED", f"{len(files)} rule file(s) found."
    return {"slug": "yara", "name": "YARA rules", "configured": state == "CONFIGURED", "state": state, "detail": detail, "limit": "local engine"}


def _compile(files):
    import yara
    key = tuple((str(f), f.stat().st_mtime) for f in files)
    if _cache["key"] != key:
        _cache["rules"] = yara.compile(filepaths={f"r{i}": str(f) for i, f in enumerate(files)})
        _cache["key"] = key
    return _cache["rules"]


def scan_file(path):
    st = status()
    if not st["configured"]:
        return engine_result(NAME, "NOT_CONFIGURED", st["detail"], matches=[])
    files = _rule_files(current_app.config["YARA_RULES_PATH"])
    try:
        rules = _compile(files)
        found = sorted({m.rule for m in rules.match(str(path), timeout=int(current_app.config.get("SCAN_TIMEOUT", 30)))})
    except Exception as exc:                          # yara raises its own error types
        return engine_result(NAME, "API_ERROR", f"YARA could not run: {str(exc)[:150]}", matches=[])
    if found:
        return engine_result(NAME, "OK", "Matched rules: " + ", ".join(found), verdict="DETECTED", matches=found)
    return engine_result(NAME, "OK", "No rule matched. This does not prove the file is safe.", verdict="NO_DETECTION", matches=[])


def test_connection():
    st = status()
    if not st["configured"]:
        return "NOT_CONFIGURED", st["detail"]
    try:
        _compile(_rule_files(current_app.config["YARA_RULES_PATH"]))
        return "OK", st["detail"] + " Rules compiled successfully."
    except Exception as exc:
        return "API_ERROR", f"A rule file has an error: {str(exc)[:150]}"
