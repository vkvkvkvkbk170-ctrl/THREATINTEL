"""ClamAV (optional): either a running clamd daemon (CLAMAV_HOST) or the clamscan program (CLAMAV_PATH)."""
import os
import socket
import struct
import subprocess

from flask import current_app

from integrations import engine_result

NAME = "ClamAV"


def _mode(cfg):
    if cfg.get("CLAMAV_HOST"):
        return "daemon"
    if cfg.get("CLAMAV_PATH"):
        return "program"
    return None


def status():
    cfg = current_app.config
    mode = _mode(cfg)
    if mode == "daemon":
        detail = f"clamd at {cfg['CLAMAV_HOST']}:{cfg.get('CLAMAV_PORT', 3310)}"
    elif mode == "program":
        detail = "clamscan program (path set)"
    else:
        detail = "Optional. Set CLAMAV_HOST (clamd) or CLAMAV_PATH (clamscan) in the .env file."
    return {"slug": "clamav", "name": NAME, "configured": bool(mode), "state": "CONFIGURED" if mode else "NOT_CONFIGURED",
            "detail": detail, "limit": "local engine"}


def _clamd(cfg, path):
    host, port, timeout = cfg["CLAMAV_HOST"], int(cfg.get("CLAMAV_PORT", 3310)), float(cfg.get("SCAN_TIMEOUT", 30))
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(b"zINSTREAM\0")
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                sock.sendall(struct.pack("!I", len(chunk)) + chunk)
        sock.sendall(struct.pack("!I", 0))
        reply = b""
        while True:
            part = sock.recv(4096)
            if not part:
                break
            reply += part
    return reply.decode("utf-8", "replace").strip("\0\n ")


def scan_file(path):
    cfg = current_app.config
    mode = _mode(cfg)
    if not mode:
        return engine_result(NAME, "NOT_CONFIGURED", "ClamAV is not set up. Set CLAMAV_HOST or CLAMAV_PATH in the .env file.", signature=None)
    try:
        if mode == "daemon":
            text = _clamd(cfg, path)
            if text.endswith("FOUND"):
                sig = text.split(":", 1)[-1].replace("FOUND", "").strip()
                return engine_result(NAME, "OK", f"ClamAV detected: {sig}", verdict="DETECTED", signature=sig)
            if text.endswith("OK"):
                return engine_result(NAME, "OK", "ClamAV found nothing. This does not prove the file is safe.", verdict="NO_DETECTION", signature=None)
            return engine_result(NAME, "API_ERROR", f"Unexpected ClamAV answer: {text[:120]}", signature=None)
        proc = subprocess.run([cfg["CLAMAV_PATH"], "--no-summary", "--stdout", "--max-filesize=1000M", "--max-scansize=1000M", str(path)], capture_output=True, text=True,
                              timeout=float(cfg.get("SCAN_TIMEOUT", 30)) * 2, shell=False)
        out = (proc.stdout or "").strip()
        if proc.returncode == 1 and "FOUND" in out:
            sig = out.splitlines()[0].split(":", 1)[-1].replace("FOUND", "").strip()
            return engine_result(NAME, "OK", f"ClamAV detected: {sig}", verdict="DETECTED", signature=sig)
        if proc.returncode == 0:
            return engine_result(NAME, "OK", "ClamAV found nothing. This does not prove the file is safe.", verdict="NO_DETECTION", signature=None)
        return engine_result(NAME, "API_ERROR", "clamscan reported an error: " + ((proc.stderr or out)[:150] or f"exit code {proc.returncode}"), signature=None)
    except (socket.timeout, subprocess.TimeoutExpired):
        return engine_result(NAME, "TIMEOUT", "ClamAV did not finish in time.", signature=None)
    except (OSError, FileNotFoundError) as exc:
        return engine_result(NAME, "API_ERROR", f"ClamAV could not be reached ({exc.__class__.__name__}).", signature=None)


def test_connection():
    cfg = current_app.config
    mode = _mode(cfg)
    if not mode:
        return "NOT_CONFIGURED", "Set CLAMAV_HOST or CLAMAV_PATH in the .env file."
    try:
        if mode == "daemon":
            with socket.create_connection((cfg["CLAMAV_HOST"], int(cfg.get("CLAMAV_PORT", 3310))), timeout=5) as sock:
                sock.sendall(b"zPING\0")
                reply = sock.recv(64)
            return ("OK", "clamd answered PONG.") if b"PONG" in reply else ("API_ERROR", "clamd answered something unexpected.")
        if not os.path.isfile(cfg["CLAMAV_PATH"]):
            return "API_ERROR", "CLAMAV_PATH does not point to a file."
        proc = subprocess.run([cfg["CLAMAV_PATH"], "--version"], capture_output=True, text=True, timeout=15, shell=False)
        return ("OK", (proc.stdout or "clamscan works").strip()[:100]) if proc.returncode == 0 else ("API_ERROR", "clamscan --version failed.")
    except socket.timeout:
        return "TIMEOUT", "clamd did not answer in time."
    except (OSError, subprocess.TimeoutExpired) as exc:
        return "API_ERROR", f"Could not run ClamAV ({exc.__class__.__name__})."
