"""Detection engines. Every engine returns the same shape:

    {"engine": "VirusTotal", "status": "OK" | "NOT_CONFIGURED" | "API_ERROR" | "TIMEOUT" | "RATE_LIMITED" | "NOT_FOUND",
     "verdict": "DETECTED" | "NO_DETECTION" | "UNKNOWN", "detail": "plain English", ...extra fields}

Nothing is ever invented: when an engine cannot answer, the status says why and the verdict is UNKNOWN.
"""
from database import models


def engine_result(engine, status, detail="", verdict="UNKNOWN", **extra):
    out = {"engine": engine, "status": status, "verdict": verdict, "detail": detail}
    out.update(extra)
    return out


def record_status(provider, status, detail=""):
    models.record_integration(provider, status, detail if status != "OK" else "")
