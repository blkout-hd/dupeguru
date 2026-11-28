from __future__ import annotations

import time
from pathlib import Path

ZONES = {
    "documents": 3, "pictures": 3, "music": 3, "videos": 2, "desktop": 2,
    "downloads": 0, "temp": -2, "$recycle.bin": -3,
}
PROTECTED = (
    "c:\\windows", "c:\\program files", "c:\\programdata",
    "\\.git\\", "\\node_modules\\", "\\appdata\\roaming\\microsoft",
)


def _owner(path: str):
    try:
        import win32security as w
        sd = w.GetFileSecurity(path, w.OWNER_SECURITY_INFORMATION)
        return w.LookupAccountSid(None, sd.GetSecurityDescriptorOwner())[0]
    except Exception:
        return None


def enrich_node(n: dict) -> dict:
    low = n["path"].lower()
    parts = set(low.replace("/", "\\").split("\\"))
    n["zone"] = max([v for k, v in ZONES.items() if k in parts] or [0])
    n["protected"] = n["is_ref"] or any(p in low for p in PROTECTED)
    n["owner"] = _owner(n["path"])
    n["age_days"] = round((time.time() - n["mtime_ns"] / 1e9) / 86400, 2)
    stem = Path(low).stem
    n["copy_name"] = any(t in stem for t in (" - copy", "copy of", "(1)", "(2)"))
    return n


def enrich(scan: dict) -> dict:
    for g in scan["groups"]:
        g["ref"] = enrich_node(g["ref"])
        g["dupes"] = [enrich_node(x) for x in g["dupes"]]
    return scan
