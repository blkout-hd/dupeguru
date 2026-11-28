from __future__ import annotations

import json
import shutil
import time
from pathlib import Path

from dgcli.enrich import PROTECTED


def quarantine(decisions: dict, qdir: str) -> dict:
    """Move approved dupes into qdir with a restore manifest. Never deletes.

    decisions: {"groups": [{"group_id", "approved": bool, "remove": [{"path",
    "size", "mtime_ns"}]}]}. A file is skipped if protected or if its size or
    mtime changed since the scan.
    """
    run = Path(qdir) / time.strftime("%Y%m%dT%H%M%S")
    manifest, skipped = [], []
    for g in decisions["groups"]:
        if not g.get("approved"):
            continue
        for item in g["remove"]:
            p = Path(item["path"])
            low = str(p).lower()
            try:
                st = p.stat()
            except OSError:
                skipped.append({"path": str(p), "why": "missing"})
                continue
            if any(x in low for x in PROTECTED):
                skipped.append({"path": str(p), "why": "protected"})
            elif st.st_size != item["size"] or st.st_mtime_ns != item["mtime_ns"]:
                skipped.append({"path": str(p), "why": "changed since scan"})
            else:
                dest = run / g["group_id"] / (p.drive.replace(":", "") or "_") / Path(*p.parts[1:])
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(p), str(dest))
                manifest.append({"from": str(p), "to": str(dest), "group_id": g["group_id"]})
    run.mkdir(parents=True, exist_ok=True)
    (run / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    return {"manifest": str(run / "manifest.json"), "moved": len(manifest), "skipped": skipped}


def undo(manifest_path: str) -> dict:
    items = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    restored, failed = 0, []
    for it in items:
        src, dst = Path(it["to"]), Path(it["from"])
        if dst.exists() or not src.exists():
            failed.append(it)
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dst))
        restored += 1
    return {"restored": restored, "failed": failed}
