"""GPLv3. Journaled, non-destructive quarantine for dgcli.

Moves (never deletes) files into a quarantine dir on the SAME volume, after
re-verifying keeper existence and byte-for-byte equality (streamed blake2b).
Cross-volume moves are refused. Every move is journaled (intent -> done) with fsync
so a crash can be recovered. Not race-free against a hostile local process.
"""
from __future__ import annotations

import hashlib, json, os, stat, time, uuid
from pathlib import Path, PurePath
from typing import Any

PROTECTED_PARTS = {"windows", "program files", "program files (x86)", "programdata",
                   ".git", "node_modules", "system32", "$recycle.bin", "system volume information"}
CHUNK = 1 << 20


class QuarantineError(Exception):
    pass


def _hash(path: Path) -> str:
    h = hashlib.blake2b(digest_size=32)
    with open(path, "rb") as fp:
        for chunk in iter(lambda: fp.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def _regular(path: Path) -> os.stat_result:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise QuarantineError(f"not a regular file (link/dir/special): {path}")
    if getattr(st, "st_file_attributes", 0) & 0x400:  # FILE_ATTRIBUTE_REPARSE_POINT
        raise QuarantineError(f"reparse point: {path}")
    return st


def _under(path: Path, roots: list[Path]) -> bool:
    rp = Path(os.path.realpath(path))
    return any(rp == r or r in rp.parents for r in roots)


def _protected(path: Path) -> bool:
    return any(p.casefold() in PROTECTED_PARTS for p in PurePath(path).parts)


class Journal:
    def __init__(self, path: Path):
        self.path = path

    def append(self, rec: dict[str, Any]) -> None:
        rec = {"ts": time.time(), **rec}
        with open(self.path, "a", encoding="utf-8") as fp:
            fp.write(json.dumps(rec, ensure_ascii=True) + "\n")
            fp.flush()
            os.fsync(fp.fileno())

    def read(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        return [json.loads(l) for l in self.path.read_text(encoding="utf-8").splitlines() if l.strip()]


def apply_plan(plan: dict, qdir: str | Path, allowed_roots: list[str | Path],
               dry_run: bool = False) -> dict:
    """plan: {"groups":[{"keeper":{path,size,mtime_ns}, "remove":[{path,size,mtime_ns}], "approved":bool}]}"""
    roots = [Path(os.path.realpath(r)) for r in allowed_roots]
    if not roots:
        raise QuarantineError("allowed_roots is required")
    qroot = Path(qdir)
    qroot.mkdir(parents=True, exist_ok=True)
    run = qroot / (time.strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:8])
    if not dry_run:
        run.mkdir()
    qdev = os.stat(qroot).st_dev
    journal = Journal(run / "journal.jsonl")
    moved, skipped = [], []
    for gi, g in enumerate(plan.get("groups", [])):
        if not g.get("approved"):
            continue
        try:
            k = Path(g["keeper"]["path"])
            kst = _regular(k)
            if (kst.st_size, kst.st_mtime_ns) != (g["keeper"]["size"], g["keeper"]["mtime_ns"]):
                raise QuarantineError("keeper changed since scan")
            khash = _hash(k)
        except (OSError, QuarantineError, KeyError) as e:
            skipped += [{"path": str(r.get("path")), "why": f"keeper invalid: {e}"} for r in g.get("remove", [])]
            continue
        for ri, item in enumerate(g.get("remove", [])):
            p = Path(item["path"])
            try:
                st = _regular(p)
                if _protected(p):
                    raise QuarantineError("protected path")
                if not _under(p, roots):
                    raise QuarantineError("outside allowed roots")
                if os.path.samefile(p, k):
                    raise QuarantineError("same file as keeper (hardlink/identical path)")
                if (st.st_size, st.st_mtime_ns) != (item["size"], item["mtime_ns"]):
                    raise QuarantineError("changed since scan")
                if st.st_dev != qdev:
                    raise QuarantineError("cross-volume move refused")
                digest = _hash(p)
                if digest != khash:
                    raise QuarantineError("content differs from keeper")
                dest = run / f"g{gi:06d}-{ri:04d}-{uuid.uuid4().hex[:8]}.q"
                if dry_run:
                    moved.append({"from": str(p), "to": str(dest), "dry_run": True})
                    continue
                journal.append({"op": "intent", "from": str(p), "to": str(dest), "hash": digest,
                                "size": st.st_size, "keeper": str(k)})
                os.rename(p, dest)
                journal.append({"op": "done", "from": str(p), "to": str(dest)})
                moved.append({"from": str(p), "to": str(dest)})
            except (OSError, QuarantineError, KeyError) as e:
                skipped.append({"path": str(p), "why": str(e)})
    return {"run": str(run), "moved": len(moved), "skipped": skipped, "dry_run": dry_run}


def recover(run_dir: str | Path) -> dict:
    """Resolve intents without a matching done record after a crash."""
    j = Journal(Path(run_dir) / "journal.jsonl")
    recs = j.read()
    done = {r["from"] for r in recs if r["op"] in ("done", "aborted")}
    report = {"completed": 0, "aborted": 0, "anomalies": []}
    for r in recs:
        if r["op"] != "intent" or r["from"] in done:
            continue
        src, dst = Path(r["from"]), Path(r["to"])
        if dst.exists() and not src.exists():
            j.append({"op": "done", "from": r["from"], "to": r["to"], "recovered": True}); report["completed"] += 1
        elif src.exists() and not dst.exists():
            j.append({"op": "aborted", "from": r["from"]}); report["aborted"] += 1
        else:
            report["anomalies"].append(r)
    return report


def undo(run_dir: str | Path) -> dict:
    j = Journal(Path(run_dir) / "journal.jsonl")
    recs = j.read()
    undone = {r["from"] for r in recs if r["op"] == "restored"}
    intents = {r["from"]: r for r in recs if r["op"] == "intent"}
    restored, failed = 0, []
    for r in recs:
        if r["op"] != "done" or r["from"] in undone:
            continue
        src, dst = Path(r["to"]), Path(r["from"])
        try:
            if dst.exists():
                raise QuarantineError("original path occupied")
            _regular(src)
            if _hash(src) != intents[r["from"]]["hash"]:
                raise QuarantineError("quarantined file hash mismatch")
            dst.parent.mkdir(parents=True, exist_ok=True)
            os.rename(src, dst)
            j.append({"op": "restored", "from": r["from"]})
            restored += 1
        except (OSError, QuarantineError, KeyError) as e:
            failed.append({"path": r["from"], "why": str(e)})
    return {"restored": restored, "failed": failed}
