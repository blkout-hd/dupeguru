from __future__ import annotations

from pathlib import Path

from core.directories import Directories, DirectoryState
from core.scanner import ScanType
from core.se import fs as sefs
from core.se.scanner import ScannerSE

SCAN_TYPES = {
    "filename": ScanType.FILENAME,
    "contents": ScanType.CONTENTS,
    "folders": ScanType.FOLDERS,
}


def _node(f) -> dict:
    st = Path(f.path).stat()
    return {
        "path": str(f.path),
        "size": st.st_size,
        "mtime_ns": st.st_mtime_ns,
        "is_ref": bool(getattr(f, "is_ref", False)),
    }


def run_scan(dirs, scan_type="contents", min_size=0, ref_dirs=()) -> dict:
    d = Directories()
    for p in dirs:
        d.add_path(Path(p))
    for r in ref_dirs:
        d.add_path(Path(r))
        d.set_state(Path(r), DirectoryState.REFERENCE)
    s = ScannerSE()
    s.scan_type = SCAN_TYPES[scan_type]
    s.size_threshold = min_size
    s.mix_file_kind = False
    if scan_type == "folders":
        files = list(d.get_folders(folderclass=sefs.Folder))
    else:
        files = list(d.get_files(fileclasses=[sefs.File]))
    groups = s.get_dupe_groups(files)
    out = []
    for i, g in enumerate(groups):
        out.append({
            "group_id": f"g{i:06d}",
            "percentage": getattr(g, "percentage", 100),
            "ref": _node(g.ref),
            "dupes": [_node(x) for x in g.dupes],
        })
    return {"scan_type": scan_type, "scanned": len(files), "groups": out}
