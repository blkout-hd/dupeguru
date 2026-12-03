"""GPLv3. Upstream enumeration/fuzzy engine; bucketed contents matching."""
import hashlib
from collections import defaultdict
from pathlib import Path
from dgcli.cache import hash_cache
from dgcli.progress import Progress

def _node(f):
    st = f.path.stat()
    return dict(path=str(f.path),size=f.size,mtime_ns=st.st_mtime_ns,
                is_ref=bool(getattr(f,'is_ref',False)))

def _signature(f):
    s=f.path.stat()
    return s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns

def run_scan(dirs, scan_type='contents', min_size=0, ref_dirs=(), cache_dir=None, progress=None):
    from core.directories import Directories,DirectoryState
    from core.scanner import ScanType
    from core.se import fs as sefs
    from core.se.scanner import ScannerSE
    p=progress or Progress()
    d=Directories()
    roots=sorted({Path(x).resolve() for x in [*dirs,*ref_dirs]}, key=lambda x:len(x.parts))
    for x in roots:
        if x not in d: d.add_path(x)
    for x in ref_dirs: d.set_state(Path(x).resolve(),DirectoryState.REFERENCE)
    # Do not follow directory symlinks or reparse points in the upstream walker.
    # Until that walker is hardened this CLI assumes trusted, stable scan roots.
    with hash_cache(cache_dir):
        source=d.get_folders(folderclass=sefs.Folder) if scan_type=='folders' else d.get_files(fileclasses=[sefs.File])
        items=[]
        for f in source:
            if f.size>=min_size: items.append(f)
            p.tick('enumerate')
        groups=[]
        if scan_type=='contents':
            sizes=defaultdict(list)
            for f in items: sizes[f.size].append(f)
            for size, candidates in sorted(sizes.items(),reverse=True):
                if len(candidates)<2: continue
                partial=defaultdict(list)
                versions={}
                for f in candidates:
                    before=_signature(f)
                    digest=f.digest_partial
                    if digest and _signature(f)==before:
                        partial[digest].append(f); versions[f]=before
                    p.tick('partial_hash')
                for bucket in partial.values():
                    if len(bucket)<2: continue
                    full=defaultdict(list)
                    for f in bucket:
                        digest=f.digest
                        if digest and _signature(f)==versions[f]: full[digest].append(f)
                        p.tick('full_hash')
                    for same in full.values():
                        if len(same)<2 or all(x.is_ref for x in same): continue
                        same.sort(key=lambda x:(not x.is_ref,len(str(x.path)),str(x.path)))
                        groups.append(dict(ref=_node(same[0]),dupes=[_node(x) for x in same[1:]],percentage=100))
        else:
            types={'filename':ScanType.FILENAME,'folders':ScanType.FOLDERS}
            s=ScannerSE(); s.scan_type=types[scan_type]; s.size_threshold=min_size
            for g in s.get_dupe_groups(items):
                groups.append(dict(ref=_node(g.ref),dupes=[_node(f) for f in g.dupes],percentage=g.percentage))
        for g in groups:
            paths=sorted([g['ref']['path']]+[f['path'] for f in g['dupes']])
            g['group_id']=hashlib.sha256(repr(paths).encode()).hexdigest()[:24]
        return dict(schema_version=1,scan_type=scan_type,scanned=len(items),groups=groups)
