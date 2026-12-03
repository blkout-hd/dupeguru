"""GPLv3. Versioned cache for the upstream FilesDB singleton."""
import hashlib
import os
import threading
from pathlib import Path
from contextlib import contextmanager
_LOCK = threading.Lock()

@contextmanager
def hash_cache(path=None):
    from core import fs
    base = Path(path or Path(os.environ.get('LOCALAPPDATA', Path.home()/'.cache'))/'dgcli')
    base.mkdir(parents=True, exist_ok=True)
    h = fs.hasher()
    namespace = hashlib.sha256((type(h).__module__+type(h).__name__+str(h.digest_size)).encode()).hexdigest()[:16]
    with _LOCK:
        db = fs.filesdb
        if db.conn is not None:
            raise RuntimeError('Upstream hash cache already in use')
        try:
            db.connect(base / ('hashes-'+namespace+'.sqlite3'))
            db.ignore_mtime = False
            # Upstream UPSERT updates one digest column at a time. Clear every
            # digest when a file version changes; otherwise old columns survive.
            db.conn.executescript("""
            CREATE TRIGGER IF NOT EXISTS dgcli_version_change
            AFTER UPDATE OF size, mtime_ns ON files
            WHEN OLD.size != NEW.size OR OLD.mtime_ns != NEW.mtime_ns
            BEGIN
              UPDATE files SET digest=NULL,digest_partial=NULL,digest_samples=NULL
              WHERE path=NEW.path;
            END;
            """)
            yield db
            db.commit()
        finally:
            if db.conn is not None:
                db.close()
                db.conn = None
                db.lock = None
