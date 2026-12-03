import unittest,tempfile,sqlite3
from pathlib import Path
from dgcli.plan import validate_plan,plan_digest
from dgcli.progress import Progress

class UnitTests(unittest.TestCase):
    def test_progress(self):
        events=[]; p=Progress(events.append); p.tick('enumerate'); p.tick('hash')
        self.assertEqual([x['completed'] for x in events],[1,2])
    def test_cancel(self):
        p=Progress(lambda x:None); p.cancelled.set()
        with self.assertRaises(InterruptedError): p.tick('hash')
    def test_plan(self):
        p={'schema_version':1,'groups':[]}
        self.assertEqual(len(plan_digest(p)),64)
    def test_legacy_refused(self):
        with self.assertRaises(ValueError): validate_plan({'groups':[]})
    def test_boolean_strict(self):
        with self.assertRaises(ValueError): validate_plan({'schema_version':1,'groups':[{'approved':'yes'}]})

class RuntimeTests(unittest.TestCase):
    def test_scan_enrich_runtime(self):
        from dgcli.scan import run_scan
        from dgcli.enrich import enrich
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); data=root/'data';data.mkdir()
            (data/'a.txt').write_text('duplicate');(data/'b.bin').write_text('duplicate')
            (data/'other').write_text('unique size')
            result=run_scan([str(data)],cache_dir=root/'cache',progress=Progress(lambda x:None))
            self.assertEqual(len(result['groups']),1)
            self.assertIn('owner',enrich(result)['groups'][0]['ref'])
            second=run_scan([str(data)],cache_dir=root/'cache',progress=Progress(lambda x:None))
            self.assertEqual(result,second)
    def test_cache_version_invalidation(self):
        from dgcli.cache import hash_cache
        with tempfile.TemporaryDirectory() as tmp:
            with hash_cache(tmp) as db:
                c=db.conn
                c.execute("INSERT INTO files(path,size,mtime_ns,digest,digest_partial) VALUES('x',1,1,X'01',X'02')")
                c.execute("UPDATE files SET size=2,digest_partial=X'03' WHERE path='x'")
                self.assertEqual(c.execute("SELECT digest,digest_partial FROM files WHERE path='x'").fetchone(),(None,None))
