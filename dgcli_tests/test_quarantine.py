import os, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from dgcli import quarantine as Q


def rec(p):
    st = os.stat(p)
    return {"path": str(p), "size": st.st_size, "mtime_ns": st.st_mtime_ns}


class T(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.root = self.tmp / "data"; self.root.mkdir()
        self.q = self.tmp / "quar"
        self.k = self.root / "keep.bin"; self.k.write_bytes(b"A" * 5000)
        self.d = self.root / "dupe.bin"; self.d.write_bytes(b"A" * 5000)

    def plan(self, rem=None, approved=True):
        return {"groups": [{"approved": approved, "keeper": rec(self.k),
                            "remove": [rec(x) for x in (rem or [self.d])]}]}

    def run_(self, plan, **kw):
        return Q.apply_plan(plan, self.q, [self.root], **kw)

    def test_happy_and_undo(self):
        r = self.run_(self.plan())
        self.assertEqual(r["moved"], 1); self.assertFalse(self.d.exists()); self.assertTrue(self.k.exists())
        u = Q.undo(r["run"]); self.assertEqual(u["restored"], 1); self.assertEqual(self.d.read_bytes(), b"A" * 5000)

    def test_dry_run_moves_nothing(self):
        r = self.run_(self.plan(), dry_run=True)
        self.assertEqual(r["moved"], 1); self.assertTrue(self.d.exists())

    def test_unapproved_ignored(self):
        self.assertEqual(self.run_(self.plan(approved=False))["moved"], 0); self.assertTrue(self.d.exists())

    def test_keeper_missing_refuses(self):
        p = self.plan(); self.k.unlink()
        r = self.run_(p); self.assertEqual(r["moved"], 0); self.assertTrue(self.d.exists())

    def test_keeper_in_remove_list(self):
        r = self.run_(self.plan(rem=[self.k, self.d]))
        self.assertTrue(self.k.exists()); self.assertEqual(r["moved"], 1)

    def test_content_differs_refused(self):
        self.d.write_bytes(b"B" * 5000); r = self.run_(self.plan())
        self.assertEqual(r["moved"], 0); self.assertTrue(self.d.exists())

    def test_changed_since_scan_refused(self):
        p = self.plan(); self.d.write_bytes(b"A" * 5001)
        self.assertEqual(self.run_(p)["moved"], 0)

    def test_outside_roots_refused(self):
        other = self.tmp / "other.bin"; other.write_bytes(b"A" * 5000)
        self.assertEqual(self.run_(self.plan(rem=[other]))["moved"], 0); self.assertTrue(other.exists())

    def test_protected_refused(self):
        g = self.root / ".git"; g.mkdir(); f = g / "x"; f.write_bytes(b"A" * 5000)
        self.assertEqual(self.run_(self.plan(rem=[f]))["moved"], 0)

    def test_symlink_refused(self):
        l = self.root / "lnk"
        try: os.symlink(self.k, l)
        except (OSError, AttributeError): self.skipTest("symlink not permitted")
        self.assertEqual(self.run_(self.plan(rem=[l]))["moved"], 0); self.assertTrue(l.is_symlink())

    def test_hardlink_to_keeper_refused(self):
        h = self.root / "hard"; os.link(self.k, h)
        self.assertEqual(self.run_(self.plan(rem=[h]))["moved"], 0); self.assertTrue(h.exists())

    def test_group_id_cannot_escape(self):
        p = self.plan(); p["groups"][0]["group_id"] = "../../evil"
        r = self.run_(p)
        for x in Q.Journal(Path(r["run"]) / "journal.jsonl").read():
            if x["op"] == "intent":
                self.assertTrue(Path(x["to"]).resolve().is_relative_to(self.q.resolve()))

    def test_crash_after_rename_recovers(self):
        real = os.rename
        def boom(a, b):
            real(a, b); raise KeyboardInterrupt("crash after rename")
        os.rename = boom
        try:
            with self.assertRaises(KeyboardInterrupt): self.run_(self.plan())
        finally: os.rename = real
        run = sorted(self.q.iterdir())[0]
        self.assertEqual(Q.recover(run)["completed"], 1)
        self.assertEqual(Q.undo(run)["restored"], 1); self.assertTrue(self.d.exists())

    def test_crash_before_rename_aborts(self):
        real = os.rename
        def boom(a, b): raise KeyboardInterrupt("crash before rename")
        os.rename = boom
        try:
            with self.assertRaises(KeyboardInterrupt): self.run_(self.plan())
        finally: os.rename = real
        run = sorted(self.q.iterdir())[0]
        self.assertEqual(Q.recover(run)["aborted"], 1); self.assertTrue(self.d.exists())

    def test_undo_tampered_refused(self):
        r = self.run_(self.plan())
        q = [p for p in Path(r["run"]).iterdir() if p.suffix == ".q"][0]; q.write_bytes(b"tampered")
        u = Q.undo(r["run"]); self.assertEqual(u["restored"], 0); self.assertEqual(len(u["failed"]), 1)

    def test_undo_occupied_refused(self):
        r = self.run_(self.plan()); self.d.write_bytes(b"new")
        self.assertEqual(Q.undo(r["run"])["restored"], 0); self.assertEqual(self.d.read_bytes(), b"new")

    def test_undo_idempotent(self):
        r = self.run_(self.plan()); Q.undo(r["run"]); self.assertEqual(Q.undo(r["run"])["restored"], 0)

    def test_cross_volume_refused(self):
        real = Q.os.stat
        def fake(p, *a, **k):
            s = real(p, *a, **k)
            if str(p) == str(self.q):
                return os.stat_result((s.st_mode, s.st_ino, s.st_dev + 1, s.st_nlink, s.st_uid, s.st_gid,
                                       s.st_size, int(s.st_atime), int(s.st_mtime), int(s.st_ctime)))
            return s
        Q.os.stat = fake
        try: r = self.run_(self.plan())
        finally: Q.os.stat = real
        self.assertEqual(r["moved"], 0); self.assertTrue(self.d.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
