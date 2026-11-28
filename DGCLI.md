# dgcli (headless)

Run from repo root with the repo venv active:

    python -m dgcli scan --dir D:\Downloads --type contents --min-size 100KB --out scan.json
    python -m dgcli enrich scan.json --out enriched.json
    python -m dgcli apply decisions.json --quarantine-dir D:\_dedupe_quarantine
    python -m dgcli undo D:\_dedupe_quarantine\<run>\manifest.json

Notes:
- Derived from dupeGuru core; GPLv3 applies to this branch.
- apply never hard-deletes: it moves files and writes a manifest; skips protected paths and files whose size/mtime changed since the scan.
- Untested: run a small scan first. Group attributes (ref, dupes, percentage) follow core/engine.py Group; verify on your install.
- Optional: pip install pywin32 for owner lookup in enrich.
