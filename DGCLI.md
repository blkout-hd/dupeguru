# dgcli (headless)

Run from repo root with the repo venv active:

    python -m dgcli scan --dir D:\Downloads --type contents --min-size 100KB --out scan.json
    python -m dgcli enrich scan.json --out enriched.json
    python -m dgcli apply plan.json --quarantine-dir D:\_dq --allowed-root D:\Downloads --dry-run
    python -m dgcli recover D:\_dq\<run>
    python -m dgcli undo D:\_dq\<run>
    python -m unittest discover -s dgcli_tests -v

plan.json: {"groups":[{"approved":true,"keeper":{"path","size","mtime_ns"},"remove":[{"path","size","mtime_ns"}]}]}

Notes:
- Derived from dupeGuru core; GPLv3 applies to this branch.
- apply never deletes. It re-verifies the keeper and byte-for-byte equality, refuses links, protected paths, paths outside --allowed-root and cross-volume moves, and journals every move (intent then done, fsync). recover resolves crashed runs; undo verifies hashes before restoring.
- Quarantine module passed 18 unit tests on Linux. NOT yet run on Windows/NTFS. scan/enrich are still unexecuted against the full upstream runtime.
- Known gaps: filesdb hash cache is not connected in scan; no per-file progress; approval is not cryptographically bound to the plan; not safe against a hostile local process.
