from __future__ import annotations

import argparse
import json
import sys


def _size(s: str) -> int:
    units = {"KB": 1024, "MB": 1024 ** 2, "GB": 1024 ** 3}
    for u, m in units.items():
        if s.upper().endswith(u):
            return int(float(s[: -len(u)]) * m)
    return int(s)


def _emit(obj, out):
    text = json.dumps(obj, indent=1)
    if out:
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text + "\n")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="dgcli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("--dir", action="append", required=True)
    s.add_argument("--ref", action="append", default=[])
    s.add_argument("--type", choices=["filename", "contents", "folders"], default="contents")
    s.add_argument("--min-size", default="0")
    s.add_argument("--out")
    e = sub.add_parser("enrich")
    e.add_argument("scan_json")
    e.add_argument("--out")
    a = sub.add_parser("apply")
    a.add_argument("decisions_json")
    a.add_argument("--quarantine-dir", required=True)
    u = sub.add_parser("undo")
    u.add_argument("manifest")
    args = ap.parse_args(argv)

    if args.cmd == "scan":
        from dgcli.scan import run_scan
        _emit(run_scan(args.dir, args.type, _size(args.min_size), args.ref), args.out)
    elif args.cmd == "enrich":
        from dgcli.enrich import enrich
        with open(args.scan_json, encoding="utf-8") as fh:
            _emit(enrich(json.load(fh)), args.out)
    elif args.cmd == "apply":
        from dgcli.apply import quarantine
        with open(args.decisions_json, encoding="utf-8") as fh:
            _emit(quarantine(json.load(fh), args.quarantine_dir), None)
    elif args.cmd == "undo":
        from dgcli.apply import undo
        _emit(undo(args.manifest), None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
