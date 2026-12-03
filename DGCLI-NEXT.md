# Next integration bundle (GPLv3)

Contents scanning now uses size -> partial -> full digest buckets, avoiding pairwise match-edge materialization. Cross-extension exact matches are included. Filename/folder scans retain the upstream engine. Hash caching is serialized and algorithm-namespaced; a SQLite trigger clears all digest columns on size/mtime changes. Cache metadata is not proof against deliberate timestamp preservation.

Progress: JSONL stderr event per enumeration/hash completion; stdout is reserved for results. Counters count phase operations, not distinct files. Large single-file byte-level progress and cancellation during a read remain future work.

MCP entrypoint: `python -m dgcli.mcp`. Set DGCLI_ROOTS using the platform path separator before launch. Tools expose scanning and elicited plan REVIEW ONLY; no apply/undo tool is registered. Elicitation requires a supporting client. MCP progress currently reports completion only; JSONL provides detailed scanner events. Dependencies: requirements-dgcli.txt.

Plan v1: {"schema_version":1,"groups":[{"approved":false,"keeper":{"path":"ABSOLUTE_PATH","size":123,"mtime_ns":123},"remove":[]}]}. plan.py rejects legacy implicit schemas, string booleans, duplicate removals, and cross-group keeper removal. Plan validation is not yet connected to the existing apply CLI. Do not use apply on valuable data until that integration and quarantine hardening are complete.

Outstanding quarantine issues: cross-group keepers, modified-during-hash files, parent reparse points, path races, torn journal lines, recovery identity checks, and interrupted undo. Existing os.rename can overwrite on POSIX. Hash equality is not a byte comparator. Dry-run still creates its quarantine root. These are explicitly NOT fixed by this scanner bundle.

CI: Windows and Ubuntu workflow installs real upstream requirements and runs dgcli_tests including scan/enrich/cache runtime checks and MCP import. CI has not run merely because this file exists. No Windows pass claim is made. Sandbox unit tests cover independent progress/plan modules only; full runtime integration awaits CI.

Deferred: native popup, LM Studio act adapter, adaptive threaded worker pool, Rust walker, GPU/UMAP, vector/graph persistence, distributed swarm. These are not implemented by placeholders in this bundle. Current upstream directory traversal assumes trusted stable roots and can follow directory links; MCP DGCLI_ROOTS is not a sandbox security boundary.
