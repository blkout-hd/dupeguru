"""Compatibility shim: apply/undo now live in dgcli.quarantine."""
from dgcli.quarantine import apply_plan, recover, undo, QuarantineError  # noqa: F401
