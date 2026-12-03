"""GPLv3. Strict versioned plan shape; approval remains outside this module."""
import hashlib
import json
from pathlib import Path

def validate_plan(plan):
    if not isinstance(plan,dict) or plan.get('schema_version')!=1:
        raise ValueError('schema_version must be 1; legacy plans require explicit migration')
    if not isinstance(plan.get('groups'),list): raise ValueError('groups must be a list')
    keepers=set(); removed=set()
    for group in plan['groups']:
        if type(group.get('approved')) is not bool: raise ValueError('approved must be boolean')
        if not isinstance(group.get('remove'),list): raise ValueError('remove must be a list')
        for node in [group['keeper'],*group['remove']]:
            if not isinstance(node.get('path'),str) or not Path(node['path']).is_absolute():
                raise ValueError('absolute file paths required')
            for key in ('size','mtime_ns'):
                if type(node.get(key)) is not int or node[key]<0: raise ValueError('invalid '+key)
        keepers.add(str(Path(group['keeper']['path']).resolve()))
        for node in group['remove']:
            path=str(Path(node['path']).resolve())
            if path in removed: raise ValueError('duplicate removal')
            removed.add(path)
    if keepers & removed: raise ValueError('a keeper is scheduled for removal')
    return plan

def plan_digest(plan):
    validate_plan(plan)
    return hashlib.sha256(json.dumps(plan,sort_keys=True,separators=(',',':')).encode()).hexdigest()
