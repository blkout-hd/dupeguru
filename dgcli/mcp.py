"""GPLv3. Read-only stdio tools plus elicited plan review. No file moves."""
import asyncio
import os
from dataclasses import dataclass
from pathlib import Path
from fastmcp import FastMCP, Context
from dgcli.scan import run_scan
from dgcli.plan import validate_plan,plan_digest

mcp=FastMCP('dgcli')

def allowed(path):
    roots=[Path(x).resolve() for x in os.environ.get('DGCLI_ROOTS','').split(os.pathsep) if x]
    p=Path(path).resolve()
    if not any(p==r or r in p.parents for r in roots):
        raise ValueError('Path outside operator-configured DGCLI_ROOTS')
    return str(p)

@mcp.tool
async def scan(directory: str, ctx: Context) -> dict:
    """Scan one allowed directory; progress is logged to stderr by the scanner."""
    result=await asyncio.to_thread(run_scan,[allowed(directory)])
    await ctx.report_progress(progress=1,total=1)
    return result

@dataclass
class Review:
    approve: bool
    note: str

@mcp.tool
async def review_plan(plan: dict, ctx: Context) -> dict:
    """Review a plan digest. This tool does not execute it or issue authorization."""
    validate_plan(plan)
    for g in plan['groups']:
        for n in [g['keeper'],*g['remove']]: allowed(n['path'])
    digest=plan_digest(plan)
    result=await ctx.elicit('Review only; no files will move. Plan '+digest+'\n'+str(plan),response_type=Review)
    return dict(plan_digest=digest,accepted=result.action=='accept' and result.data.approve,
                execution_authorized=False)

def main():
    mcp.run(transport='stdio')

if __name__=='__main__': main()
