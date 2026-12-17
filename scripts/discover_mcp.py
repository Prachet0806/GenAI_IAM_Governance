"""Discover one configured MCP server's tools into the AI asset inventory.

The bearer token, if any, is read from the environment variable named by --token-env,
never from the command line.
"""

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common.ai_assets import mcp  # noqa: E402
from common.db import db  # noqa: E402


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--account", required=True)
    parser.add_argument("--name", required=True, help="Stable server name, e.g. github-mcp")
    parser.add_argument("--url", required=True)
    parser.add_argument("--actor", required=True, help="Who is registering the source")
    parser.add_argument("--token-env")
    args = parser.parse_args(argv)
    token = os.environ[args.token_env] if args.token_env else None
    with db.get_connection() as conn:
        result = mcp.discover_server(conn, args.account, args.name, args.url, args.actor,
                                     rpc=mcp.http_rpc(args.url, token))
    diff = result["diff"]
    print(json.dumps({
        "observation_id": result["observation_id"],
        "added": [a["external_id"] for a in diff["added"]],
        "removed": [a["external_id"] for a in diff["removed"]],
        "modified": [m["after"]["external_id"] for m in diff["modified"]],
        "contract_changes": {c["external_id"]: c["fields"] for c in result["contract_changes"]},
    }, indent=2))


if __name__ == "__main__":
    main()
