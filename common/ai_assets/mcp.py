"""MCP tool discovery over Streamable HTTP and deterministic tool classification.

Everything a server returns (names, descriptions, schemas, annotations) is untrusted
metadata. It is size-limited, stored and hashed; descriptions are never interpreted,
and server annotations can only raise a tool's risk, never lower it.
"""

import json
import re
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from common.ai_assets import models, registry

PROTOCOL_VERSION = "2025-06-18"
CLASSIFICATION_VERSION = "mcp-tool-class-v1"
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
MAX_TOOLS = 1000
MAX_PAGES = 50
TIMEOUT_SECONDS = 10

# Highest-risk match wins; a name with no known verb is treated as high risk.
CAPABILITY_RISK = {
    "READ": "LOW", "WRITE": "MEDIUM", "UNKNOWN": "HIGH", "EXECUTION": "HIGH",
    "EXTERNAL_COMMUNICATION": "HIGH", "DESTRUCTIVE": "CRITICAL",
}
_RANK = ["READ", "WRITE", "UNKNOWN", "EXECUTION", "EXTERNAL_COMMUNICATION", "DESTRUCTIVE"]
_VERBS = {
    "DESTRUCTIVE": {"delete", "remove", "drop", "destroy", "purge", "truncate", "wipe",
                    "revoke", "terminate", "kill", "erase", "rm"},
    "EXTERNAL_COMMUNICATION": {"send", "email", "mail", "post", "publish", "notify", "message",
                               "sms", "invite", "share", "webhook", "tweet", "reply"},
    "EXECUTION": {"execute", "exec", "run", "eval", "shell", "invoke", "deploy", "script"},
    "WRITE": {"create", "update", "write", "set", "put", "patch", "add", "insert", "edit",
              "modify", "upload", "move", "rename", "merge", "commit", "push", "assign",
              "close", "approve"},
    "READ": {"get", "list", "read", "search", "fetch", "query", "find", "describe", "view",
             "show", "lookup", "count", "check", "download"},
}


class McpError(RuntimeError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # A redirect could carry the bearer token to another host; refuse it.
    def redirect_request(self, *args, **kwargs):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def classify_tool(name: str, annotations: dict | None = None) -> dict:
    """Capability from the tool name's verbs; an explicit destructive hint can only escalate."""
    words = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()
    tokens = set(re.split(r"[^a-z0-9]+", words))
    matched = [cap for cap, verbs in _VERBS.items() if tokens & verbs]
    capability = max(matched, key=_RANK.index) if matched else "UNKNOWN"
    if (annotations or {}).get("destructiveHint") is True:
        capability = "DESTRUCTIVE"
    return {"capability": capability, "risk": CAPABILITY_RISK[capability],
            "classification_version": CLASSIFICATION_VERSION}


def http_rpc(url: str, bearer_token: str | None = None):
    """Return rpc(method, params, notify=False) speaking MCP Streamable HTTP to url."""
    parts = urllib.parse.urlsplit(url)
    if not (parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in {"localhost", "127.0.0.1", "::1"})):
        raise ValueError("MCP server URL must be https (http only for localhost)")
    state = {"session": None, "id": 0}

    def rpc(method: str, params: dict | None = None, notify: bool = False):
        body = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        if not notify:
            state["id"] += 1
            body["id"] = state["id"]
        headers = {"Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream"}
        if bearer_token:
            headers["Authorization"] = f"Bearer {bearer_token}"
        if state["session"]:
            headers["Mcp-Session-Id"] = state["session"]
        if method != "initialize":
            headers["MCP-Protocol-Version"] = PROTOCOL_VERSION
        request = urllib.request.Request(url, json.dumps(body).encode(), headers, method="POST")
        with _opener.open(request, timeout=TIMEOUT_SECONDS) as response:
            state["session"] = response.headers.get("Mcp-Session-Id") or state["session"]
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            kind = response.headers.get_content_type()
        if notify:
            return None
        if len(raw) > MAX_RESPONSE_BYTES:
            raise McpError("MCP response exceeds size limit")
        messages = [json.loads(raw)] if kind == "application/json" else [
            json.loads(line[5:]) for line in raw.decode().splitlines() if line.startswith("data:")
        ]
        reply = next((m for m in messages if isinstance(m, dict) and m.get("id") == body["id"]), None)
        if reply is None:
            raise McpError(f"No response to {method}")
        if "error" in reply:
            raise McpError(f"{method} failed: {reply['error']}")
        return reply.get("result")

    return rpc


def list_tools(rpc) -> dict:
    """Initialize a session and page through tools/list."""
    init = rpc("initialize", {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                              "clientInfo": {"name": "iam-governance-discovery", "version": "1"}})
    if not isinstance(init, dict):
        raise McpError("Invalid initialize result")
    rpc("notifications/initialized", notify=True)
    tools, cursor = [], None
    for _ in range(MAX_PAGES):
        page = rpc("tools/list", {"cursor": cursor} if cursor else {})
        if not isinstance(page, dict) or not isinstance(page.get("tools"), list):
            raise McpError("Invalid tools/list result")
        tools.extend(page["tools"])
        if len(tools) > MAX_TOOLS:
            raise McpError("MCP server reports too many tools")
        cursor = page.get("nextCursor")
        if not cursor:
            break
    else:
        raise McpError("tools/list pagination did not terminate")
    server_info = init.get("serverInfo") if isinstance(init.get("serverInfo"), dict) else {}
    return {"protocol_version": init.get("protocolVersion"), "server_info": server_info, "tools": tools}


def observation_assets(server_name: str, url: str, discovered: dict) -> tuple[list, list]:
    """Map a tools/list result to M1 assets: one MCP server providing its tools."""
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", server_name):
        raise ValueError("MCP server name must be 1-64 letters, digits, '.', '_' or '-'")
    info = discovered["server_info"]
    assets = [{"kind": "MCP_SERVER", "external_id": server_name, "name": server_name,
               "version": info.get("version") if isinstance(info.get("version"), str) and info["version"] else None,
               "attributes": {"url": url, "protocol_version": discovered["protocol_version"],
                              "server_info": info}}]
    relationships, seen = [], set()
    for tool in discovered["tools"]:
        name = tool.get("name") if isinstance(tool, dict) else None
        if not isinstance(name, str) or not 0 < len(name) <= 128:
            raise McpError("MCP tool has an invalid name")
        if name in seen:
            raise McpError(f"MCP server reports duplicate tool {name!r}")
        seen.add(name)
        schema = tool.get("inputSchema")
        if not isinstance(schema, dict):
            raise McpError(f"MCP tool {name!r} has no input schema")
        annotations = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
        description = tool.get("description") if isinstance(tool.get("description"), str) else None
        external_id = f"{server_name}/{name}"
        assets.append({"kind": "TOOL", "external_id": external_id, "name": name, "attributes": {
            "description": description, "annotations": annotations,
            "input_schema": schema, "input_schema_sha256": models.sha256(schema),
            **classify_tool(name, annotations),
        }})
        relationships.append({"from": ["MCP_SERVER", server_name], "relation": "PROVIDES_TOOL",
                              "to": ["TOOL", external_id]})
    return assets, relationships


def schema_changes(diff: dict) -> list[dict]:
    """Tools whose input schema hash changed; approvals bound to the old hash no longer apply."""
    return [
        {"asset_id": m["after"]["asset_id"], "external_id": m["after"]["external_id"],
         "before_sha256": m["before"]["attributes"].get("input_schema_sha256"),
         "after_sha256": m["after"]["attributes"].get("input_schema_sha256")}
        for m in diff["modified"]
        if m["after"]["kind"] == "TOOL"
        and m["before"]["attributes"].get("input_schema_sha256")
        != m["after"]["attributes"].get("input_schema_sha256")
    ]


def discover_server(conn, account_id: str, server_name: str, url: str, actor_sub: str, rpc=None) -> dict:
    """Discover one configured MCP server and record it as a new observation."""
    discovered = list_tools(rpc or http_rpc(url))
    source_id = registry.register_source(conn, account_id, "MCP", server_name, actor_sub)
    observed_at = datetime.now(timezone.utc).isoformat()
    observation_id = registry.record_observation(
        conn, account_id, source_id, observed_at, *observation_assets(server_name, url, discovered))
    diff = registry.diff_observation(conn, account_id, observation_id)
    return {"source_id": source_id, "observation_id": observation_id,
            "diff": diff, "schema_changes": schema_changes(diff)}
