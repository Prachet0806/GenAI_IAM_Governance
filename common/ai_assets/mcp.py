"""MCP tool discovery over Streamable HTTP and deterministic tool classification.

Everything a server returns (names, descriptions, schemas, annotations) is untrusted
metadata. It is size-limited, stored and hashed; descriptions are never interpreted,
and server annotations can only raise a tool's risk, never lower it.
"""

import contextlib
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
import urllib.parse
from datetime import datetime, timezone

from common import config
from common.ai_assets import models, registry

PROTOCOL_VERSION = "2025-06-18"
CLASSIFICATION_VERSION = "mcp-tool-class-v1"
# Fields of a tool that change what an agent may do or how it reads results.
CONTRACT_VERSION = "mcp-tool-contract-v1"
CONTRACT_FIELDS = ("name", "description", "input_schema", "output_schema", "annotations")
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
MAX_TOOLS = 1000
MAX_PAGES = 50
MAX_CURSOR_LENGTH = 1024
TIMEOUT_SECONDS = 10  # one wait on the network
OPERATION_SECONDS = 60  # every request made through one http_rpc() together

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


class NotSent(ConnectionError):
    """No connection was made, so the server cannot have seen the request."""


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


_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
_SECRET_QUERY = re.compile(r"(token|key|secret|password|passwd|auth|sig|credential)", re.I)


def _allowed_host(host: str) -> bool:
    """MCP_ALLOWED_HOSTS: comma-separated host names, or *.example.com for any subdomain."""
    for entry in filter(None, (e.strip().lower() for e in os.getenv("MCP_ALLOWED_HOSTS", "").split(","))):
        if host == entry or (entry.startswith("*.") and host.endswith(entry[1:])):
            return True
    return False


def resolve_destination(url: str) -> tuple[urllib.parse.SplitResult, str]:
    parts, addresses = _resolve_addresses(url)
    return parts, addresses[0]


def split_url(url: str) -> urllib.parse.SplitResult:
    parts = urllib.parse.urlsplit(url)
    if parts.username is not None or parts.password is not None:
        raise ValueError("MCP server URL must not contain credentials")
    if any(_SECRET_QUERY.search(name) for name, _ in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)):
        raise ValueError("MCP server URL must not carry credentials in its query")
    return parts


def _resolve_addresses(url: str) -> tuple[urllib.parse.SplitResult, tuple[str, ...]]:
    """Validate every resolved address and freeze the candidates for this operation.

    Resolving once and connecting only to that address stops a DNS answer that changes
    mid-operation (rebinding) from moving the connection, and the bearer token with it.
    """
    parts = split_url(url)
    host = (parts.hostname or "").lower()
    # The exception reaches this machine only, so a flag left on cannot open the private network.
    local_dev = config.mcp_loopback_enabled() and host in _LOOPBACK_HOSTS
    if not (parts.scheme == "https" or (parts.scheme == "http" and local_dev)):
        raise ValueError("MCP server URL must be https (http only for localhost in local development)")
    if not host or not _allowed_host(host):
        raise ValueError(f"MCP host {host!r} is not in MCP_ALLOWED_HOSTS")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        answers = {info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
    except OSError as exc:
        raise ValueError(f"MCP host {host!r} does not resolve") from exc
    # IPv4 and IPv6 objects do not compare with each other; IPv4 first.
    addresses = sorted((ipaddress.ip_address(a.split("%")[0]) for a in answers), key=lambda a: (a.version, int(a)))
    # Every answer must be public, so a mixed answer cannot slip in an internal address.
    effective = [getattr(address, "ipv4_mapped", None) or address for address in addresses]
    if not effective or not all(a.is_loopback if local_dev else a.is_global and not (
            a.is_multicast or a.is_reserved) for a in effective):
        raise ValueError(f"MCP host {host!r} resolves to a private, loopback, link-local or reserved address")
    return parts, tuple(map(str, addresses))


class _PinnedHTTPS(http.client.HTTPSConnection):
    """Connects to a fixed address but verifies TLS (certificate and hostname) for the URL's host."""

    def __init__(self, host, port, address, timeout):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._address = address

    def connect(self):
        sock = socket.create_connection((self._address, self.port), self.timeout)
        try:
            # Keep the socket before the handshake, so the time limit covers the handshake too.
            self.peer = self.sock = self._context.wrap_socket(
                sock, server_hostname=self.host, do_handshake_on_connect=False)
            self.sock.do_handshake()
        except OSError:
            sock.close()
            raise


class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host, port, address, timeout):
        super().__init__(host, port, timeout=timeout)
        self._address = address

    def connect(self):
        self.peer = self.sock = socket.create_connection((self._address, self.port), self.timeout)


_RESERVED_HEADERS = {"authorization", "host", "content-type", "accept", "mcp-session-id", "mcp-protocol-version"}


def http_rpc(url: str, bearer_token: str | None = None, extra_headers: dict[str, str] | None = None):
    """Return rpc(method, params, notify=False) speaking MCP Streamable HTTP to url.

    The URL is checked and resolved before any request, so a bearer token is only ever
    sent to an approved host at the address validated here. Redirects are not followed.
    All requests together get OPERATION_SECONDS, however slowly the server keeps sending.
    """
    extra_headers = extra_headers or {}
    if any(name.lower() in _RESERVED_HEADERS for name in extra_headers):
        raise ValueError("extra_headers must not set a header the MCP client controls")
    parts, addresses = _resolve_addresses(url)
    connection = _PinnedHTTPS if parts.scheme == "https" else _PinnedHTTP
    target = urllib.parse.urlunsplit(("", "", parts.path or "/", parts.query, ""))
    state = {"session": None, "id": 0, "address": None}
    deadline = time.monotonic() + OPERATION_SECONDS

    def rpc(method: str, params: dict | None = None, notify: bool = False):
        body = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        if not notify:
            state["id"] += 1
            body["id"] = state["id"]
        headers = {**extra_headers, "Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream"}
        if bearer_token:
            headers["Authorization"] = f"Bearer {bearer_token}"
        if state["session"]:
            headers["Mcp-Session-Id"] = state["session"]
        if method != "initialize":
            headers["MCP-Protocol-Version"] = PROTOCOL_VERSION
        candidates = (state["address"],) if state["address"] else addresses
        conn, late = None, threading.Event()

        def expire():
            # A socket timeout restarts with every byte; ending the connection stops the wait for good.
            late.set()
            with contextlib.suppress(AttributeError, OSError):  # not connected yet, or already closed
                conn.peer.shutdown(socket.SHUT_RDWR)

        timer = threading.Timer(max(0, deadline - time.monotonic()), expire)
        timer.daemon = True
        timer.start()
        try:
            for address in candidates:
                conn = connection(parts.hostname, parts.port, address, TIMEOUT_SECONDS)
                try:
                    conn.connect()
                    if late.is_set():
                        raise TimeoutError("time limit reached")
                    break
                except OSError as exc:
                    conn.close()
                    if address == candidates[-1] or late.is_set():
                        raise NotSent(f"Cannot connect to MCP server: {exc}") from exc
            state["address"] = address
            conn.request("POST", target, json.dumps(body).encode(), headers)
            response = conn.getresponse()
            if not 200 <= response.status < 300:
                raise McpError(f"MCP server answered HTTP {response.status}")  # redirects included
            state["session"] = response.getheader("Mcp-Session-Id") or state["session"]
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            kind = response.headers.get_content_type()
            if late.is_set():
                raise McpError("MCP server did not finish within the time limit")
        finally:
            timer.cancel()
            conn.close()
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
    tools, cursor, seen = [], None, set()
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
        if not isinstance(cursor, str) or len(cursor) > MAX_CURSOR_LENGTH:
            raise McpError(f"tools/list returned an invalid cursor on page {len(seen) + 1}")
        if cursor in seen:
            raise McpError(f"tools/list repeated cursor on page {len(seen) + 1}")
        seen.add(cursor)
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
        output = tool.get("outputSchema")
        if output is not None and not isinstance(output, dict):
            raise McpError(f"MCP tool {name!r} has an invalid output schema")
        contract = {"name": name, "description": description, "input_schema": schema,
                    "output_schema": output, "annotations": annotations}
        external_id = f"{server_name}/{name}"
        assets.append({"kind": "TOOL", "external_id": external_id, "name": name, "attributes": {
            "description": description, "annotations": annotations,
            "input_schema": schema, "input_schema_sha256": models.sha256(schema),
            "output_schema": output, "output_schema_sha256": models.sha256(output) if output is not None else None,
            "contract_version": CONTRACT_VERSION,
            "contract_sha256": models.sha256({"version": CONTRACT_VERSION, **contract}),
            **classify_tool(name, annotations),
        }})
        relationships.append({"from": ["MCP_SERVER", server_name], "relation": "PROVIDES_TOOL",
                              "to": ["TOOL", external_id]})
    return assets, relationships


def telemetry_fingerprint(tool: dict) -> str | None:
    """The hash AI Telemetry Intelligence pins for this tool (its fingerprint v2), or None without a schema.

    Not contract_sha256: Telemetry uses the MCP field names, no version field and ASCII-escaped JSON.
    shortcut: inventory stores missing annotations as {}, so a server that really sends {} will not match;
    store the raw value if one turns up.
    """
    attributes = tool["attributes"]
    if "input_schema" not in attributes:
        return None
    definition = {"name": tool["name"], "description": attributes.get("description"),
                  "inputSchema": attributes["input_schema"], "outputSchema": attributes.get("output_schema"),
                  "annotations": attributes.get("annotations") or None}
    return hashlib.sha256(json.dumps(definition, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def contract_changes(diff: dict) -> list[dict]:
    """Tools whose contract changed, and which fields; Blueprint pins to the old tool stop matching."""
    changes = []
    for m in diff["modified"]:
        if m["after"]["kind"] != "TOOL":
            continue
        before, after = m["before"]["attributes"], m["after"]["attributes"]
        fields = [f for f in CONTRACT_FIELDS if (m["before"]["name"] if f == "name" else before.get(f))
                  != (m["after"]["name"] if f == "name" else after.get(f))]
        if fields:
            changes.append({"asset_id": m["after"]["asset_id"], "external_id": m["after"]["external_id"],
                            "fields": fields, "before_sha256": before.get("contract_sha256"),
                            "after_sha256": after.get("contract_sha256")})
    return changes


def discover_server(conn, account_id: str, server_name: str, url: str, actor_sub: str, rpc=None) -> dict:
    """Discover one configured MCP server and record it as a new observation."""
    discovered = list_tools(rpc or http_rpc(url))
    source_id = registry.register_source(conn, account_id, "MCP", server_name, actor_sub)
    observed_at = datetime.now(timezone.utc).isoformat()
    observation_id = registry.record_observation(
        conn, account_id, source_id, observed_at, *observation_assets(server_name, url, discovered))
    diff = registry.diff_observation(conn, account_id, observation_id)
    return {"source_id": source_id, "observation_id": observation_id,
            "diff": diff, "contract_changes": contract_changes(diff)}
