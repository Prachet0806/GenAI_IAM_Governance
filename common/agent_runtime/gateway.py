"""MCP gateway (M6 policy enforcement point).

Agents speak MCP Streamable HTTP to /agent-gateway/mcp/<server> with a delegation credential.
initialize opens an execution (its id is the Mcp-Session-Id), tools/list shows only delegated
tools, and tools/call is decided and stored before the gateway forwards it upstream with the
gateway's own upstream credential, which agents never see. The outcome is then recorded (M7).
"""

import contextlib
import json
import os
import re
import threading
import time

from common.agent_identity import delegation as delegations
from common.agent_runtime import policy
from common.ai_assets import mcp, models
from common.db import db

DENIED = -32001
UPSTREAM_FAILED = -32002
# Upstream calls run in the API's worker threads; a hung tool server may hold only this many.
_slots = threading.BoundedSemaphore(8)


def upstream_tokens() -> dict[str, dict[str, str]]:
    """Read gateway credentials scoped to an account and exact HTTPS endpoint."""
    try:
        tokens = json.loads(os.getenv("MCP_GATEWAY_UPSTREAM_TOKENS") or "{}")
        if not isinstance(tokens, dict) or any(
            not re.fullmatch(r"[0-9]{12}", account_id) or not isinstance(endpoints, dict)
            or any(not url.startswith("https://") or not isinstance(token, str)
                   or not token or any(not 33 <= ord(char) <= 126 for char in token)
                   for url, token in endpoints.items())
            for account_id, endpoints in tokens.items()
        ):
            raise ValueError
    except (ValueError, RecursionError):
        raise ValueError("MCP_GATEWAY_UPSTREAM_TOKENS must map account IDs to HTTPS endpoint/token maps") from None
    return tokens


class OutcomeUnknown(Exception):
    """The tool call was sent but gave no usable result, so the tool may have run."""


def forward(url: str, account_id: str, tool_name: str, arguments: dict, decision: dict | None = None) -> dict:
    # shortcut: one upstream MCP session per call (initialize + tools/call); pool sessions per server
    # if call latency matters.
    # Gateway-generated values only, so upstream logs can be matched to exactly one stored decision.
    correlation = {"X-Governance-Execution": decision["execution_id"],
                   "X-Governance-Decision": decision["evidence_sha256"]} if decision else None
    rpc = mcp.http_rpc(url, upstream_tokens().get(account_id, {}).get(url), extra_headers=correlation)
    rpc("initialize", {"protocolVersion": mcp.PROTOCOL_VERSION, "capabilities": {},
                       "clientInfo": {"name": "iam-governance-gateway", "version": "1"}})
    rpc("notifications/initialized", notify=True)
    try:
        result = rpc("tools/call", {"name": tool_name, "arguments": arguments})
        # The reply is untrusted: one that is not valid JSON text can be neither hashed nor passed on.
        json.dumps(result, ensure_ascii=False, allow_nan=False).encode("utf-8")
        return result
    except mcp.NotSent:
        raise
    except Exception as exc:
        raise OutcomeUnknown from exc


def _reply(rpc_id, result=None, error=None) -> dict:
    return {"jsonrpc": "2.0", "id": rpc_id, **({"error": error} if error else {"result": result})}


class GatewayError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def handle(token: str | None, server_name: str, body: dict, session_id: str | None,
           claimed_parent: str | None) -> tuple[dict | None, dict]:
    """(JSON-RPC reply or None for a notification, extra response headers)."""
    if not token:
        raise GatewayError(401, "Agent credential required")
    try:
        with contextlib.ExitStack() as cleanup:
            return _handle(cleanup, token, server_name, body, session_id, claimed_parent)
    except policy.ReplayedRequest as exc:  # raised out of the transaction, so its writes roll back
        return _reply(body.get("id"), error={"code": DENIED, "message": str(exc)}), {}


def _handle(cleanup, token, server_name, body, session_id, claimed_parent):
    method, rpc_id = body.get("method"), body.get("id")
    with db.get_connection() as conn:
        try:
            ident = delegations.verify_credential(conn, token)
        except delegations.CredentialRejected as exc:
            raise GatewayError(401, str(exc)) from None
        params = body.get("params") if isinstance(body.get("params"), dict) else {}
        if method == "initialize":
            try:
                execution_id = policy.start_execution(conn, ident, claimed_parent,
                                                      handoff=params.get("parentHandoff"))
            except ValueError as exc:
                raise GatewayError(403, str(exc)) from None
            return _reply(rpc_id, {"protocolVersion": mcp.PROTOCOL_VERSION, "capabilities": {"tools": {}},
                                   "serverInfo": {"name": "iam-governance-gateway", "version": "1"}}), \
                {"Mcp-Session-Id": execution_id}
        if isinstance(method, str) and method.startswith("notifications/") and "id" not in body:
            return None, {}
        if not policy.owns_execution(conn, ident, session_id):
            raise GatewayError(404, "Unknown gateway session; initialize first")
        if method == "tools/list":
            try:
                return _reply(rpc_id, {"tools": policy.delegated_tools(conn, ident, server_name)}), {}
            except ValueError as exc:
                raise GatewayError(403, str(exc)) from None
        if method == "execution/createHandoff":
            child = params.get("childPrincipalId")
            if not isinstance(child, str) or not 0 < len(child) <= 64 or not isinstance(rpc_id, (int, str)):
                return _reply(rpc_id, error={"code": -32602, "message": "Child principal and request id required"}), {}
            try:
                return _reply(rpc_id, {"parentHandoff": policy.create_handoff(conn, ident, session_id, child)}), {}
            except ValueError as exc:
                raise GatewayError(403, str(exc)) from None
        if method != "tools/call":
            return _reply(rpc_id, error={"code": -32601, "message": "Method not supported by the gateway"}), {}
        tool_name, arguments = params.get("name"), params.get("arguments", {})
        if (not isinstance(rpc_id, (str, int)) or isinstance(rpc_id, bool) or len(str(rpc_id)) > 128
                or not isinstance(tool_name, str) or not 0 < len(tool_name) <= 128):
            return _reply(rpc_id, error={"code": -32602, "message": "tools/call needs an id and a tool name"}), {}
        # Before the decision, which may use up a one-time approval.
        if not _slots.acquire(blocking=False):
            return _reply(rpc_id, error={"code": UPSTREAM_FAILED, "message":
                                         "Gateway is busy; nothing was decided or called, so try again"}), {}
        cleanup.callback(_slots.release)
        decision = policy.decide(conn, ident, session_id, rpc_id, server_name, tool_name, arguments)
        url = decision["destination"]
    # The decision is committed here; nothing is forwarded unless it was stored.
    summary = {k: decision[k] for k in ("request_id", "decision", "reasons", "approval_id")}
    if decision["decision"] != "ALLOW":
        message = "Tool call needs owner approval" if decision["decision"] == "REQUIRE_APPROVAL" else "Tool call denied"
        return _reply(rpc_id, error={"code": DENIED, "message": message, "data": summary}), {}

    started = time.monotonic()
    try:
        if not url:
            raise mcp.McpError("MCP server has no URL in the inventory")
        result = forward(url, decision["account_id"], tool_name, arguments, decision)
        outcome = "TOOL_ERROR" if isinstance(result, dict) and result.get("isError") else "SUCCEEDED"
        reply, error_code = _reply(rpc_id, result), None
    except Exception as exc:  # any failure is recorded; the decision row alone would read as not forwarded
        unknown = isinstance(exc, OutcomeUnknown)
        outcome, result = "UNKNOWN" if unknown else "UPSTREAM_UNAVAILABLE", None
        error_code = type(exc.__cause__ if isinstance(exc, (OutcomeUnknown, mcp.NotSent)) else exc).__name__
        reply = _reply(rpc_id, error={
            "code": UPSTREAM_FAILED, "data": {**summary, "outcome": outcome},
            "message": "Outcome unknown: the tool may have run, so check before retrying" if unknown
            else "Upstream MCP server failed; the tool was not called"})
    with db.get_connection() as conn:
        policy.record_invocation(conn, decision["request_id"], session_id, outcome,
                                 models.sha256(result) if result is not None else None, error_code,
                                 int((time.monotonic() - started) * 1000))
    return reply, {}
