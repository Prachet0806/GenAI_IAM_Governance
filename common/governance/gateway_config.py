"""What the MCP gateway is configured to present to each upstream (docs/unified-governance.md, 7.4).

Recorded once per API start. An operator declares the identity, so it is never proof of what the
upstream accepted, and the gateway itself never reads anything recorded here.
"""

import hashlib
import hmac
import json
import os
import threading
from datetime import datetime, timezone

from common.agent_runtime import gateway
from common.ai_assets import mcp
from common.db import db
from common.governance import runtime_identity
from common.logger import log

_STATE = ("event", "credential_ref", "credential_ref_key_id", "declared_identity")
_FIELDS = ("deployment_id", "account_id", "upstream_url", "seq", *_STATE, "recorded_at")


def _identities(tokens: dict) -> dict:
    try:
        identities = json.loads(os.getenv("MCP_GATEWAY_UPSTREAM_IDENTITIES") or "{}")
        if not isinstance(identities, dict) or any(
            not isinstance(endpoints, dict) or any(
                url not in tokens.get(account_id, {}) or not isinstance(identity, str)
                or not 0 < len(identity.strip()) <= 512 for url, identity in endpoints.items())
            for account_id, endpoints in identities.items()
        ):
            raise ValueError
    except (ValueError, RecursionError):
        raise ValueError("MCP_GATEWAY_UPSTREAM_IDENTITIES must map account IDs to endpoint/identity maps, "
                         "using only endpoints in MCP_GATEWAY_UPSTREAM_TOKENS") from None
    secrets = {token for endpoints in tokens.values() for token in endpoints.values()}
    if any(identity.strip() in secrets for endpoints in identities.values() for identity in endpoints.values()):
        raise ValueError("MCP_GATEWAY_UPSTREAM_IDENTITIES must name identities, not tokens")
    return identities


def settings() -> tuple[str, dict]:
    """(deployment ID, state by (account, URL)) from the environment; ValueError if it is misconfigured."""
    tokens = gateway.upstream_tokens()
    identities = _identities(tokens)
    deployment_id = os.getenv("GOVERNANCE_DEPLOYMENT_ID", "").strip()
    if not deployment_id and any(tokens.values()) and os.getenv(
            "APP_ENV", "").strip().lower() in {"staging", "production"}:
        raise ValueError("GOVERNANCE_DEPLOYMENT_ID is required when MCP_GATEWAY_UPSTREAM_TOKENS is set")
    key = os.getenv("GOVERNANCE_CREDENTIAL_REF_KEY", "").encode()
    key_id = os.getenv("GOVERNANCE_CREDENTIAL_REF_KEY_ID", "").strip()
    if key and (len(key) < 32 or not key_id):
        raise ValueError("GOVERNANCE_CREDENTIAL_REF_KEY needs 32+ bytes and a GOVERNANCE_CREDENTIAL_REF_KEY_ID")
    state = {}
    for account_id, endpoints in tokens.items():
        for url, token in endpoints.items():
            mcp.split_url(url)  # a URL that carries a secret is never stored
            identity = identities.get(account_id, {}).get(url)
            state[account_id, url] = (
                "CONFIGURED", hmac.new(key, token.encode(), hashlib.sha256).hexdigest() if key else None,
                key_id if key else None, identity.strip() if identity else None)
    return deployment_id or "local", state


def latest(conn, deployment_id: str | None = None) -> list[dict]:
    """The last event of every upstream, for one deployment or all."""
    cur = conn.cursor()
    db.execute(cur, f"""SELECT {','.join(_FIELDS)} FROM gateway_upstream_config_events e
        WHERE seq=(SELECT MAX(seq) FROM gateway_upstream_config_events l WHERE l.deployment_id=e.deployment_id
            AND l.account_id=e.account_id AND l.upstream_url=e.upstream_url)
        {'AND deployment_id=?' if deployment_id else ''} ORDER BY account_id,upstream_url,deployment_id""",
        (deployment_id,) if deployment_id else ())
    return [dict(zip(_FIELDS, row)) for row in cur.fetchall()]


def record(deployment_id: str, state: dict) -> int:
    """Append an event for each upstream that differs from its last one; returns how many."""
    with db.get_connection() as conn:
        # Workers of one deployment start together; the lock makes the later ones see the first one's events.
        runtime_identity.exclusive(conn, f"gateway-config:{deployment_id}")
        last = {(row["account_id"], row["upstream_url"]): row for row in latest(conn, deployment_id)}
        wanted = {**{key: ("REMOVED", None, None, None) for key in last}, **state}
        now = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        changed = [
            (deployment_id, *key, last[key]["seq"] + 1 if key in last else 1, *values, now)
            for key, values in wanted.items()
            if key not in last or tuple(last[key][field] for field in _STATE) != values]
        if changed:
            db.executemany(conn.cursor(), f"""INSERT INTO gateway_upstream_config_events ({','.join(_FIELDS)})
                VALUES ({','.join('?' * len(_FIELDS))})""", changed)
        return len(changed)


def _record_or_log(deployment_id: str, state: dict):
    try:
        record(deployment_id, state)
    except Exception as exc:  # the message may quote connection details
        log("gateway_config", "FAILED", "Gateway configuration was not recorded", level="ERROR",
            details={"error": type(exc).__name__})


def start_recorder() -> threading.Thread:
    """Validate now, record in the background: a slow database must not delay API startup.

    shortcut: one attempt per API start, add a retry if failed recordings show up in the logs.
    """
    worker = threading.Thread(target=_record_or_log, args=settings(), name="gateway-config", daemon=True)
    worker.start()
    return worker
