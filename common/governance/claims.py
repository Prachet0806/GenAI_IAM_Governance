"""Claim contract for the governance read model (docs/unified-governance.md, section 5).

Status is always derived from evidence at one request time and never stored. A hop's
`evidence_sha256` covers its content, not the scan that delivered it, so a rescan that finds
the same thing leaves it unchanged.
"""

from datetime import datetime, timezone

from common.ai_assets.models import sha256

# Fixed per edge type. AUTHENTICATES_AS and HOSTED_AS are reserved for verified evidence.
CLAIM_TYPES = {
    "ACCOUNTABLE_OWNER": "RELATIONSHIP",
    "DELEGATED": "AUTHORIZATION",
    "PROVIDES_TOOL": "RELATIONSHIP",
    "CONFIGURED_TO_AUTHENTICATE_AS": "RELATIONSHIP",
    "UPSTREAM_IDENTITY": "RELATIONSHIP",
    "IAM_GRANT": "GRANT",
    "STATEMENT_MATCH": "RELATIONSHIP",
    "ROLE_TRUST": "GRANT",
    "SAME_PERSON": "IDENTITY_LINK",
    "MEMBER_OF": "RELATIONSHIP",
    "IDC_ASSIGNMENT": "GRANT",
}


# How each kind of source knows what it says. A provenance missing here fails instead of reading as observed.
BASIS = {"COLLECTED": "OBSERVED", "RUNTIME": "OBSERVED", "ASSESSED": "OBSERVED", "DECLARED": "DECLARED",
         "VERIFIED": "VERIFIED"}
WEAKEST_FIRST = ("UNKNOWN", "DECLARED", "OBSERVED", "VERIFIED")
# Who stands behind a declaration. TWO_PEOPLE: one proposed it and another confirmed it.
CONFIRMATIONS = ("ONE_PERSON", "TWO_PEOPLE", "CONFIGURATION")


def parse_time(value) -> datetime:
    moment = value if isinstance(value, datetime) else datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return moment.astimezone(timezone.utc) if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def iso(value) -> str:
    return parse_time(value).isoformat(timespec="microseconds")


def fresh(observed, now: datetime, max_age_hours: int) -> bool:
    """Same window, including clock-skew tolerance, as repo.eligible_published_snapshot."""
    return -0.1 <= (now - parse_time(observed)).total_seconds() / 3600 <= max_age_hours


def derive_status(*, invalidated=None, disputed=None, historical=None, stale=None) -> tuple[str, str | None]:
    """Each argument is a reason or None; the first that applies wins (section 5.2)."""
    for status, reason in (("INVALIDATED", invalidated), ("DISPUTED", disputed),
                           ("HISTORICAL", historical), ("STALE", stale)):
        if reason:
            return status, reason
    return "CURRENT", None


def node(kind: str, ref: str | None, label: str | None = None) -> dict:
    return {"type": kind, "ref": ref, "label": label}


def source(table: str, key: str, as_of, *, provenance: str, confirmation: str | None = None,
           observation_id: str | None = None, snapshot_id: str | None = None, content_sha256: str | None = None) -> dict:
    """One row of evidence. How it is known belongs to the row and not to its table, which can hold several kinds."""
    if (provenance == "DECLARED") != (confirmation in CONFIRMATIONS):
        raise ValueError("A declared source, and no other, says who stands behind it")
    return {"table": table, "key": key, "as_of": iso(as_of), "snapshot_id": snapshot_id,
            "observation_id": observation_id, "content_sha256": content_sha256,
            "provenance": provenance, "evidence_basis": BASIS[provenance], "confirmation": confirmation}


def basis(item: dict) -> str:
    """How one hop is known. A policy nobody could read is no better known than a missing one."""
    if item["claim_status"] == "UNKNOWN" or item["interpretation"] == "UNANALYZABLE" or not item["provenance"]:
        return "UNKNOWN"
    return BASIS[item["provenance"]]


def evidence_summary(items) -> dict:
    """Hops or sources counted by basis, and the weakest one, which is all that the whole can claim."""
    found = [item["evidence_basis"] for item in items]
    return {"evidence_basis": next((name for name in WEAKEST_FIRST if name in found), "UNKNOWN"),
            "evidence_summary": {name.lower(): found.count(name) for name in WEAKEST_FIRST}}


def hop(edge_type: str, start: dict, end: dict | None, status: tuple[str, str | None], *,
        source: dict | None = None, interpretation: str | None = "DEFINITE", pins=(), evidence: dict | None = None) -> dict:
    claim_status, reason = status
    if (claim_status == "CURRENT") == bool(reason):
        raise ValueError("Every status except CURRENT needs a reason")
    item = {"edge_type": edge_type, "claim_type": CLAIM_TYPES[edge_type],
            "provenance": source["provenance"] if source else None,
            "interpretation": None if claim_status == "UNKNOWN" else interpretation,
            "claim_status": claim_status, "status_reason": reason, "from": start, "to": end,
            "source": source, "evidence_sha256": sha256(list(pins)), "evidence": evidence or {}}
    return {**item, "evidence_basis": basis(item)}


def missing(edge_type: str, start: dict, reason: str) -> dict:
    """A required hop with no usable edge."""
    return hop(edge_type, start, None, ("UNKNOWN", reason))


def supports_current(item: dict) -> bool:
    return item["claim_status"] == "CURRENT" and item["interpretation"] == "DEFINITE"
