"""Blueprint content: validation, canonical form and version comparison (no database)."""

import functools
import re

import re2

from common.ai_assets.models import sha256

TOOL_MODES = {"ALLOW", "REQUIRE_APPROVAL"}
# Tools a Blueprint may ALLOW without per-call human approval.
ALLOWABLE_RISKS = {"LOW", "MEDIUM"}
# section -> asset kind every pin in it must have
PIN_SECTIONS = {"models": "MODEL", "mcp_servers": "MCP_SERVER", "tools": "TOOL", "resources": "RESOURCE"}
_HEX64 = re.compile(r"[0-9a-f]{64}")
MAX_PATTERN_LENGTH = 200
MAX_MATCHED_ARGUMENT = 4096


@functools.lru_cache(maxsize=1024)
def _compile(pattern: str):
    """RE2 runs in time linear in the input, so no pattern can backtrack catastrophically."""
    options = re2.Options()
    options.log_errors = False
    return re2.compile(pattern, options)
MAX_SECTION_ITEMS = 200


def _parameter_rules(rules, tool_id: str) -> dict:
    """Per-argument constraints: {"enum": [scalars]} or {"pattern": full-match regex}."""
    if not isinstance(rules, dict):
        raise ValueError(f"Tool {tool_id} parameters must be an object")
    result = {}
    for name, rule in rules.items():
        if not isinstance(rule, dict) or len(rule) != 1 or not rule.keys() <= {"enum", "pattern"}:
            raise ValueError(f"Parameter {name!r} needs exactly one of enum or pattern")
        if "enum" in rule:
            values = rule["enum"]
            if (not isinstance(values, list) or not values
                    or not all(v is None or isinstance(v, (str, int, float, bool)) for v in values)):
                raise ValueError(f"Parameter {name!r} enum must be a non-empty list of scalars")
            result[name] = {"enum": values}
        else:
            pattern = rule["pattern"]
            if not isinstance(pattern, str) or not 0 < len(pattern) <= MAX_PATTERN_LENGTH:
                raise ValueError(f"Parameter {name!r} pattern must be 1-{MAX_PATTERN_LENGTH} characters")
            try:
                _compile(pattern)
            except Exception as exc:  # RE2 rejects backreferences and lookarounds
                raise ValueError(f"Parameter {name!r} pattern is invalid for RE2: {exc}") from None
            result[name] = {"pattern": pattern}
    return result


def parameter_violations(tool: dict, arguments: dict) -> list[str]:
    """Why a call's arguments break the tool's rules; a constrained argument must be present."""
    if not isinstance(arguments, dict):
        return ["Arguments must be an object"]
    problems = []
    for name, rule in tool.get("parameters", {}).items():
        if name not in arguments:
            problems.append(f"{name} is required by the Blueprint")
        elif "enum" in rule and not any(
                type(arguments[name]) is type(v) and arguments[name] == v for v in rule["enum"]):
            problems.append(f"{name} is not an allowed value")
        elif "pattern" in rule and not (
                isinstance(arguments[name], str) and len(arguments[name]) <= MAX_MATCHED_ARGUMENT
                and _compile(rule["pattern"]).fullmatch(arguments[name])):
            problems.append(f"{name} does not match the allowed pattern")
    return problems


def _pin(value, where: str) -> dict:
    if (not isinstance(value, dict) or not isinstance(value.get("asset_id"), str)
            or not _HEX64.fullmatch(value["asset_id"])
            or not isinstance(value.get("content_sha256"), str)
            or not _HEX64.fullmatch(value["content_sha256"])):
        raise ValueError(f"{where} must pin an asset_id and content_sha256")
    return {"asset_id": value["asset_id"], "content_sha256": value["content_sha256"]}


def normalize_content(content: dict) -> dict:
    """Validate structure and return canonical content plus its hash under 'content_sha256'."""
    if not isinstance(content, dict):
        raise ValueError("Blueprint content must be an object")
    unknown = content.keys() - {"agent", *PIN_SECTIONS}
    if unknown:
        raise ValueError(f"Unknown Blueprint sections: {sorted(unknown)}")
    result = {"agent": _pin(content.get("agent"), "agent")}
    for section in PIN_SECTIONS:
        items = content.get(section, [])
        if not isinstance(items, list) or len(items) > MAX_SECTION_ITEMS:
            raise ValueError(f"{section} must be a list of at most {MAX_SECTION_ITEMS} entries")
        pins = {}
        for item in items:
            pin = _pin(item, section)
            if pin["asset_id"] in pins:
                raise ValueError(f"Duplicate {section} entry {pin['asset_id']}")
            if section == "tools":
                if item.get("mode") not in TOOL_MODES:
                    raise ValueError("Tool mode must be ALLOW or REQUIRE_APPROVAL")
                resources = item.get("resources", [])
                if not isinstance(resources, list) or not all(isinstance(r, str) for r in resources):
                    raise ValueError("Tool resources must be a list of asset ids")
                pin.update(mode=item["mode"], resources=sorted(set(resources)),
                           parameters=_parameter_rules(item.get("parameters", {}), pin["asset_id"]))
            pins[pin["asset_id"]] = pin
        result[section] = [pins[k] for k in sorted(pins)]
    allowed_resources = {r["asset_id"] for r in result["resources"]}
    for tool in result["tools"]:
        outside = set(tool["resources"]) - allowed_resources
        if outside:
            raise ValueError(f"Tool {tool['asset_id']} references resources outside the Blueprint")
    return {"content": result, "content_sha256": sha256(result)}


def pins(content: dict) -> list[tuple[str, dict]]:
    """Every (expected kind, pin) in a normalized Blueprint."""
    return [("AGENT", content["agent"])] + [
        (kind, pin) for section, kind in PIN_SECTIONS.items() for pin in content[section]
    ]


def compare(before: dict, after: dict) -> dict:
    """Per-section added/removed/changed entries between two normalized contents."""
    result = {}
    for section in ("agent", *PIN_SECTIONS):
        old = before[section] if section != "agent" else [before["agent"]]
        new = after[section] if section != "agent" else [after["agent"]]
        old_by, new_by = {p["asset_id"]: p for p in old}, {p["asset_id"]: p for p in new}
        result[section] = {
            "added": [new_by[k] for k in sorted(new_by.keys() - old_by.keys())],
            "removed": [old_by[k] for k in sorted(old_by.keys() - new_by.keys())],
            "changed": [{"before": old_by[k], "after": new_by[k]}
                        for k in sorted(old_by.keys() & new_by.keys()) if old_by[k] != new_by[k]],
        }
    return result
