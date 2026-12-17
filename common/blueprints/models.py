"""Blueprint content: validation, canonical form and version comparison (no database)."""

import functools
import re
from itertools import islice

import re2
from jsonschema import Draft202012Validator, ValidationError, validators
from referencing import Registry
from referencing.jsonschema import DRAFT202012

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


def _schema_pattern(validator, pattern, instance, schema):
    if isinstance(instance, str) and not _compile(pattern).search(instance):
        yield ValidationError("pattern")


def _check_schema_vocabulary(schema):
    resource = DRAFT202012.create_resource(schema)
    resolver = Registry().resolver_with_root(resource)
    pending = [(resource, resolver)]
    schemas = set()
    references = []
    while pending:
        current, scope = pending.pop()
        value = current.contents
        schemas.add(id(value))
        if not isinstance(value, dict):
            continue
        if "patternProperties" in value or "$schema" in value:
            raise ValueError("Unsupported schema vocabulary")
        if "pattern" in value:
            _compile(value["pattern"])
        for keyword in ("$ref", "$dynamicRef"):
            if keyword in value:
                ref = value[keyword]
                if not ref.startswith("#"):
                    raise ValueError("Only local schema references are supported")
                references.append((scope, ref))
        pending.extend((child, scope.in_subresource(child)) for child in current.subresources())
    if any(id(scope.lookup(ref).contents) not in schemas for scope, ref in references):
        raise ValueError("A local reference must target a subschema")


def input_validator(schema):
    """Build a Draft 2020-12 validator for an MCP input contract."""
    if not isinstance(schema, dict):
        raise ValueError("Tool input schema is missing or not supported")
    dialect = Draft202012Validator.META_SCHEMA["$id"]
    declared = schema.get("$schema", dialect)
    if not isinstance(declared, str) or declared.rstrip("#") != dialect:
        raise ValueError("Tool input schema must use JSON Schema Draft 2020-12")
    # Keep local references to the root on the same RE2-enabled validator.
    schema = {key: value for key, value in schema.items() if key != "$schema"}
    try:
        Draft202012Validator.check_schema(schema)
        _check_schema_vocabulary(schema)
        return validators.extend(Draft202012Validator, {"pattern": _schema_pattern})(schema, registry=Registry())
    except Exception:
        raise ValueError("Tool input schema is missing or not supported") from None


def schema_violations(schema, arguments: dict) -> list[str]:
    """Why arguments break the pinned contract. Unsafe or unsupported schemas fail closed."""
    try:
        validator = input_validator(schema)
    except ValueError as exc:
        return [str(exc)]
    try:
        # Error messages quote argument values. Record just the location and rule.
        return [f"{'.'.join(map(str, error.absolute_path)) or 'arguments'} breaks the tool's input schema "
                f"({error.validator})" for error in islice(validator.iter_errors(arguments), 5)]
    except Exception:
        return ["Tool input schema is missing or not supported"]


def _within(value, locators) -> bool:
    """value is a locator itself, or lies under one that ends in '/'."""
    if not isinstance(value, str) or re.search(r"[%\\\x00-\x1f]", value) or {".", ".."} & set(value.split("/")):
        return False  # encodings and dot segments could leave the prefix
    return any(value == loc or (loc.endswith("/") and value.startswith(loc)) for loc in locators)


MAX_SECTION_ITEMS = 200


def _parameter_rules(rules, tool_id: str) -> dict:
    """Per-argument constraints: {"enum": [scalars]}, {"pattern": full-match regex} or {"resource": true}."""
    if not isinstance(rules, dict):
        raise ValueError(f"Tool {tool_id} parameters must be an object")
    result = {}
    for name, rule in rules.items():
        if not isinstance(rule, dict) or len(rule) != 1 or not rule.keys() <= {"enum", "pattern", "resource"}:
            raise ValueError(f"Parameter {name!r} needs exactly one of enum, pattern or resource")
        if "enum" in rule:
            values = rule["enum"]
            if (not isinstance(values, list) or not values
                    or not all(v is None or isinstance(v, (str, int, float, bool)) for v in values)):
                raise ValueError(f"Parameter {name!r} enum must be a non-empty list of scalars")
            result[name] = {"enum": values}
        elif "resource" in rule:
            if rule["resource"] is not True:
                raise ValueError(f"Parameter {name!r} resource must be true")
            result[name] = {"resource": True}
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


def parameter_violations(tool: dict, arguments: dict, locators=()) -> list[str]:
    """Why a call's arguments break the tool's rules; a constrained argument must be present.

    locators are those of the tool's approved resources.
    """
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
        elif "resource" in rule and not _within(arguments[name], locators):
            problems.append(f"{name} is outside the tool's approved resources")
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
                if "attestation_id" in item:
                    attestation_id = item["attestation_id"]
                    if (not isinstance(attestation_id, str)
                            or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", attestation_id)):
                        raise ValueError(f"Tool {pin['asset_id']} has an invalid attestation ID")
                    pin["attestation_id"] = attestation_id
                pin.update(mode=item["mode"], resources=sorted(set(resources)),
                           parameters=_parameter_rules(item.get("parameters", {}), pin["asset_id"]))
                if any("resource" in rule for rule in pin["parameters"].values()) and not pin["resources"]:
                    raise ValueError(f"Tool {pin['asset_id']} has a resource parameter but lists no resources")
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
