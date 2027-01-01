"""Declarative compatibility and read-only adapters for reviewer comparisons."""

import hashlib
import json
import re
import runpy
from pathlib import Path


SCRIPTS = Path(__file__).resolve().parent
OP = runpy.run_path(str(SCRIPTS / "observation-protocol.py"))
INTEGRITY = runpy.run_path(str(SCRIPTS / "reviewer-integrity.py"))
TOKEN = re.compile(r"[a-zA-Z0-9~][a-zA-Z0-9._~:/-]{0,159}\Z")
SLUG = re.compile(r"[a-z][a-z0-9-]{0,63}\Z")
SHA = re.compile(r"[0-9a-f]{40}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
COVERAGE_MODES = {"free_tier", "trial", "subscription", "included_credits", "metered"}
OPENCODE_EFFORTS = {None, "low", "medium", "high", "xhigh"}
STATES = ("inactive", "unavailable", "retired")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def read_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result

    def invalid_constant(_):
        raise ValueError("Non-finite JSON number")

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique,
                      parse_constant=invalid_constant)


def token(value, pattern=TOKEN):
    return (isinstance(value, str) and value != "unknown" and bool(pattern.fullmatch(value))
            and not OP["_has_privacy_leak"](value) and "//" not in value
            and not {".", ".."}.intersection(value.split("/")))


def object_fields(value, required, optional=()):
    return isinstance(value, dict) and set(required) <= value.keys() <= set(required) | set(optional)


def timestamp(value):
    try:
        return OP["_parse_utc_ts"](value, "observation time")
    except (ValueError, OverflowError):
        return None


def route_ref(value):
    """The existing CLI model-ref shape, with missing effort left unknown."""
    if not isinstance(value, dict) or not token(value.get("provider"), SLUG) or not token(value.get("model")):
        return None
    effort = value.get("effort")
    if effort not in (None, "unknown") and not token(effort, SLUG):
        return None
    return {"provider": value["provider"], "model": value["model"],
            "effort": None if effort == "unknown" else effort}


def opencode_execution(route, revision, _response):
    """Consume review-evidence v1. CLI success witnesses the requested route only."""
    if (not isinstance(route, dict) or route.get("status") != "present"
            or route.get("conflicts") != [] or route.get("revisionBinding") != revision):
        raise ValueError("Route is absent, disputed, or unbound")
    configured = route.get("configured")
    ordered = route.get("attempts")
    if not isinstance(configured, list) or not isinstance(ordered, list) or not ordered:
        raise ValueError("Missing ordered attempts")
    configured = [route_ref(item) for item in configured]
    if (not configured or None in configured or len(ordered) > len(configured)
            or len({canonical(item) for item in configured}) != len(configured)):
        raise ValueError("Invalid configured routes")

    attempts = []
    for index, item in enumerate(ordered):
        identity = route_ref(item)
        # The CLI runner records every preceding candidate, even a skipped one.
        if identity != configured[index] or type(item.get("index")) is not int or item["index"] != index:
            raise ValueError("Invalid attempt identity or order")
        outcome, reason = item.get("outcome"), item.get("failure_category")
        http, exit_code = item.get("http_status"), item.get("exit_code")
        if (outcome not in ("skipped", "failed", "succeeded")
                or reason is not None and not token(reason) and reason != "unknown"
                or http is not None and (type(http) is not int or not 400 <= http <= 599)
                or exit_code is not None and type(exit_code) is not int):
            raise ValueError("Invalid attempt outcome")
        if outcome == "succeeded" and (reason is not None or http is not None or exit_code != 0):
            raise ValueError("Contradictory successful attempt")
        if outcome == "skipped" and (http is not None or exit_code is not None):
            raise ValueError("Contradictory skipped attempt")
        attempts.append({**identity, "index": index, "outcome": outcome, "failure_category": reason,
                         "http_status": http, "exit_code": exit_code,
                         "execution": "not_started" if outcome == "skipped" else
                         "completed" if outcome == "succeeded" else "unknown"})

    succeeded = route_ref(route.get("succeeded"))
    successes = [item["index"] for item in attempts if item["outcome"] == "succeeded"]
    if successes:
        if (successes != [len(attempts) - 1] or succeeded != route_ref(attempts[-1])
                or route.get("source") != "provenance" or route.get("fallback") is not (len(attempts) > 1)
                or route.get("declaredModel") not in (None, f"{succeeded['provider']}/{succeeded['model']}")):
            raise ValueError("Successful route disagrees with attempts")
    elif any(route.get(key) is not None for key in ("succeeded", "fallback", "source", "declaredModel")):
        raise ValueError("Success claimed without a successful attempt")
    return {
        "configured": configured,
        "requested": route_ref(attempts[0]),
        "attempts": attempts,
        "successful": succeeded,
        "fallback": len(attempts) > 1 if succeeded else None,
        "resolved": None,
    }


# A protocol is explicitly wired to a normalizer. Registry entries cannot select
# arbitrary code, credentials, endpoints or a dispatch mechanism.
ADAPTERS = {"opencode-cli": opencode_execution}


def validate_registry(registry, adapters=ADAPTERS):
    if (not object_fields(registry, ("schema_version", "providers"))
            or type(registry["schema_version"]) is not int or registry["schema_version"] != 1
            or not isinstance(registry["providers"], dict)):
        raise ValueError("Invalid v1 reviewer registry")
    for provider, entry in registry["providers"].items():
        if (not token(provider, SLUG) or not object_fields(entry, ("protocol", "models"), ("state",))
                or not token(entry["protocol"], SLUG) or entry["protocol"] not in adapters
                or entry.get("state", "inactive") not in STATES
                or not isinstance(entry["models"], dict)):
            raise ValueError("Invalid provider registration or unsupported protocol")
        for model, spec in entry["models"].items():
            if (not token(model) or not object_fields(spec, ("efforts",),
                    ("alias", "state", "capability", "pricing"))
                    or type(spec.get("alias", False)) is not bool
                    or spec.get("state", "inactive") not in STATES):
                raise ValueError("Invalid model registration")
            efforts = spec["efforts"]
            if (not isinstance(efforts, list) or not efforts
                    or any(effort is not None and not token(effort, SLUG) for effort in efforts)
                    or len(set(efforts)) != len(efforts)
                    or entry["protocol"] == "opencode-cli" and not set(efforts) <= OPENCODE_EFFORTS):
                raise ValueError("Unsupported or duplicate effort")
            if "capability" in spec:
                cap = spec["capability"]
                if (not object_fields(cap, ("kind", "source", "observed_at"))
                        or cap["kind"] not in ("configured", "observed") or not token(cap["source"])
                        or timestamp(cap["observed_at"]) is None):
                    raise ValueError("Invalid capability evidence")
            if "pricing" in spec:
                price = spec["pricing"]
                if (not object_fields(price, ("source", "version", "effective_at"))
                        or not token(price["source"]) or not token(price["version"])
                        or timestamp(price["effective_at"]) is None):
                    raise ValueError("Invalid pricing reference")
    return registry


def registration(registry, identity, protocol):
    provider = registry["providers"].get(identity["provider"], {})
    model = provider.get("models", {}).get(identity["model"])
    if provider.get("protocol") != protocol or model is None:
        return "unregistered"
    if identity["effort"] not in model["efforts"]:
        return "unsupported_effort"
    return max(provider.get("state", "inactive"), model.get("state", "inactive"), key=STATES.index)


def qualification(registry, request, adapters=ADAPTERS):
    """Replay the evidence sequence. This report is never routing authority."""
    if not object_fields(request, ("protocol", "route"), ("rehearsal",)):
        raise ValueError("Invalid qualification request")
    protocol, identity = request["protocol"], route_ref(request["route"])
    if identity is None or not token(protocol, SLUG) or protocol not in adapters:
        raise ValueError("Invalid qualification route")
    state = registration(registry, identity, protocol)
    report = {"registration": state, "stage": state, "routing_authorized": False}
    if state != "inactive" or "rehearsal" not in request:
        return report

    rehearsal = request["rehearsal"]
    if not object_fields(rehearsal, ("synthetic", "route_digest", "offline_fixture"),
                         ("canary_authorization", "canary_result", "promotion_authorization")):
        raise ValueError("Invalid qualification rehearsal")
    route_digest = digest({"protocol": protocol, "route": identity})
    fixture = rehearsal["offline_fixture"]
    if (rehearsal["synthetic"] is not True or rehearsal["route_digest"] != route_digest
            or not object_fields(fixture, ("revision", "route"), ("response",))):
        return report
    revision = fixture["revision"]
    if (not object_fields(revision, ("headSha", "baseSha", "baseRef"))
            or not token(revision["headSha"], SHA) or not token(revision["baseSha"], SHA)
            or not token(revision["baseRef"])):
        return report
    try:
        execution = adapters[protocol](fixture["route"], revision, fixture.get("response"))
    except (ValueError, KeyError, TypeError):
        return report
    if execution["requested"] != identity or execution["successful"] != identity or execution["fallback"] is not False:
        return report
    report["stage"] = "offline_compatible_in_rehearsal"
    authorization = rehearsal.get("canary_authorization")
    if not object_fields(authorization, ("ref", "subject", "checks")):
        return report
    subject = authorization["subject"]
    safety_checks = ("repo_eligible", "reviewer_limit", "restricted_route", "spending_cap", "human_gate")
    checks = authorization["checks"]
    if (not object_fields(subject, ("repo", "number", "head", "base", "base_ref", "sender"))
            or not token(subject["repo"]) or subject["repo"].count("/") != 1
            or type(subject["number"]) is not int or subject["number"] < 1
            or not token(subject["head"], SHA) or not token(subject["base"], SHA)
            or not token(subject["sender"]) or not token(subject["base_ref"])
            or not token(authorization["ref"], DIGEST)
            or not object_fields(checks, safety_checks) or any(checks[key] is not True for key in safety_checks)):
        return report
    report["stage"] = "canary_eligible_in_rehearsal"
    result = rehearsal.get("canary_result")
    result_checks = ("scope_verified", "billing_verified", "unassigned_silent", "later_push_silent")
    required = ("authorization_ref", "ref", "assessment", "subject", "route_digest", *result_checks)
    if result is None:
        return report
    if (not object_fields(result, required) or result["authorization_ref"] != authorization["ref"]
            or canonical(result["subject"]) != canonical(subject) or result["route_digest"] != route_digest
            or not token(result["ref"], DIGEST) or result["assessment"] != "completed"
            or any(result[key] is not True for key in result_checks)):
        report["stage"] = "canary_unverified_in_rehearsal"
        return report
    report["stage"] = "canary_verified_in_rehearsal"
    promotion = rehearsal.get("promotion_authorization")
    if (object_fields(promotion, ("canary_ref", "ref", "independent_review", "human_approval"))
            and promotion["canary_ref"] == result["ref"] and token(promotion["ref"], DIGEST)
            and promotion["independent_review"] is True and promotion["human_approval"] is True):
        report["stage"] = "promotion_eligible_in_rehearsal"
    return report
