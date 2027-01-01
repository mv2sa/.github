#!/usr/bin/env python3
"""Offline, revision-bound comparison of nominated reviewer observations."""

import argparse
from collections import Counter
from copy import deepcopy
from functools import lru_cache
import json
from pathlib import Path
import re
import runpy
import sys


SCRIPTS = Path(__file__).resolve().parent
REG = runpy.run_path(str(SCRIPTS / "reviewer-registry.py"))
OP, INTEGRITY = REG["OP"], REG["INTEGRITY"]
ADAPTERS = REG["ADAPTERS"]
token, timestamp, digest = REG["token"], REG["timestamp"], REG["digest"]
fields, route_ref = REG["object_fields"], REG["route_ref"]
SHA, DIGEST, SLUG = REG["SHA"], REG["DIGEST"], REG["SLUG"]
REVIEW_REF = re.compile(r"(?:review|comment|failure):[1-9][0-9]{0,19}\Z")
BOT = re.compile(r"[a-z0-9-]{1,80}(?:\[bot\]|-bot)\Z")
LEVELS = ("product", "provider", "model", "exact_version", "reasoning_effort", "routing_policy")
POPULATIONS = ("synthetic", "historical_feasibility", "prospective")
TRIGGERS = ("automatic", "manual", "benchmark", "fallback", "qualification")
CUSTOM_TRIGGER = {"rotation": "automatic", "manual": "manual", "benchmark": "benchmark",
                  "copilot_fallback": "fallback"}
MATERIAL_CHANGES = {"routing", "model", "effort", "prompt", "severity", "review_policy"}
ROOT = SCRIPTS.parent


@lru_cache(maxsize=None)
def evidence_module(script):
    return runpy.run_path(str(SCRIPTS / script))


def revision(row):
    return {"headSha": row.get("head"), "baseSha": row.get("baseSha"), "baseRef": row.get("baseRef")}


def expected_product(name):
    return isinstance(name, str) and (name in INTEGRITY["LABEL_REVIEWERS"]
            or name.startswith("bot:") and token(name[4:], BOT) and INTEGRITY["_reviewer"](name[4:]) == name
            and name != "bot:github-actions[bot]")


def reviewer_product(value):
    return value if expected_product(value) else INTEGRITY["_reviewer"](value)


def validate_cohorts(value):
    if not isinstance(value, dict) or not value:
        raise ValueError("At least one predeclared cohort is required")
    for name, spec in value.items():
        if (not token(name, SLUG) or not fields(spec, ("population", "phase", "trigger", "level",
                "policy_cohort", "scope_bucket", "risk_tier", "reviewers"), ("control_level",))
                or spec["population"] not in POPULATIONS or spec["phase"] not in ("blind", "convergence")
                or spec["trigger"] not in TRIGGERS or spec["level"] not in LEVELS
                or spec.get("control_level", spec["level"]) not in LEVELS
                or not token(spec["policy_cohort"]) or spec["scope_bucket"] not in ("small", "medium", "large")
                or spec["risk_tier"] not in ("low", "standard", "high")):
            raise ValueError("Invalid comparison cohort")
        reviewers = spec["reviewers"]
        if (not isinstance(reviewers, list) or len(reviewers) != 2 or not all(map(expected_product, reviewers))
                or spec["population"] == "prospective" and ("codeant" in reviewers or "copilot" not in reviewers
                                                             or reviewers[0] == reviewers[1])
                or spec["level"] == "product" and reviewers[0] == reviewers[1]):
            raise ValueError("Invalid reviewer pair")
    return value


def get_result(evidence, ref):
    """Resolve one immutable source/id; duplicated delivery cannot improve credit."""
    if not token(ref, REVIEW_REF):
        return None
    source, identifier = ref.split(":")
    rows = evidence.get("failures" if source == "failure" else "evidence", [])
    matches = [row for row in rows if type(row.get("id")) is int and row["id"] == int(identifier)
               and (source == "failure" or row.get("source") == source)]
    if not matches or len({REG["canonical"](row) for row in matches}) != 1:
        return None
    blocked = ("invalid",) if source == "comment" else ("dismissedReviews", "hostedWrappers", "unresolvedWrappers")
    if any(str(row.get("id")) == identifier for key in blocked for row in evidence.get(key, [])):
        return None
    return matches[0]


def witnesses_subject(witness, subject, ref):
    return (type(witness.get("number")) is int and token(witness.get("ref"), DIGEST)
            and witness.get("review_ref") == ref
            and all(witness.get(key) == subject[key] for key in ("repo", "number", "head", "baseSha", "baseRef", "scope_digest")))


def integrity_for(case, subject):
    report = case.get("integrity")
    if isinstance(report, dict) and type(report.get("schemaVersion")) is int and report["schemaVersion"] == 1:
        pr = report.get("pr")
        if (isinstance(pr, dict) and pr.get("repo") == subject["repo"]
                and type(pr.get("number")) is int and pr["number"] == subject["number"]):
            return report
    return {}


def prospective_start(case, subject, protocol, baseline):
    record = case.get("observation")
    if (baseline is None or not isinstance(record, dict) or record.get("record_kind") != "delivery_baseline"
            or type(record.get("schema_version")) is not int or record["schema_version"] != 1
            or record.get("record_digest") != evidence_module("delivery-baseline.py")["record_digest"](record)):
        return "unknown"
    obs = OP["_normalize_record"](record, protocol, 0)
    repo = subject["repo"].lower()
    if obs["repo"].lower() != repo or obs["pr_number"] != subject["number"]:
        return "unknown"
    enrolled = {slug.lower(): entry for slug, entry in protocol["enrolled_repositories"]["repositories"].items()}
    if repo not in enrolled or not enrolled[repo]["primary_exchange_cohort"]:
        return "excluded"
    window = baseline["window"]
    start, end = timestamp(window["start_utc"]), timestamp(window["end_utc"])
    at = timestamp(obs["eligible_start_at"])
    if at is None or obs["start_ambiguous"]:
        return "unknown"
    if not start <= at < end:
        return "excluded"
    frozen = (record.get("collection_evidence") or {}).get("start") or {}
    if (frozen.get("protocol_digest") != baseline["protocol_digest"] or frozen.get("window_start") != window["start_utc"]
            or timestamp(frozen.get("at")) != at):
        return "unknown"
    if frozen.get("eligibility") == "eligible":
        return "eligible"
    return "excluded" if frozen.get("eligibility") in {
        "pilot_or_synthetic", "bot_authored", "draft_never_ready", "non_default_base", "trivial_zero_diff",
        "observed_non_primary", "historical_feasibility", "post_window",
    } else "unknown"


def start_eligibility(case, subject, spec, protocol, baseline, pair_state):
    synthetic = spec["population"] == "synthetic"
    pilot = spec["trigger"] == "qualification" or case.get("pilot_or_synthetic", False) is not False
    if synthetic:
        return "eligible" if case.get("synthetic") is True else "unknown"
    if case.get("synthetic", False) is not False or spec["population"] == "prospective" and pilot:
        return "excluded"
    if spec["population"] == "prospective":
        return prospective_start(case, subject, protocol, baseline)
    return pair_state


def pair_eligibility(report, reviewers):
    """Use #63 to gate the pair without changing the frozen start population."""
    eligibility = report.get("eligibility")
    if (not isinstance(eligibility, dict) or eligibility.get("state") != "known"
            or not isinstance(eligibility.get("expectedReviewers"), list)
            or sorted(eligibility["expectedReviewers"], key=str) != sorted(reviewers)
            or not isinstance(eligibility.get("reviewerStates"), dict)):
        return "unknown"
    if any(eligibility["reviewerStates"].get(product) == "ineligible" for product in reviewers):
        return "excluded"
    routes = report.get("routes")
    if (not isinstance(routes, dict) or routes.get("expectationStatus") not in ("policy", "assignment_evidence")
            or type(eligibility.get("eligiblePairDenominator")) is not int or eligibility["eligiblePairDenominator"] != 1
            or any(eligibility["reviewerStates"].get(product) != "eligible" for product in reviewers)):
        return "unknown"
    return "eligible"


def resolved_identity(value, execution, started, submitted):
    if value is None:
        return None
    if not fields(value, ("request", "model", "observed_at", "ref"), ("version", "effort", "vendor")):
        raise ValueError("Malformed response attribution")
    observed = timestamp(value["observed_at"])
    if (execution["successful"] is None or route_ref(value["request"]) != execution["successful"]
            or not token(value["ref"], DIGEST) or None in (started, observed, submitted)
            or not started <= observed <= submitted
            or not token(value["model"])
            or any(v is not None and not token(v) for v in (value.get(k) for k in ("version", "effort", "vendor")))):
        raise ValueError("Response does not attest the successful route")
    return {key: value.get(key) for key in ("model", "version", "effort", "vendor", "observed_at", "ref")}


def execution_evidence(row, protocol, subject, response, times, registry, adapters):
    route = row.get("route")
    if isinstance(route, dict) and route.get("status") == "absent" and row.get("provenance") == "absent":
        return None
    if route is None and row.get("source") != "comment":
        return None
    if (row.get("provenance") != "present" or row.get("source") == "comment"
            and revision({**row, "baseRef": row.get("base")}) != revision(subject)):
        raise ValueError("Unbound route")
    execution = adapters[protocol](route, revision(subject), response)
    for item in execution["attempts"]:
        item["registration"] = REG["registration"](registry, route_ref(item), protocol)
    execution["resolved"] = resolved_identity(execution["resolved"], execution, *times)
    return execution


def execution_attribution(execution, protocol):
    if execution is None:
        return {}
    attribution = {"routing_policy": {"configured": execution["configured"], "requested": execution["requested"]}}
    success, resolved = execution["successful"], execution["resolved"]
    if success:
        attribution["provider"] = [protocol, success["provider"]]
    if resolved:
        model = [protocol, success["provider"], resolved["model"]]
        attribution["model"] = model
        if resolved["version"]:
            exact = [*model, resolved["version"]]
            attribution["exact_version"] = exact
            if resolved["effort"]:
                attribution["reasoning_effort"] = [*exact, resolved["effort"]]
    return attribution


def reconciled_result(case, subject, product, source, row):
    report = integrity_for(case, subject)
    evidence_id = row["id"]
    if source == "review":
        # Native head-only evidence may corroborate identity and completion. It
        # still needs an independent review-context witness for base and scope.
        return any(type(item.get("id")) is int and item["id"] == evidence_id and item.get("reviewer") == product
                   and item.get("head") == row["head"] and timestamp(item.get("submitted")) == timestamp(row.get("submitted"))
                   for item in report.get("headOnlyEvidence", {}).get("nativeReviews", []))
    for reviewer in report.get("reviewers", []):
        if reviewer.get("reviewer") != product:
            continue
        first, final = reviewer.get("firstRound", {}), reviewer.get("final", {})
        for scope in (first, final):
            if scope.get("head") != subject["head"] or row["id"] in scope.get("incompleteReviewIds", []):
                continue
            if scope is first and revision(first) != revision(subject):
                continue
            if scope is final and report["pr"].get("baseSha") != subject["baseSha"]:
                continue
            if any(type(item.get("id")) is int and item["id"] == evidence_id and item.get("state") == row.get("state")
                   and item.get("mode") == row.get("mode")
                   for item in scope.get("decisions", [])):
                return True
    return False


def review_arm(arm, product, case, subject, spec, registry, adapters):
    ref = arm.get("review_ref")
    assignment = integrity_for(case, subject).get("assignment")
    assigned = assignment.get("reviewers") if isinstance(assignment, dict) and assignment.get("receiptConflict") is False else None
    output = {"reviewer": product, "review_ref": ref if token(ref, REVIEW_REF) else None, "status": "missing_result",
              "assigned": True if isinstance(assigned, list) and product in assigned else None,
              "execution": None, "attribution": {}, "billing": None}
    row = get_result(case["evidence"], ref)
    if row is None:
        return output
    source = ref.split(":", 1)[0]
    actor = row.get("actor")
    claimed_product = "custom" if actor == "custom" and source in ("comment", "failure") else INTEGRITY["_reviewer"](actor)
    if claimed_product != product or source == "comment" and product != "custom":
        return {**output, "status": "reviewer_mismatch"}

    # A head-only result is visible even if nothing can attest its base or scope.
    output["attribution"]["product"] = product
    if row.get("head") != subject["head"] or any(
            row.get(key) is not None and row[key] != subject[target]
            for key, target in (("baseSha", "baseSha"), ("base", "baseRef"))):
        return {**output, "status": "different_revision"}
    synthetic = spec["population"] == "synthetic" and case.get("synthetic") is True
    expected_source = "fixture" if synthetic else "review_context_attestation"
    witness = arm.get("witness")
    if (not isinstance(witness, dict) or not witnesses_subject(witness, subject, ref)
            or witness.get("source") != expected_source or not synthetic and witness.get("synthetic", False) is not False):
        witness = {}
    submitted, started = timestamp(row.get("submitted")), timestamp(witness.get("started_at"))
    default_protocol = "opencode-cli" if product == "custom" else "github-review"
    protocol = witness.get("protocol") if witness else default_protocol
    if not token(protocol, SLUG) or (product == "custom" and protocol not in adapters
                                    or product != "custom" and protocol != "github-review"):
        return {**output, "status": "unsupported_protocol"}
    output["protocol"] = protocol
    if product == "custom":
        response = arm.get("response")
        if response is not None and (not witness or not isinstance(response, dict)
                                     or not witnesses_subject(response, subject, ref)):
            return {**output, "status": "disputed_response"}
        try:
            execution = execution_evidence(row, protocol, subject, response, (started, submitted), registry, adapters)
        except (ValueError, KeyError, TypeError):
            return {**output, "status": "disputed_route"}
        output["execution"] = execution
        output["attribution"].update(execution_attribution(execution, protocol))

    billing = arm.get("billing")
    if started is not None and isinstance(billing, dict) and witnesses_subject(billing, subject, ref):
        at = timestamp(billing.get("observed_at"))
        if (started is not None and submitted is not None and at is not None and started <= at <= submitted
                and billing.get("coverage") in REG["COVERAGE_MODES"]
                and (billing.get("quota_class") is None or token(billing.get("quota_class"), SLUG))):
            output["billing"] = {key: billing.get(key) for key in ("coverage", "quota_class", "observed_at", "ref")}

    if source == "failure":
        category = row.get("failure_category", row.get("kind"))
        output["failure_category"] = category if token(category) else None
        return {**output, "status": "failed"}
    if isinstance(output["execution"], dict) and output["execution"]["successful"] is None:
        attempts = output["execution"]["attempts"]
        status = "unavailable" if all(item["outcome"] == "skipped" for item in attempts) else "failed"
        if any(item["execution"] == "unknown" for item in attempts):
            status = "uncertain_execution"
        return {**output, "status": status}
    if not witness:
        return {**output, "status": "unverified_scope"}
    if submitted is None or started is None or started > submitted:
        return {**output, "status": "unverified_timing"}
    if not synthetic and not reconciled_result(case, subject, product, source, row):
        return {**output, "status": "unreconciled_result"}
    output.update(started_at=witness["started_at"], submitted_at=row["submitted"],
                  latency_seconds=(submitted - started).total_seconds(), evidence_digest=witness["ref"])
    states = ("approved", "needs-changes") if source == "comment" else ("APPROVED", "CHANGES_REQUESTED", "COMMENTED")
    if (row.get("state") not in states
            or row.get("kind") == "trust-boundary"
            or witness.get("coverage") != "complete" or row.get("coverage") not in (None, "COMPLETE")
            or output["execution"] is None and product == "custom" and row.get("provenance") != "absent"):
        return {**output, "status": "incomplete_result"}
    if any(witness.get(key) != spec[key] for key in ("policy_cohort", "risk_tier", "scope_bucket", "trigger")):
        return {**output, "status": "different_treatment"}
    if product == "custom":
        advisory = row.get("advisory")
        trigger = CUSTOM_TRIGGER.get(row.get("trigger"))
        if (row.get("benchmark") is not (spec["trigger"] == "benchmark") or type(advisory) is not bool
                or spec["trigger"] == "benchmark" and not advisory
                or advisory and spec["trigger"] not in ("benchmark", "automatic", "qualification")
                or trigger != spec["trigger"] and not (spec["trigger"] == "qualification" and row.get("trigger") is None)):
            return {**output, "status": "different_treatment"}
    mode = witness.get("mode")
    if mode not in ("full", "delta", "base-sync") or product == "custom" and row.get("mode") != mode:
        return {**output, "status": "different_mode"}
    if spec["phase"] == "blind":
        if (witness.get("peer_findings_visible") is True or witness.get("peer_fixes_visible") is True
                or mode != "full" or product == "custom" and (type(row.get("round")) is not int or row["round"] != 1)):
            return {**output, "status": "compromised_pair"}
        if witness.get("peer_findings_visible") is not False or witness.get("peer_fixes_visible") is not False:
            return {**output, "status": "unknown_exposure"}
    implementation = witness.get("implementation_revision")
    return {**output, "status": "completed", "mode": mode,
            "implementation_revision": implementation if token(implementation, SHA) else None}


def intervention_regime(history, subject, spec, arms):
    if history is None:
        return None, False
    spans = [(timestamp(arm["started_at"]), timestamp(arm["submitted_at"])) for arm in arms]
    start, end = min(low for low, _ in spans), max(high for _, high in spans)
    repo = subject["repo"].lower()
    if spec["population"] == "prospective" and not any(
            timestamp(span["start_utc"]) <= start <= end < timestamp(span["end_utc"])
            for span in history.get("policy_coverage", {}).get(repo, [])):
        return None, True

    def affected(repos):
        return any(item.lower() in (repo, "*") for item in repos)

    reviewers = set(spec["reviewers"])
    history_code = evidence_module("intervention-history.py")
    relevant = []
    for change in history["interventions"]:
        scoped = {reviewer_product(name.removeprefix("reviewer:")) for name in change["affected_cohorts"]
                  if name.startswith("reviewer:")}
        categories = change["change_categories"]
        pin_changed = False
        if "workflow_pin" in categories:
            if change["source"] == "policy_snapshot":
                pins = history_code["reviewer_pins"]
                pin_changed = pins(change["before"].get("workflow_pins", {})) != pins(change["after"].get("workflow_pins", {}))
            else:
                pin_changed = history_code["is_reviewer_workflow"](change.get("workflow"))
        if (change["splits_window"] and affected(change["affected_repositories"])
                and (not scoped or scoped & reviewers)
                and (MATERIAL_CHANGES.intersection(categories) or pin_changed)):
            relevant.append(change)
    def applies(gap):
        if not affected(gap["affected_repositories"]) or gap.get("pr_number") not in (None, subject["number"]):
            return False
        low, high = timestamp(gap["start_utc"]), timestamp(gap["end_utc"])
        def overlaps(s, e):
            return s <= low <= e if low == high else low <= e and high > s

        if gap.get("reviewer") in (None, "unknown"):
            return overlaps(start, end)
        product = reviewer_product(gap["reviewer"])
        return any(product == arm["reviewer"] and overlaps(*span) for arm, span in zip(arms, spans))

    uncertain = any(applies(gap) for gap in history["uncertain_intervals"])
    intervened = any(start < timestamp(change["timestamp_utc"]) <= end for change in relevant)
    prior = sorted(change["intervention_id"] for change in relevant if timestamp(change["timestamp_utc"]) <= start)
    return digest(prior), uncertain or intervened


def treatment_key(arm, level):
    execution = arm["execution"] or {}
    resolved = execution.get("resolved") or {}
    # Split even coarser cohorts when the underlying treatment change is known.
    identity = {"protocol": arm["protocol"], "product": arm["reviewer"],
                "revision": arm["implementation_revision"], "mode": arm["mode"],
                "billing": (arm["billing"] or {}).get("coverage"), "level": arm["attribution"][level]}
    served = {key: resolved.get(key) for key in ("model", "version", "effort", "vendor")}
    if level == "routing_policy":
        identity["requested_resolution"] = served if resolved and execution["successful"] == execution["requested"] else None
    else:
        identity.update(route=execution.get("successful"), fallback=execution.get("fallback"), served=served)
    return identity


def cost_reference(record, subject):
    if record is None:
        return None
    cost = evidence_module("delivery-cost.py")
    if (not isinstance(record, dict) or record.get("record_kind") != "delivery_cost"
            or type(record.get("schema_version")) is not int or record["schema_version"] != 1
            or record.get("privacy_mode") != "public_safe" or record.get("record_digest") != cost["record_digest"](record)
            or (record.get("repository") or {}).get("repo") != subject["repo"]
            or (record.get("pr") or {}).get("number") != subject["number"]
            or (record.get("pr") or {}).get("head_sha") != subject["head"]):
        return None
    # Whole-delivery retries can include CI and local attempts. Never allocate
    # those totals to an arm or calculate an implied per-review price.
    return {"record_digest": record["record_digest"], "categories": ["hosted_review", "retries"]}


def link_measurements(evidence, arms, spec):
    """Keep 3.1 PR histories distinct from 3.2 per-result evidence."""
    if "findingCoverage" in evidence:
        findings = evidence_module("review-findings.py")["analyze"]([deepcopy(evidence)])
        for arm in arms:
            rows = [row for row in findings["finding_coverage"] if row["finding_id"] == arm["review_ref"]
                    and row["head"] == evidence["head"]]
            if len(rows) == 1:
                row = rows[0]
                arm["finding_measurement"] = {"status": row["status"], "observations": (
                    row["finding_count"] if row["status"] == "present" or
                    row["status"] == "inline_only" and row["finding_count"] > 0 else None)}
    if spec["phase"] == "convergence" and spec["level"] == spec.get("control_level", "product") == "product":
        exchange = evidence_module("review-exchanges.py")["analyze"]([deepcopy(evidence)])
        for arm in arms:
            actor = get_result(evidence, arm["review_ref"])["actor"]
            rows = [row for row in exchange["pairs"] if row["reviewer"] == actor]
            if len(rows) == 1:
                arm["product_exchange_history"] = {field: rows[0][field] for field in (
                    "first_pass_clean", "eventual_clean", "correction_exchange_count", "exchange_count_status",
                    "final_coverage", "censored", "elapsed_from_first_recorded_event_to_clean_seconds")}


def evaluate_case(case, spec, registry, adapters, history, protocol, baseline):
    evidence = case["evidence"]
    subject = {key: evidence.get(key) for key in ("repo", "number", "head", "baseRef", "baseSha")}
    subject["scope_digest"] = case.get("scope_digest")
    OP["_require_repo_slug"](subject["repo"], "comparison repository")
    if (type(subject["number"]) is not int or subject["number"] < 1
            or not token(subject["head"], SHA) or not token(subject["baseSha"], SHA)
            or not token(subject["baseRef"]) or not token(subject["scope_digest"], DIGEST)):
        raise ValueError("Invalid comparison subject")
    report = integrity_for(case, subject)
    pair_state = pair_eligibility(report, spec["reviewers"])
    eligibility = start_eligibility(case, subject, spec, protocol, baseline, pair_state)
    arms = [review_arm(arm, product, case, subject, spec, registry, adapters)
            for arm, product in zip(case["arms"], spec["reviewers"])]
    result = {"subject": subject, "eligibility": eligibility, "arms": arms,
              "measurement_ref": {"repo": subject["repo"], "number": subject["number"],
                                  "head": subject["head"], "review_refs": [arm["review_ref"] for arm in arms]},
              "delivery_cost_ref": cost_reference(case.get("cost"), subject), "treatment": None}
    if eligibility != "eligible":
        return {**result, "status": f"{eligibility}_start"}
    observation = case.get("observation") or {}
    observation_flags = (observation.get("observation") or {}) if observation.get("record_kind") == "delivery_baseline" else observation
    if (case.get("compromised_pair", False) is not False or observation_flags.get("compromised_pair", False) is not False
            or any(arm["status"] == "compromised_pair" for arm in arms)):
        return {**result, "status": "compromised_pair"}
    if spec["population"] == "prospective" and pair_state != "eligible":
        return {**result, "status": "ineligible_pair" if pair_state == "excluded" else "unverified_assignment"}
    if any(arm["status"] != "completed" for arm in arms):
        return {**result, "status": "incomplete_pair"}
    if spec["population"] != "synthetic":
        if report["routes"].get("unexplained") != [] or report["routes"].get("assignmentMismatch") != []:
            return {**result, "status": "unreconciled_pair"}
        coverage = report.get("coverage")
        first = coverage.get("firstRound") if isinstance(coverage, dict) else None
        if spec["phase"] == "blind" and (not isinstance(first, dict) or revision(first) != revision(subject)):
            return {**result, "status": "unverified_first_round"}
    if spec["population"] == "prospective":
        eligible_at = timestamp(case["observation"]["collection_evidence"]["start"]["at"])
        window_end = timestamp(baseline["window"]["end_utc"])
        if any(not eligible_at <= timestamp(arm["started_at"]) <= timestamp(arm["submitted_at"]) < window_end for arm in arms):
            return {**result, "status": "out_of_window_pair"}
    if arms[0]["review_ref"] == arms[1]["review_ref"] or arms[0]["mode"] != arms[1]["mode"]:
        return {**result, "status": "incompatible_pair"}
    levels = (spec.get("control_level", spec["level"]), spec["level"])
    if any(level not in arm["attribution"] for arm, level in zip(arms, levels)):
        return {**result, "status": "insufficient_attribution"}
    if spec["population"] == "prospective" and (history is None
            or history.get("policy_coverage_version") != evidence_module("intervention-history.py")["POLICY_COVERAGE_VERSION"]
            or history["window"]["start_utc"] != baseline["window"]["start_utc"]
            or history["window"]["end_utc"] != baseline["window"]["end_utc"]):
        return {**result, "status": "uncertain_intervention"}
    regime, uncertain = intervention_regime(history, subject, spec, arms)
    if uncertain:
        return {**result, "status": "uncertain_intervention"}
    treatment = {"regime": regime, "arms": [treatment_key(arm, level) for arm, level in zip(arms, levels)]}
    link_measurements(evidence, arms, spec)
    return {**result, "status": "matched", "treatment": treatment, "treatment_key": digest(treatment)}


def alias_intervals(results):
    observations = {}
    for spec, pairs in results:
        for pair in pairs:
            if pair["eligibility"] == "excluded":
                continue
            for arm in pair["arms"]:
                execution = arm["execution"] or {}
                resolved = execution.get("resolved")
                if resolved is None:
                    continue
                success = execution["successful"]
                key = (spec["population"], arm["protocol"], success["provider"], success["model"])
                observations.setdefault(key, []).append(resolved)
    intervals = []
    for key, rows in sorted(observations.items()):
        ordered = sorted(rows, key=lambda row: (timestamp(row["observed_at"]), REG["canonical"](row)))
        previous = known_version = None
        for after in ordered:
            before = None
            if previous and previous["model"] != after["model"]:
                before, known_version = previous, None
            elif known_version and after["version"] and known_version["version"] != after["version"]:
                before = known_version
            if before:
                population, protocol, provider, alias = key
                intervals.append({"population": population, "protocol": protocol, "provider": provider,
                                  "alias": alias, "last_observed": before, "next_observed": after,
                                  "change_time": None})
            previous = after
            if after["version"]:
                known_version = after
    return intervals


def analyze(registry, bundle, protocol, adapters=ADAPTERS):
    REG["validate_registry"](registry, adapters)
    protocol = OP["validate_protocol"](protocol)
    if (not fields(bundle, ("schema_version", "cohorts", "cases"), ("intervention_history", "observation_baseline"))
            or type(bundle["schema_version"]) is not int or bundle["schema_version"] != 1
            or not isinstance(bundle["cases"], list)):
        raise ValueError("Invalid v1 comparison bundle")
    cohorts = validate_cohorts(bundle["cohorts"])
    baseline = bundle.get("observation_baseline")
    if baseline is not None:
        baseline = OP["verify_baseline_manifest"](baseline, protocol)
        window = baseline.get("window")
        start, end = (timestamp(window.get(key)) for key in ("start_utc", "end_utc")) if isinstance(window, dict) else (None, None)
        if start is None or end is None or (end - start).total_seconds() != protocol["window"]["duration_days"] * 86400:
            raise ValueError("Invalid observation window")
    history = bundle.get("intervention_history")
    if history is not None:
        history = evidence_module("intervention-history.py")["verify_history_manifest"](history)
    groups = {name: [] for name in cohorts}
    seen = set()
    for case in bundle["cases"]:
        if (not fields(case, ("cohort", "evidence", "scope_digest", "arms"),
                ("synthetic", "integrity", "cost", "compromised_pair", "pilot_or_synthetic", "observation"))
                or not token(case["cohort"], SLUG) or case["cohort"] not in cohorts
                or not isinstance(case["arms"], list) or len(case["arms"]) != 2
                or any(not fields(arm, (), ("review_ref", "witness", "response", "billing")) for arm in case["arms"])
                or not isinstance(case["evidence"], dict)
                or any(key in case and type(case[key]) is not bool
                       for key in ("synthetic", "compromised_pair", "pilot_or_synthetic"))):
            raise ValueError("Malformed comparison case")
        evidence = case["evidence"]
        for key in ("evidence", "failures", "invalid", "dismissedReviews", "hostedWrappers", "unresolvedWrappers"):
            rows = evidence.get(key, [])
            if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
                raise ValueError("Malformed review-evidence rows")
        labels = evidence.get("labels", [])
        if not isinstance(labels, list) or any(not isinstance(label, str) for label in labels):
            raise ValueError("Malformed review-evidence labels")
        name = case["cohort"]
        pair = evaluate_case(case, cohorts[name], registry, adapters, history, protocol, baseline)
        subject = pair["subject"]
        key = (name, subject["repo"].lower(), subject["number"])
        if key in seen:
            raise ValueError("More than one nominated start for a PR in the same cohort")
        seen.add(key)
        groups[name].append(pair)

    thresholds = protocol["completeness_and_sample_size"]
    reports = {}
    for name, spec in cohorts.items():
        pairs = groups[name]
        eligible = [pair for pair in pairs if pair["eligibility"] == "eligible"]
        matched = [pair for pair in eligible if pair["status"] == "matched"]
        pair_rate = OP["_rate"](len(matched), len(eligible))
        operational = []
        for i in range(2):
            arms = [pair["arms"][i] for pair in eligible]
            routes = [arm["execution"] for arm in arms if arm["execution"] is not None]
            successes = [route for route in routes if route["successful"] is not None]
            operational.append({
                "eligible_slots": len(arms), "observed_assignments": sum(arm["assigned"] is True for arm in arms),
                "route_records": len(routes), "successful_routes": len(successes),
                "fallback_successes": sum(route["fallback"] is True for route in successes),
                "attempt_outcomes": dict(Counter(attempt["outcome"] for route in routes for attempt in route["attempts"])),
                "review_outcomes": dict(Counter(arm["status"] for arm in arms)),
            })
        reports[name] = {
            "definition": spec, "nominated_starts": len(pairs), "eligible_starts": len(eligible),
            "valid_matched_pairs": len(matched), "pair_rate": pair_rate,
            "pair_rate_floor_met": bool(eligible) and len(matched) / len(eligible) >= thresholds["min_same_revision_pair_rate"],
            "status": ("ineligible" if pairs and all(pair["eligibility"] == "excluded" for pair in pairs) else
                       "exploratory" if matched else "incomplete"),
            "outcomes": dict(Counter(pair["status"] for pair in pairs)),
            "operational": operational,
            "matched_by_treatment": dict(Counter(pair["treatment_key"] for pair in matched)),
            "pairs": pairs,
        }
    return {
        "schema_version": 1, "record_kind": "reviewer_comparison", "cohorts": reports,
        "alias_change_intervals": alias_intervals((cohorts[name], pairs) for name, pairs in groups.items()),
        "intervention_history_digest": history["history_digest"] if history is not None else None,
        "observation_baseline_digest": baseline["baseline_digest"] if baseline is not None else None,
        "observation_thresholds": thresholds, "controlled_comparison_ready": False,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, default=ROOT / "policy/reviewer-comparison.json")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("validate")
    qualification = commands.add_parser("qualification")
    qualification.add_argument("request", type=Path)
    report = commands.add_parser("report")
    report.add_argument("bundle", type=Path)
    args = parser.parse_args(argv)
    try:
        load = REG["read_json"]
        registry = REG["validate_registry"](load(args.registry))
        if args.command == "validate":
            result = {"schema_version": 1, "status": "valid", "routing_authorized": False}
        elif args.command == "qualification":
            result = REG["qualification"](registry, load(args.request))
        else:
            result = analyze(registry, load(args.bundle), load(ROOT / "policy/observation-protocol.json"))
        serialized = json.dumps(result, sort_keys=True, indent=2, allow_nan=False)
        if OP["_has_privacy_leak"](serialized):
            raise ValueError("Unsafe output")
    except (ValueError, OSError, OverflowError, TypeError, KeyError, AttributeError, RecursionError):
        print("Invalid or unsafe reviewer comparison input.", file=sys.stderr)
        return 2
    print(serialized)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
