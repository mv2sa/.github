import copy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/review-comparison.py"
COMPARE = runpy.run_path(str(SCRIPT))
REG = COMPARE["REG"]
REVIEW = REG["INTEGRITY"]["REV"]
REGISTRY = REG["read_json"](ROOT / "policy/reviewer-comparison.json")
PROTOCOL = REG["read_json"](ROOT / "policy/observation-protocol.json")
HEAD, BASE, SCOPE, RECEIPT = "1" * 40, "2" * 40, "3" * 64, "4" * 64
REVISION = {"headSha": HEAD, "baseSha": BASE, "baseRef": "main"}
AZURE = {"provider": "azure", "model": "gpt-6.2-sol", "effort": "xhigh"}
OPENAI = {"provider": "openai", "model": "gpt-6.3-astra", "effort": "medium"}


def utc(day, minute=0):
    return f"2027-01-{day:02}T00:{minute:02}:00Z"


def attempt(route, outcome="succeeded", reason=None, http=None):
    return dict(route, outcome=outcome, failure_category=reason, http_status=http,
                exit_code={"succeeded": 0, "failed": 1, "skipped": None}[outcome])


def report_row(identifier, day, attempts, *, trigger="benchmark", configured=None):
    successful = next((REG["route_ref"](a) for a in attempts if a["outcome"] == "succeeded"), None)
    configured = configured or [REG["route_ref"](a) for a in attempts]
    meta = dict(head=HEAD, base="main", baseSha=BASE, round=1, mode="full", coverage="COMPLETE",
                verdict="approved" if successful else "incomplete")
    if successful:
        meta["succeededModel"] = f"{successful['provider']}/{successful['model']}"
    route = REVIEW["route"](dict(head_sha=HEAD, base_ref="main", base_sha=BASE,
                                  configured=configured, attempts=attempts, succeeded=successful), meta)
    return dict(meta, id=identifier, source="comment", actor="custom", state=meta["verdict"],
                submitted=utc(day, 4), benchmark=trigger == "benchmark", advisory=trigger == "benchmark",
                trigger=trigger, provenance="present", route=route)


def bound(ref, number):
    return dict(repo="mv2sa/example", number=number, review_ref=ref,
                head=HEAD, baseSha=BASE, baseRef="main", scope_digest=SCOPE, ref=RECEIPT)


def witness(ref, number, day, protocol):
    return dict(bound(ref, number), source="fixture", coverage="complete", started_at=utc(day),
                implementation_revision="a" * 40, protocol=protocol, mode="full", trigger="benchmark",
                policy_cohort="frozen", risk_tier="low", scope_bucket="small",
                peer_findings_visible=False, peer_fixes_visible=False)


def case(number=1, day=1, attempts=None):
    review_rows = [dict(source="review", id=1, actor="copilot-pull-request-reviewer[bot]",
                        head=HEAD, submitted=utc(day, 3), state="COMMENTED"),
                   report_row(2, day, attempts or [attempt(AZURE)])]
    evidence = dict(repo="mv2sa/example", number=number, head=HEAD, baseRef="main", baseSha=BASE,
                    evidence=review_rows, failures=[], invalid=[])
    return dict(cohort="baseline", synthetic=True, scope_digest=SCOPE, evidence=evidence, arms=[
        dict(review_ref="review:1", witness=witness("review:1", number, day, "github-review")),
        dict(review_ref="comment:2", witness=witness("comment:2", number, day, "opencode-cli")),
    ])


def bundle(*cases, level="product", reviewers=("copilot", "custom")):
    return {"schema_version": 1, "cases": list(cases), "cohorts": {"baseline": dict(
        population="synthetic", phase="blind", trigger="benchmark", level=level,
        policy_cohort="frozen", risk_tier="low", scope_bucket="small", reviewers=list(reviewers),
    )}}


def analyze(cases, registry=REGISTRY, adapters=REG["ADAPTERS"]):
    return COMPARE["analyze"](registry, cases, PROTOCOL, adapters)


def response_fixture_adapter(route, revision, response):
    """Fixture-only example of adding a different recorded response protocol."""
    execution = REG["opencode_execution"](route, revision, None)
    if response is None:
        return execution
    body = response["body"]
    phases = body["failure_phases"]
    failures = [a for a in execution["attempts"] if a["outcome"] == "failed"]
    if len(phases) != len(failures) or any(p not in ("rejected", "started", "unknown") for p in phases):
        raise ValueError("Unreconciled fixture failure phases")
    for attempt_row, phase in zip(failures, phases):
        attempt_row["execution"] = phase
    model = body["served_model"]
    if model is not None:
        execution["resolved"] = dict(request=body["request_echo"], model=model, version=body["snapshot"],
                                     vendor=body["vendor"], effort=body["effort"],
                                     observed_at=body["observed_at"], ref=response["ref"])
    return execution


def fixture_response(ref, number, day, request, version, effort, *, model="fixture-family", phases=()):
    return dict(bound(ref, number), body=dict(request_echo=request, served_model=model, snapshot=version,
                vendor="fixture-vendor", effort=effort, observed_at=utc(day, 2), failure_phases=list(phases)))


class RegistryTests(unittest.TestCase):
    def test_registry_only_model_version_effort_and_compatible_provider(self):
        registry = copy.deepcopy(REGISTRY)
        registry["providers"]["azure"]["models"]["example-2027-01-01"] = {
            "efforts": ["medium", "high"],
            "capability": {"kind": "configured", "source": "offline-fixture", "observed_at": utc(1)},
            "pricing": {"source": "public-rate-card", "version": "v1", "effective_at": utc(1)},
        }
        registry["providers"]["fixture-compatible"] = {"protocol": "opencode-cli", "models": {
            "fixture-model": {"efforts": [None]}}}
        REG["validate_registry"](registry)
        for provider, model, effort, expected in [
            ("azure", "example-2027-01-01", "medium", "inactive"),
            ("azure", "example-2027-01-01", "high", "inactive"),
            ("azure", "example-2027-01-01", "xhigh", "unsupported_effort"),
            ("fixture-compatible", "fixture-model", None, "inactive"),
        ]:
            with self.subTest(provider=provider, effort=effort):
                route = dict(provider=provider, model=model, effort=effort)
                self.assertEqual(REG["registration"](registry, route, "opencode-cli"), expected)
                result = analyze(bundle(case(attempts=[attempt(route)])), registry)["cohorts"]["baseline"]
                self.assertEqual(result["valid_matched_pairs"], 1)
                self.assertIsNone(result["pairs"][0]["arms"][1]["execution"]["resolved"])

    def test_unsupported_conflicting_and_duplicate_registry(self):
        for override in ({"efforts": ["medium", "medium"]}, {"efforts": ["ultra"]}, {"state": "active"},
                         {"alias": 1}, {"pricing": {"amount": 0}},
                         {"capability": {"kind": "observed", "source": "fixture"}}):
            registry = copy.deepcopy(REGISTRY)
            registry["providers"]["azure"]["models"]["fixture-model"] = {"efforts": ["medium"], **override}
            with self.subTest(override=override), self.assertRaises(ValueError):
                REG["validate_registry"](registry)
        registry = copy.deepcopy(REGISTRY)
        registry["providers"]["azure"]["protocol"] = "unknown-protocol"
        with self.assertRaises(ValueError):
            REG["validate_registry"](registry)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "registry.json"
            path.write_text('{"schema_version":1,"providers":{"azure":{},"azure":{}}}', encoding="utf-8")
            run = subprocess.run([sys.executable, "-B", str(SCRIPT), "--registry", str(path), "validate"],
                                 text=True, capture_output=True)
            self.assertEqual(run.returncode, 2)
            self.assertEqual(run.stdout, "")

    def test_synthetic_qualification_promotion_and_rollback(self):
        registry = copy.deepcopy(REGISTRY)
        route = {"provider": "azure", "model": "offline-candidate", "effort": "high"}
        registry["providers"]["azure"]["models"]["offline-candidate"] = {"efforts": ["high"]}
        request = dict(protocol="opencode-cli", route=route)
        route_digest = REG["digest"](request)
        qualify = lambda: REG["qualification"](registry, request)
        self.assertEqual(qualify()["stage"], "inactive")
        evidence = report_row(2, 1, [attempt(route)])["route"]
        rehearsal = dict(synthetic=True, route_digest=route_digest, offline_fixture=dict(revision=REVISION, route=evidence))
        request["rehearsal"] = rehearsal
        self.assertEqual(qualify()["stage"], "offline_compatible_in_rehearsal")
        rehearsal["offline_fixture"]["route"] = dict(evidence, configured=[AZURE, route])
        self.assertEqual(qualify()["stage"], "inactive")
        rehearsal["offline_fixture"]["route"] = evidence
        subject = dict(repo="mv2sa/example", number=5, head=HEAD, base=BASE, base_ref="main", sender="fixture-sender")
        rehearsal["canary_authorization"] = dict(ref=RECEIPT, subject=subject, checks=dict(
            repo_eligible=True, reviewer_limit=True, restricted_route=True, spending_cap=True, human_gate=True))
        self.assertEqual(qualify()["stage"], "canary_eligible_in_rehearsal")
        canary = dict(authorization_ref=RECEIPT, ref="5" * 64, route_digest=route_digest, subject=dict(subject),
                      assessment="completed", scope_verified=True, billing_verified=True,
                      unassigned_silent=True, later_push_silent=True)
        rehearsal["canary_result"] = canary
        for override in ({"later_push_silent": False}, {"billing_verified": 1}, {"assessment": "failed"},
                         {"subject": dict(subject, head="f" * 40)}):
            with self.subTest(override=override):
                rehearsal["canary_result"] = dict(canary, **override)
                self.assertEqual(qualify()["stage"], "canary_unverified_in_rehearsal")
        rehearsal["canary_result"] = canary
        self.assertEqual(qualify()["stage"], "canary_verified_in_rehearsal")
        rehearsal["promotion_authorization"] = dict(canary_ref=canary["ref"], ref="6" * 64,
                                                     independent_review=True, human_approval=False)
        self.assertEqual(qualify()["stage"], "canary_verified_in_rehearsal")
        rehearsal["promotion_authorization"]["human_approval"] = True
        self.assertEqual(qualify(), {"stage": "promotion_eligible_in_rehearsal", "registration": "inactive",
                                     "routing_authorized": False})
        rehearsal["synthetic"] = False
        self.assertEqual(qualify()["stage"], "inactive")
        registry["providers"]["azure"]["models"]["offline-candidate"]["state"] = "retired"
        self.assertEqual(qualify()["stage"], "retired")
        historical = analyze(bundle(case(attempts=[attempt(route)])), registry)["cohorts"]["baseline"]
        self.assertEqual(historical["pairs"][0]["arms"][1]["execution"]["attempts"][0]["registration"], "retired")
        self.assertEqual(evidence["succeeded"]["model"], "offline-candidate")


class ComparisonTests(unittest.TestCase):
    def test_product_control_and_opaque_comparison_levels(self):
        for level, pairs in (("product", 1), ("provider", 0), ("model", 0), ("exact_version", 0),
                             ("reasoning_effort", 0)):
            with self.subTest(level=level):
                report = analyze(bundle(case(), level=level))
                cohort = report["cohorts"]["baseline"]
                self.assertEqual((cohort["eligible_starts"], cohort["valid_matched_pairs"]), (1, pairs))
                native, custom = cohort["pairs"][0]["arms"]
                self.assertEqual(native["attribution"], {"product": "copilot"})
                self.assertEqual(custom["execution"]["successful"], AZURE)
                self.assertEqual(custom["attribution"]["provider"], ["opencode-cli", "azure"])
                self.assertIsNone(custom["execution"]["resolved"])
                self.assertFalse(report["controlled_comparison_ready"])

    def test_opaque_product_control_does_not_establish_model_of_control(self):
        sample = bundle(case(), level="provider")
        sample["cohorts"]["baseline"]["control_level"] = "product"
        pair = analyze(sample)["cohorts"]["baseline"]["pairs"][0]
        self.assertEqual(pair["status"], "matched")
        self.assertEqual(pair["treatment"]["arms"][0]["level"], "copilot")
        self.assertEqual(pair["treatment"]["arms"][1]["level"], ["opencode-cli", "azure"])

    def test_scope_modes_and_exposure_have_independent_controls(self):
        variants = [
            ("head", "f" * 40, "different_revision", "incomplete_pair"),
            ("base", "release", "different_revision", "incomplete_pair"),
            ("baseSha", "f" * 40, "different_revision", "incomplete_pair"),
            ("number", True, "unverified_scope", "incomplete_pair"),
            ("scope_digest", "f" * 64, "unverified_scope", "incomplete_pair"),
            ("coverage", "partial", "incomplete_result", "incomplete_pair"),
            ("risk_tier", "high", "different_treatment", "incomplete_pair"),
            ("mode", "delta", "different_mode", "incomplete_pair"),
            ("peer_findings_visible", True, "compromised_pair", "compromised_pair"),
            ("peer_fixes_visible", True, "compromised_pair", "compromised_pair"),
            ("peer_fixes_visible", 0, "unknown_exposure", "incomplete_pair"),
            ("review_ref", "comment:404", "missing_result", "incomplete_pair"),
            ("protocol", "unregistered", "unsupported_protocol", "incomplete_pair"),
        ]
        cases = [case()]
        for number, (key, value, _, _) in enumerate(variants, 2):
            row = case(number)
            target = (row["evidence"]["evidence"][1] if key in ("head", "base", "baseSha") else
                      row["arms"][1] if key == "review_ref" else row["arms"][1]["witness"])
            target[key] = value
            cases.append(row)
        cohort = analyze(bundle(*cases))["cohorts"]["baseline"]
        self.assertEqual(cohort["eligible_starts"], len(variants) + 1)
        self.assertEqual(cohort["valid_matched_pairs"], 1)
        for (_, _, arm_status, pair_status), result in zip(variants, cohort["pairs"][1:]):
            self.assertEqual((result["arms"][1]["status"], result["status"]), (arm_status, pair_status))

    def test_ordered_fallbacks_and_unknown_final_route(self):
        same_provider = dict(AZURE, model="gpt-6.3-astra", effort="medium")
        rows = case(attempts=[attempt(AZURE, "failed", "quota", 402),
                              attempt(same_provider, "skipped", "missing-credentials"), attempt(OPENAI)])
        execution = analyze(bundle(rows))["cohorts"]["baseline"]["pairs"][0]["arms"][1]["execution"]
        self.assertEqual(execution["requested"], AZURE)
        self.assertEqual(execution["successful"], OPENAI)
        self.assertTrue(execution["fallback"])
        self.assertEqual([(a["provider"], a["execution"], a["failure_category"]) for a in execution["attempts"]],
                         [("azure", "unknown", "quota"), ("azure", "not_started", "missing-credentials"),
                          ("openai", "completed", None)])
        for requested, status, final in [
            ([attempt(AZURE, "skipped", "missing-credentials")], "unavailable", None),
            ([attempt(AZURE, "failed", "rate-limit", 429)], "uncertain_execution", None),
            ([attempt(AZURE, "failed", "http-429", 429), attempt(same_provider)], "completed", same_provider),
        ]:
            with self.subTest(status=status):
                arm = analyze(bundle(case(attempts=requested)))["cohorts"]["baseline"]["pairs"][0]["arms"][1]
                self.assertEqual((arm["status"], arm["execution"]["successful"]), (status, final))
        unknown = case(attempts=[attempt(AZURE, "failed", "invalid_output")])
        attempt_row = analyze(bundle(unknown))["cohorts"]["baseline"]["pairs"][0]["arms"][1]["execution"]["attempts"][0]
        self.assertEqual(attempt_row["failure_category"], "invalid_output")
        rows["arms"][1].pop("witness")
        arm = analyze(bundle(rows))["cohorts"]["baseline"]["pairs"][0]["arms"][1]
        self.assertEqual(arm["status"], "unverified_scope")
        self.assertEqual(arm["execution"]["successful"], OPENAI)

    def test_native_failure_retains_existing_kind_without_scope_credit(self):
        c = case()
        native = c["evidence"]["evidence"].pop(0)
        c["evidence"]["failures"] = [dict(native, kind="unable_to_review")]
        c["arms"][0] = {"review_ref": "failure:1"}
        pair = analyze(bundle(c))["cohorts"]["baseline"]["pairs"][0]
        self.assertEqual(pair["status"], "incomplete_pair")
        self.assertEqual(pair["arms"][0]["failure_category"], "unable_to_review")

    def test_disputed_or_duplicate_route_cannot_upgrade_attribution(self):
        for key, value in (("status", "conflict"), ("fallback", True), ("succeeded", OPENAI),
                           ("revisionBinding", {**REVISION, "baseSha": "f" * 40}), ("attempts", [])):
            with self.subTest(key=key):
                c = case()
                c["evidence"]["evidence"][1]["route"][key] = value
                arm = analyze(bundle(c))["cohorts"]["baseline"]["pairs"][0]["arms"][1]
                self.assertEqual((arm["status"], arm["attribution"]), ("disputed_route", {"product": "custom"}))
        c = case()
        c["evidence"]["evidence"].append(copy.deepcopy(c["evidence"]["evidence"][1]))
        self.assertEqual(analyze(bundle(c))["cohorts"]["baseline"]["valid_matched_pairs"], 1)
        c["evidence"]["evidence"][-1]["coverage"] = "INCOMPLETE"
        self.assertEqual(analyze(bundle(c))["cohorts"]["baseline"]["valid_matched_pairs"], 0)
        for configured, attempts, expected in (
            ([AZURE, OPENAI], [attempt(AZURE)], "completed"),
            ([AZURE, OPENAI], [attempt(OPENAI)], "disputed_route"),
            ([AZURE, OPENAI], [attempt(OPENAI, "failed", "quota"), attempt(AZURE)], "disputed_route"),
            ([AZURE, OPENAI], [attempt(AZURE, "skipped", "missing-credentials"), attempt(OPENAI)], "completed"),
        ):
            c = case()
            c["evidence"]["evidence"][1] = report_row(2, 1, attempts, configured=configured)
            with self.subTest(attempts=attempts):
                arm = analyze(bundle(c))["cohorts"]["baseline"]["pairs"][0]["arms"][1]
                self.assertEqual(arm["status"], expected)

    def test_fixture_protocol_alias_change_and_cohort_registration(self):
        adapters = {**REG["ADAPTERS"], "fixture-response": response_fixture_adapter}
        registry = copy.deepcopy(REGISTRY)
        registry["providers"]["fixture-host"] = {"protocol": "fixture-response", "models": {
            "fixture-latest": {"efforts": ["medium"], "alias": True}}}
        alias = {"provider": "fixture-host", "model": "fixture-latest", "effort": "medium"}
        cases = []
        for number, version in enumerate(("r1", None, "r2"), 1):
            c = case(number, number)
            c["evidence"]["evidence"] = [report_row(1, number, [attempt(alias)]), report_row(2, number, [attempt(alias)])]
            for position, ref in enumerate(("comment:1", "comment:2")):
                effort = ("medium", "high")[position]
                c["arms"][position] = dict(review_ref=ref, witness=witness(ref, number, number, "fixture-response"),
                                           response=fixture_response(ref, number, number, alias, version, effort))
            cases.append(c)
        sample = bundle(*cases, level="reasoning_effort", reviewers=("custom", "custom"))
        sample["cohorts"]["model-review"] = {**sample["cohorts"]["baseline"], "level": "model"}
        sample["cases"].append(dict(cases[0], cohort="model-review"))
        report = analyze(sample, registry, adapters)
        cohort = report["cohorts"]["baseline"]
        self.assertEqual((cohort["eligible_starts"], cohort["valid_matched_pairs"]), (3, 2))
        self.assertEqual(cohort["pairs"][1]["status"], "insufficient_attribution")
        self.assertIsNone(cohort["pairs"][1]["arms"][1]["execution"]["resolved"]["version"])
        self.assertEqual(len(cohort["matched_by_treatment"]), 2)
        self.assertEqual(report["cohorts"]["model-review"]["valid_matched_pairs"], 1)
        self.assertEqual(cohort["pairs"][0]["arms"][1]["attribution"]["reasoning_effort"],
                         ["fixture-response", "fixture-host", "fixture-family", "r1", "high"])
        intervals = report["alias_change_intervals"]
        self.assertEqual(len(intervals), 1)
        self.assertEqual((intervals[0]["last_observed"]["observed_at"], intervals[0]["next_observed"]["observed_at"],
                          intervals[0]["change_time"]), (utc(1, 2), utc(3, 2), None))
        sample["cohorts"]["baseline"]["level"] = "routing_policy"
        routing = analyze(sample, registry, adapters)["cohorts"]["baseline"]
        self.assertEqual(len(routing["matched_by_treatment"]), 3)
        vendor = copy.deepcopy(cases[0])
        vendor["arms"][1]["response"]["body"]["vendor"] = "another-vendor"
        vendor_pair = analyze(bundle(vendor, level="model", reviewers=("custom", "custom")), registry, adapters)
        self.assertNotEqual(vendor_pair["cohorts"]["baseline"]["pairs"][0]["treatment_key"],
                            report["cohorts"]["model-review"]["pairs"][0]["treatment_key"])
        cases[0]["arms"][1]["response"]["body"]["request_echo"] = AZURE
        arm = analyze(sample, registry, adapters)["cohorts"]["baseline"]["pairs"][0]["arms"][1]
        self.assertEqual((arm["status"], arm["attribution"]), ("disputed_route", {"product": "custom"}))

    def test_failure_phases_are_adapter_evidence_and_never_inferred_from_http(self):
        adapters = {**REG["ADAPTERS"], "fixture-response": response_fixture_adapter}
        c = case(attempts=[attempt(AZURE, "failed", "auth", 403), attempt(OPENAI, "failed", "provider-internal", 500)])
        c["arms"][1]["witness"]["protocol"] = "fixture-response"
        c["arms"][1]["response"] = fixture_response("comment:2", 1, 1, OPENAI, None, None,
                                                     model=None, phases=("rejected", "started"))
        arm = analyze(bundle(c), adapters=adapters)["cohorts"]["baseline"]["pairs"][0]["arms"][1]
        self.assertEqual(arm["status"], "failed")
        self.assertEqual([a["execution"] for a in arm["execution"]["attempts"]], ["rejected", "started"])
        self.assertNotIn("provider", arm["attribution"])

    def test_plan_coverage_separates_cohorts_and_does_not_establish_spend(self):
        cases = [case(i) for i in range(1, 5)]
        for c, plan in zip(cases, ("free_tier", "trial", "subscription")):
            c["arms"][1]["billing"] = dict(bound("comment:2", c["evidence"]["number"]),
                                           coverage=plan, quota_class="included", observed_at=utc(1, 2))
        cohort = analyze(bundle(*cases))["cohorts"]["baseline"]
        self.assertEqual(len(cohort["matched_by_treatment"]), 4)
        self.assertTrue(all(pair["delivery_cost_ref"] is None for pair in cohort["pairs"]))
        self.assertIsNone(cohort["pairs"][-1]["arms"][1]["billing"])

    def test_cost_reference_and_versioned_product_measurements(self):
        c = case(attempts=[attempt(AZURE, "failed", "quota", 402), attempt(OPENAI)])
        evidence, row = c["evidence"], c["evidence"]["evidence"][1]
        row.update(trigger="manual", benchmark=False, advisory=False)
        for arm in c["arms"]:
            arm["witness"]["trigger"] = "manual"
        evidence.update(state="open", merged=False, findings=[], findingCoverage=[dict(
            finding_id="comment:2", reviewer="custom", head=HEAD, submitted=row["submitted"], round=1,
            mode="full", status="present", finding_count=0, invalid_count=0, verdict="approved",
        )])
        cost = runpy.run_path(str(ROOT / "scripts/delivery-cost.py"))
        baseline = dict(schema_version=1, record_kind="delivery_baseline", repository={"repo": evidence["repo"], "private": False},
                        pr={"number": 1, "head_sha": HEAD, "state": "open"}, review_evidence={"entries": [
                            dict(row, provenance_status="present", succeeded_model="openai/gpt-6.3-astra#medium",
                                 failed_attempts=1),
                        ]})
        public = cost["to_public_safe"](cost["build_cost_record"](baseline, review_evidence=evidence))
        self.assertEqual(public["categories"]["retries"]["counts"]["hosted_failed_attempts"], 1)
        self.assertIsNone(public["categories"]["hosted_review"]["actual_incremental_spend"]["usd"])
        c["cost"] = public
        sample = bundle(c)
        sample["cohorts"]["baseline"].update(phase="convergence", trigger="manual")
        pair = analyze(sample)["cohorts"]["baseline"]["pairs"][0]
        self.assertEqual(pair["status"], "matched")
        self.assertEqual(pair["delivery_cost_ref"], {"record_digest": public["record_digest"],
                                                       "categories": ["hosted_review", "retries"]})
        arm = pair["arms"][1]
        self.assertEqual(arm["finding_measurement"], {"status": "present", "observations": 0})
        # The failed route precedes the clean review and survives in both pipelines.
        self.assertEqual(arm["product_exchange_history"]["correction_exchange_count"], 0)
        self.assertTrue(arm["product_exchange_history"]["eventual_clean"])
        public["pr"]["head_sha"] = "f" * 40
        public["record_digest"] = cost["record_digest"](public)
        self.assertIsNone(analyze(sample)["cohorts"]["baseline"]["pairs"][0]["delivery_cost_ref"])

    def test_material_intervention_splits_matching_without_relabeling_history(self):
        history = runpy.run_path(str(ROOT / "scripts/intervention-history.py"))
        revision = dict(workflow="pr-review.yml", affected_repositories=["mv2sa/example"],
                        affected_cohorts=["policy:infrastructure"])
        unrelated = dict(revision, affected_repositories=["mv2sa/unrelated"])
        validate = dict(revision, workflow="validate.yml")
        sample = bundle(case(1, 1), case(2, 2), case(3, 3), case(4, 4))
        sample["intervention_history"] = history["build_intervention_history"](workflow_revisions=[
            dict(revision, timestamp_utc=utc(1), prompt_digest="before", commit_sha="a" * 40),
            dict(revision, timestamp_utc=utc(2, 2), prompt_digest="after", commit_sha="a" * 40),
            dict(revision, timestamp_utc=utc(3, 2), prompt_digest="after", commit_sha="f" * 40),
            dict(validate, timestamp_utc=utc(1), commit_sha="a" * 40),
            dict(validate, timestamp_utc=utc(4, 2), commit_sha="b" * 40),
            dict(unrelated, timestamp_utc=utc(1), prompt_digest="before"),
            dict(unrelated, timestamp_utc=utc(4, 2), prompt_digest="unrelated"),
        ])
        result = analyze(sample)["cohorts"]["baseline"]
        self.assertEqual([p["status"] for p in result["pairs"]],
                         ["matched", "uncertain_intervention", "uncertain_intervention", "matched"])
        self.assertEqual(len(result["matched_by_treatment"]), 2)

    def test_caller_input_change_splits_regime_without_pin_change(self):
        history = COMPARE["evidence_module"]("intervention-history.py")["build_intervention_history"]
        caller = dict(target_workflow="pr-review.yml", ref="a" * 40)
        snapshots = [dict(timestamp_utc=at, repositories={"mv2sa/example": {
            "copilot": False, "workflows": {"reusable_callers": [dict(caller, caller_interface={
                "with": {"opencode-version": {"kind": "literal", "value": version}},
            })]},
        }}) for at, version in ((utc(1), "v1"), (utc(2, 2), "v2"))]
        sample = bundle(case(1, 1), case(2, 2), case(3, 3))
        sample["intervention_history"] = history(policy_snapshots=snapshots)
        cohort = analyze(sample)["cohorts"]["baseline"]
        self.assertEqual([pair["status"] for pair in cohort["pairs"]], ["matched", "uncertain_intervention", "matched"])
        self.assertEqual(len(cohort["matched_by_treatment"]), 2)

    def test_platform_uncertainty_uses_pr_and_reviewer_scopes(self):
        history = COMPARE["evidence_module"]("intervention-history.py")["build_intervention_history"]
        sample = bundle(case())
        base = dict(repo="mv2sa/example", timestamp_utc=utc(1, 2), outcome="failed")
        for number, reviewer, expected in (
            (99, "copilot-pull-request-reviewer[bot]", "matched"),
            (1, "heydeer[bot]", "matched"),
            (1, "copilot-pull-request-reviewer[bot]", "uncertain_intervention"),
            (None, "unknown", "uncertain_intervention"),
        ):
            sample["intervention_history"] = history(platform_evidence=[dict(base, reviewer=reviewer, pr_number=number)])
            with self.subTest(number=number, reviewer=reviewer):
                self.assertEqual(analyze(sample)["cohorts"]["baseline"]["pairs"][0]["status"], expected)

    def test_synthetic_and_retired_reviewer_cannot_enter_prospective_cohort(self):
        sample = bundle(case())
        sample["cohorts"]["baseline"]["population"] = "prospective"
        self.assertEqual(analyze(sample)["cohorts"]["baseline"]["eligible_starts"], 0)
        sample["cohorts"]["baseline"]["reviewers"][1] = "codeant"
        with self.assertRaises(ValueError):
            analyze(sample)
        sample = bundle(case(), reviewers=("copilot", "codeant"))
        sample["cases"][0]["evidence"]["evidence"][1] = dict(source="review", id=2, actor="codeant-ai[bot]",
                                                              head=HEAD, submitted=utc(1, 3), state="APPROVED")
        sample["cases"][0]["arms"][1] = dict(review_ref="review:2", witness=witness("review:2", 1, 1, "github-review"))
        pair = analyze(sample)["cohorts"]["baseline"]["pairs"][0]
        self.assertEqual(pair["arms"][1]["attribution"], {"product": "codeant"})

    def test_prospective_start_requires_frozen_collection_and_separate_scope_witness(self):
        c = case(day=2)
        sample = bundle(c)
        sample["cohorts"]["baseline"]["population"] = "prospective"
        c.pop("synthetic")
        evidence = c["evidence"]
        evidence["repo"] = "mv2sa/.github"
        c["integrity"] = REG["INTEGRITY"]["analyze"](dict(
            repo=evidence["repo"], number=1, evidence=evidence, verifiedCommentReportIds=[2],
            firstRoundRevision=dict(head=HEAD, baseSha=BASE, baseRef="main"),
            labels=["reviewer:copilot", "reviewer:custom"],
            policy=dict(expectedReviewers=["copilot", "custom"], eligibility=dict(
                status="known", reviewers={"copilot": "eligible", "custom": "eligible"})),
        ))
        baseline = COMPARE["OP"]["build_baseline"](PROTOCOL, day_zero_utc=utc(1))
        sample["observation_baseline"] = baseline
        record = dict(record_kind="delivery_baseline", schema_version=1,
                      repository={"repo": evidence["repo"], "default_branch": "main"},
                      pr=dict(number=1, base_ref="main", state="open", draft=False, created_at=utc(2),
                              review_start_kind="opened_ready", author_type="human", changed_files=1, additions=2, deletions=0),
                      collection_evidence={"start": dict(at=utc(2), window_start=utc(1), eligibility="eligible",
                                                        protocol_digest=baseline["protocol_digest"])})
        record_digest = COMPARE["evidence_module"]("delivery-baseline.py")["record_digest"]
        record["record_digest"] = record_digest(record)
        c["observation"] = record
        history_module = COMPARE["evidence_module"]("intervention-history.py")

        def history(repo, policy_by_day=None, *, earlier_snapshots=(), later_snapshots=()):
            policy_by_day = policy_by_day or {day: {"required_checks": [], "copilot": False} for day in (1, 8, 15, 22, 29)}
            snapshots = [dict(timestamp_utc=utc(day), repositories={repo: policy}) for day, policy in policy_by_day.items()]
            return history_module["build_intervention_history"](
                window_start_utc=baseline["window"]["start_utc"], window_end_utc=baseline["window"]["end_utc"],
                policy_snapshots=[*earlier_snapshots, *snapshots, *later_snapshots],
                platform_evidence=[dict(repo=repo, reviewer="copilot", timestamp_utc=utc(2, 3))],
            )

        def outcome():
            return analyze(sample)["cohorts"]["baseline"]["pairs"][0]

        self.assertEqual((outcome()["eligibility"], outcome()["status"]), ("eligible", "incomplete_pair"))
        for arm in c["arms"]:
            arm["witness"].update(repo=evidence["repo"], source="review_context_attestation")
        sample["intervention_history"] = history("mv2sa/unrelated")
        self.assertEqual(outcome()["status"], "uncertain_intervention")
        sample["intervention_history"] = history(evidence["repo"], {1: {"category": "infrastructure"}, 8: {"copilot": False}})
        self.assertEqual(outcome()["status"], "uncertain_intervention")
        sample["intervention_history"] = history(evidence["repo"], {1: {"copilot": False}, 2: {"copilot": "unknown"},
                                                                  3: {"copilot": False}})
        self.assertEqual(outcome()["status"], "uncertain_intervention")
        for field in ("routing", "model", "effort", "prompt_digest", "severity_policy"):
            with self.subTest(field=field):
                sample["intervention_history"] = history(evidence["repo"], {
                    1: {"copilot": False}, 2: {"copilot": False, field: "unknown"}, 3: {"copilot": False},
                })
                self.assertEqual(outcome()["status"], "uncertain_intervention")
        api_unknown = {"status": "unknown", "reason": "not_exposed_by_api"}
        for policy in (
            {"copilot": False, "routing": api_unknown},
            {"copilot": False, "routing": {"prompt": None}},
            {"copilot": False, "unknowns": [{"field": "routing", "reason": "not_exposed_by_api"}]},
            {"required_checks": [], "copilot": None},
            {"required_checks": [], "workflow_pins": None},
            {"required_checks": [None], "copilot": False},
            {"review_policy": {"nested": {"required_checks": None}}, "copilot": False},
            {"required_checks": {"status": "known", "contexts": None}, "copilot": False},
        ):
            with self.subTest(policy=policy):
                sample["intervention_history"] = history(evidence["repo"], {
                    day: policy for day in (1, 8, 15, 22, 29)
                })
                self.assertEqual(outcome()["status"], "uncertain_intervention")
        sample["intervention_history"] = history(evidence["repo"].upper(), {
            1: {"copilot": False}, 2: {"copilot": False, "unknowns": ["branch_rules"]}, 3: {"copilot": False},
        })
        self.assertEqual(outcome()["status"], "uncertain_intervention")
        legacy = history(evidence["repo"])
        legacy.pop("policy_coverage_version")
        legacy["history_digest"] = history_module["_canonical_digest"]({k: v for k, v in legacy.items() if k != "history_digest"})
        sample["intervention_history"] = legacy
        self.assertEqual(outcome()["status"], "uncertain_intervention")
        sample["intervention_history"] = history(evidence["repo"])
        self.assertEqual(outcome()["status"], "matched")
        for later_model, expected in (("earlier", "matched"), ("later", "uncertain_intervention")):
            with self.subTest(later_model=later_model):
                sample["intervention_history"] = history(evidence["repo"], {
                    1: {"copilot": False, "model": "earlier"}, 3: {"copilot": False, "model": later_model},
                    8: {"copilot": False, "model": later_model}, 15: {"copilot": False, "model": later_model},
                    22: {"copilot": False, "model": later_model}, 29: {"copilot": False, "model": later_model},
                })
                self.assertEqual((outcome()["eligibility"], outcome()["status"]), ("eligible", expected))
        discovery_failure = dict(timestamp_utc=utc(1), repositories={}, discovery_unknowns=["listing_incomplete"])
        for placement in ("earlier_snapshots", "later_snapshots"):
            with self.subTest(placement=placement):
                sample["intervention_history"] = history(evidence["repo"], **{placement: [discovery_failure]})
                self.assertEqual((outcome()["eligibility"], outcome()["status"]), ("eligible", "uncertain_intervention"))
        sample["intervention_history"] = history(evidence["repo"])
        record["pr"]["ready_for_review_at"] = utc(2, 1)
        record["collection_evidence"]["start"]["at"] = utc(2, 1)
        record["record_digest"] = record_digest(record)
        self.assertEqual((outcome()["eligibility"], outcome()["status"]), ("eligible", "out_of_window_pair"))
        record["pr"].pop("ready_for_review_at")
        record["collection_evidence"]["start"]["at"] = utc(2)
        record["record_digest"] = record_digest(record)
        missing_integrity = copy.deepcopy(c)
        missing_integrity.pop("integrity")
        missing_integrity["evidence"]["number"] = missing_integrity["observation"]["pr"]["number"] = 2
        missing_integrity["observation"]["record_digest"] = record_digest(missing_integrity["observation"])
        for arm in missing_integrity["arms"]:
            arm["witness"]["number"] = 2
        cohort = analyze({**sample, "cases": [c, missing_integrity]})["cohorts"]["baseline"]
        self.assertEqual((cohort["eligible_starts"], cohort["valid_matched_pairs"], cohort["pair_rate"]), (2, 1, 0.5))
        self.assertEqual(cohort["pairs"][1]["status"], "unverified_assignment")
        report = c["integrity"]
        eligibility = report["eligibility"]
        known = copy.deepcopy(eligibility)
        eligibility.update(expectedReviewers=[], eligiblePairDenominator=0)
        self.assertEqual((outcome()["eligibility"], outcome()["status"]), ("eligible", "unverified_assignment"))
        eligibility.update(known)
        eligibility["reviewerStates"]["custom"] = "ineligible"
        self.assertEqual((outcome()["eligibility"], outcome()["status"]), ("eligible", "ineligible_pair"))
        eligibility["reviewerStates"]["custom"] = "eligible"
        for section, key, value, expected in (
            (report["routes"], "unexplained", ["heydeer"], "unreconciled_pair"),
            (report["routes"], "assignmentMismatch", ["custom"], "unreconciled_pair"),
            (report["coverage"]["firstRound"], "head", None, "unverified_first_round"),
        ):
            with self.subTest(key=key):
                original, section[key] = section[key], value
                cohort = analyze(sample)["cohorts"]["baseline"]
                self.assertEqual((cohort["eligible_starts"], cohort["valid_matched_pairs"], cohort["pair_rate"]), (1, 0, 0))
                self.assertEqual(cohort["pairs"][0]["status"], expected)
                section[key] = original
        record["pr"]["labels"] = evidence["labels"] = ["test:smoke"]
        record["record_digest"] = record_digest(record)
        self.assertEqual(outcome()["eligibility"], "eligible")
        record["collection_evidence"]["start"]["eligibility"] = "pilot_or_synthetic"
        record["record_digest"] = record_digest(record)
        self.assertEqual(outcome()["eligibility"], "excluded")
        record["collection_evidence"]["start"]["eligibility"] = "eligible"
        record["record_digest"] = record_digest(record)
        c["integrity"]["headOnlyEvidence"]["nativeReviews"] = []
        self.assertEqual(outcome()["arms"][0]["status"], "unreconciled_result")
        record["pr"]["draft"] = True
        self.assertEqual(outcome()["eligibility"], "unknown")
        record["pr"]["draft"] = False
        record["collection_evidence"]["start"]["at"] = utc(3)
        record["record_digest"] = record_digest(record)
        self.assertEqual(outcome()["eligibility"], "unknown")


if __name__ == "__main__":
    unittest.main()
