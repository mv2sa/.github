import json
import runpy
import unittest
from unittest.mock import patch

MOD = runpy.run_path("scripts/review-evidence.py")
collect, reconstruct, report, route = MOD["collect"], MOD["reconstruct"], MOD["report"], MOD["route"]
body_provenance, digest12 = MOD["body_provenance"], MOD["digest12"]

H1, H2, BASE = "1" * 40, "2" * 40, "b" * 40
MERGED = "2026-01-02T00:00:00Z"
BEFORE, AFTER = "2026-01-01T12:00:00Z", "2026-01-03T00:00:00Z"


def prov(**over):
    base = dict(schema_version=1, trust="platform_verified", head_sha=H2, base_ref="main", base_sha=BASE,
                round=2, mode="full", verdict="approved",
                configured=[dict(provider="azure", model="sol", effort="xhigh"),
                            dict(provider="openai", model="astra", effort="medium")],
                attempts=[dict(provider="azure", model="sol", effort="xhigh", outcome="failed",
                               failure_category="rate_limited", http_status=429, exit_code=1),
                          dict(provider="openai", model="astra", effort="medium", outcome="succeeded",
                               failure_category=None, http_status=None, exit_code=0)],
                succeeded=dict(provider="openai", model="astra", effort="medium"))
    base.update(over)
    return base


def comment(cid, meta, provenance, created=BEFORE, user="github-actions[bot]", marker="meta"):
    lines = ["<h3>Code Review Summary</h3>", "body"]
    if provenance is not None:
        lines.append("<!-- pr-review-provenance:v1 " + (provenance if isinstance(provenance, str) else json.dumps(provenance)) + " -->")
    lines.append(f"<!-- pr-review-{marker} " + (meta if isinstance(meta, str) else json.dumps(meta)) + " -->")
    return dict(id=cid, created_at=created, user=dict(login=user), body="\n".join(lines))


def meta(head=H2, **over):
    return {**dict(schemaVersion=2, head=head, base="main", baseSha=BASE, verdict="approved", round=2,
                   mode="full", succeededModel="openai/astra"), **over}


def native(rid, head, state="APPROVED", at=BEFORE, body="", login="copilot-pull-request-reviewer[bot]"):
    return dict(id=rid, commit_id=head, state=state, submitted_at=at, body=body, user=dict(login=login, type="Bot"))


def run_collect(comments, reviews=(), pr_extra=None):
    pr = dict(head=dict(sha=H2), base=dict(sha=BASE, ref="main"), labels=[], state="closed",
              merged_at=MERGED, merge_commit_sha="c" * 40, user=dict(type="User"), body="")
    pr.update(pr_extra or {})
    with patch("subprocess.check_output", side_effect=[json.dumps(pr), json.dumps([list(reviews)]), json.dumps([comments])]):
        return collect("mv2sa/example", 7)


class RouteEvidence(unittest.TestCase):
    def test_fallback_preserves_ordered_attempts_and_requested_effort(self):
        row = run_collect([comment(1, meta(), prov(trigger="copilot_fallback", handled_comment_id=9))])["evidence"][0]
        path = row["route"]
        self.assertEqual([(a["provider"], a["model"], a["effort"], a["outcome"], a["failure_category"], a["http_status"])
                          for a in path["attempts"]],
                         [("azure", "sol", "xhigh", "failed", "rate_limited", 429),
                          ("openai", "astra", "medium", "succeeded", None, None)])
        self.assertEqual([a["index"] for a in path["attempts"]], [0, 1])
        self.assertEqual(path["succeeded"], dict(provider="openai", model="astra", effort="medium"))
        self.assertEqual([m["effort"] for m in path["configured"]], ["xhigh", "medium"])
        self.assertTrue(path["fallback"])
        self.assertEqual((row["round"], row["mode"], row["trigger"], row["handledCommentId"], row["benchmark"]),
                         (2, "full", "copilot_fallback", 9, False))
        self.assertEqual(row["provenance"], "present")

    def test_benchmark_flag_from_meta_or_trigger_and_unknown_for_legacy_meta(self):
        rows = run_collect([
            comment(1, meta(benchmark=True), prov()),
            comment(2, meta(), prov(trigger="benchmark")),
            comment(3, {k: v for k, v in meta().items() if k != "schemaVersion"}, None),
        ])["evidence"]
        self.assertEqual([r["benchmark"] for r in rows], [True, True, None])

    def test_missing_metadata_is_unknown_never_inferred(self):
        sparse = prov(configured=[dict(model="x")], attempts=[dict(provider="azure")],
                      succeeded=dict(provider="openai", model="astra"))
        path = run_collect([comment(1, meta(), sparse)])["evidence"][0]["route"]
        self.assertEqual(path["succeeded"]["effort"], "unknown")
        self.assertEqual(path["configured"], [dict(provider="unknown", model="x", effort="unknown")])
        self.assertEqual(path["attempts"][0]["outcome"], "unknown")
        self.assertEqual(path["attempts"][0]["model"], "unknown")
        self.assertFalse(path["fallback"])

    def test_legacy_absent_malformed_and_wrong_head_provenance(self):
        cases = [(None, "absent"), ("{not json}", "malformed"), (prov(head_sha=H1), "head_mismatch")]
        for provenance, status in cases:
            row = run_collect([comment(1, meta(), provenance)])["evidence"][0]
            self.assertEqual(row["provenance"], status)
            path = row["route"]
            self.assertEqual((path["configured"], path["attempts"], path["source"]), ([], [], "meta"))
            self.assertEqual(path["succeeded"], dict(provider="openai", model="astra", effort="unknown"))
        row = run_collect([comment(1, {k: v for k, v in meta().items() if k != "succeededModel"}, None)])["evidence"][0]
        self.assertIsNone(row["route"]["succeeded"])

    def test_identity_conflict_between_provenance_and_meta_is_flagged(self):
        path = run_collect([comment(1, meta(succeededModel="azure/sol"), prov())])["evidence"][0]["route"]
        self.assertEqual(path["conflicts"], ["succeeded_model_differs_from_meta"])
        self.assertEqual(path["succeeded"]["provider"], "openai")

    def test_malformed_meta_is_recorded_not_fatal(self):
        result = run_collect([comment(5, "{bad}", None), comment(6, meta(), prov())])
        self.assertEqual(result["invalid"], [dict(id=5, reason="malformed_review_meta")])
        self.assertEqual(len(result["evidence"]), 1)

    def test_revisions_and_native_failures(self):
        stub = native(3, H2, "COMMENTED", body="Copilot was unable to review this pull request because quota")
        result = run_collect([comment(1, meta(head=H1), prov(head_sha=H1), created=BEFORE)],
                             reviews=[native(2, H2, at=AFTER), stub])
        self.assertEqual([(r["head"], r["final"], r["reviews"]) for r in result["revisions"]],
                         [(H1, False, [dict(source="comment", id=1)]), (H2, True, [dict(source="review", id=2)])])
        self.assertEqual(result["failures"], [dict(actor="copilot-pull-request-reviewer[bot]", head=H2, id=3,
                                                   submitted=BEFORE, kind="unable_to_review")])
        self.assertEqual([r["id"] for r in result["evidence"]], [2, 1])

    def test_only_digest_leaves_the_pr_body(self):
        payload = dict(b=1, a=dict(z=[1, 2], y="é"))
        text = "intro\n```\n<!-- pr-provenance:v1 {\"fenced\":true} -->\n```\n<!-- pr-provenance:v1 " + json.dumps(payload) + " -->"
        result = run_collect([], pr_extra=dict(body=text))
        self.assertEqual(result["body"], dict(status="present", digest=digest12(payload)))
        self.assertNotIn("intro", json.dumps(result))
        self.assertEqual(digest12(payload), digest12(dict(a=dict(y="é", z=[1, 2]), b=1)))
        self.assertEqual(body_provenance("x")["status"], "absent")
        self.assertEqual(body_provenance("<!-- pr-provenance:v1 {} -->\n<!-- pr-provenance:v1 {} -->")["status"], "multiple")
        self.assertEqual(body_provenance("<!-- pr-provenance:v1 {x -->")["status"], "invalid")


def status(context, state, at, number=7, text="", sid=0):
    return dict(id=sid, context=context, state=state, created_at=at, description=f"#{number}@main | {text}")


def label(event, name, at):
    return dict(event=event, label=dict(name=name), created_at=at)


class MergeReconstruction(unittest.TestCase):
    def evidence(self, comments, reviews=(), pr_extra=None):
        return run_collect(comments, reviews, pr_extra)

    def test_post_merge_pending_and_stale_approvals_do_not_change_status_at_merge(self):
        ev = self.evidence([comment(1, meta(head=H1), prov(head_sha=H1), created="2026-01-01T01:00:00Z"),
                            comment(2, meta(), prov(), created="2026-01-01T06:00:00Z"),
                            comment(3, meta(verdict="needs-changes"), prov(verdict="needs-changes"), created=AFTER)],
                           reviews=[native(4, H2, at="2026-01-01T07:00:00Z")])
        statuses = [
            status(MOD["GATE_CONTEXT"], "failure", "2026-01-01T02:00:00Z", sid=1),
            status(MOD["GATE_CONTEXT"], "success", "2026-01-01T08:00:00Z", sid=2),
            status(MOD["PROVENANCE_CONTEXT"], "success", "2026-01-01T08:00:00Z", text="OK v1 sha256:abcdef012345", sid=3),
            status(MOD["GATE_CONTEXT"], "pending", AFTER, sid=4),
            status(MOD["GATE_CONTEXT"], "failure", "2026-01-01T09:00:00Z", number=99, sid=5),
        ]
        events = [label("labeled", "review:needed", "2026-01-01T00:00:00Z"),
                  label("unlabeled", "review:needed", "2026-01-01T07:30:00Z"),
                  label("labeled", "review:approved", "2026-01-01T07:30:00Z"),
                  label("labeled", "size:S", "2026-01-01T07:31:00Z"),
                  label("unlabeled", "review:approved", AFTER),
                  label("labeled", "review:needed", AFTER)]
        rec = reconstruct(ev, statuses, events)
        merged, latest = rec["atMerge"], rec["latest"]
        self.assertEqual(merged["gate"]["state"], "success")
        self.assertEqual(latest["gate"]["state"], "pending")
        self.assertEqual(merged["labels"], ["review:approved"])
        self.assertEqual(latest["labels"], ["review:needed"])
        self.assertEqual(rec["changedSinceMerge"], ["labels", "gate", "approvedOnFinal"])
        self.assertFalse(latest["approvedOnFinal"])
        # prior revision approval is stale and kept apart from the final revision
        self.assertEqual(merged["staleApprovals"], [dict(source="comment", id=1)])
        self.assertEqual([(r["source"], r["id"]) for r in merged["finalRevision"]], [("comment", 2), ("review", 4)])
        self.assertEqual([p["head"] for p in merged["priorRevisions"]], [H1])
        self.assertTrue(merged["approvedOnFinal"])
        self.assertEqual({(e["kind"], e.get("context") or e.get("label") or e.get("id")) for e in rec["postMerge"]},
                         {("review", 3), ("status", MOD["GATE_CONTEXT"]), ("label", "review:approved"), ("label", "review:needed")})
        self.assertEqual(rec["missing"], [])

    def test_unapproved_final_revision_with_stale_prior_approval(self):
        ev = self.evidence([comment(1, meta(head=H1), prov(head_sha=H1)),
                            comment(2, meta(verdict="needs-changes"), prov(verdict="needs-changes")),
                            comment(3, meta(), prov(), created=AFTER)])
        rec = reconstruct(ev, [], [])
        self.assertFalse(rec["atMerge"]["approvedOnFinal"])
        self.assertTrue(rec["latest"]["approvedOnFinal"])
        self.assertEqual(rec["atMerge"]["staleApprovals"], [dict(source="comment", id=1)])
        self.assertEqual(rec["changedSinceMerge"], ["approvedOnFinal"])

    def test_missing_evidence_and_base_unverified_are_explicit(self):
        row = comment(1, {k: v for k, v in meta().items() if k != "baseSha"}, prov())
        rec = reconstruct(self.evidence([row, comment(9, "{bad}", None)]), [], [])
        self.assertEqual(rec["missing"], ["review_gate_status_at_merge", "provenance_status_at_merge",
                                          "custom_review_base_unverified", "unparsed_review_9"])
        empty = reconstruct(self.evidence([]), [], [])
        self.assertIn("no_review_on_final_revision", empty["missing"])
        self.assertFalse(empty["atMerge"]["approvedOnFinal"])

    def test_exemptions_and_unmerged(self):
        ev = self.evidence([comment(1, meta(), prov())], pr_extra=dict(user=dict(type="Bot")))
        rec = reconstruct(ev, [status(MOD["PROVENANCE_CONTEXT"], "success", BEFORE, text="Exempt: automated bot PR")], [])
        self.assertEqual(rec["exemptions"], [dict(context=MOD["PROVENANCE_CONTEXT"], reason="bot")])
        ext = reconstruct(self.evidence([]), [status(MOD["PROVENANCE_CONTEXT"], "success", BEFORE,
                                                      text="Exempt: external contributor (provenance optional)")], [])
        self.assertEqual(ext["exemptions"][0]["reason"], "external")
        open_pr = self.evidence([], pr_extra=dict(state="open", merged_at=None))
        self.assertEqual(reconstruct(open_pr, [], []), dict(merged=False, finalHead=H2, latest=reconstruct(open_pr, [], [])["latest"]))

    def test_advisory_and_base_stale_reviews_do_not_count_as_final_approval(self):
        ev = self.evidence([comment(1, meta(), prov(), marker="advisory"),
                            comment(2, meta(baseSha="a" * 40), prov())])
        self.assertFalse(reconstruct(ev, [], [])["atMerge"]["approvedOnFinal"])
        self.assertEqual(reconstruct(ev, [], [])["atMerge"]["staleApprovals"], [dict(source="comment", id=2)])


class Completeness(unittest.TestCase):
    def entry(self, number, comments, reviews=(), digest=None, body="", pr_extra=None):
        ev = run_collect(comments, reviews, pr_extra=dict(body=body, **(pr_extra or {})))
        ev["number"] = number
        statuses = [] if not digest else [status(MOD["PROVENANCE_CONTEXT"], "success", BEFORE, number=number,
                                                 text=f"OK v1 sha256:{digest}")]
        return ev, reconstruct(ev, statuses, [])

    def test_report_covers_pairs_attribution_coverage_digests_and_failure_kinds(self):
        payload = dict(a=1)
        good = digest12(payload)
        block = "<!-- pr-provenance:v1 " + json.dumps(payload) + " -->"
        stub = native(30, H2, "COMMENTED", body="Copilot was unable to review this pull request.")
        entries = [
            # matched pair, fallback failure, digest ok
            self.entry(1, [comment(1, meta(), prov())], [native(2, H2)], digest=good, body=block),
            # native only, legacy custom on a prior revision, digest tampered
            self.entry(2, [comment(3, meta(head=H1), None)], [native(4, H2)], digest="f" * 12, body=block),
            # nothing on final revision, native stub failure
            self.entry(3, [comment(5, meta(head=H1), prov(head_sha=H1))], [stub]),
            # custom only with unknown effort
            self.entry(4, [comment(6, meta(), prov(succeeded=dict(provider="openai", model="astra"), attempts=[]))]),
        ]
        out = report(entries)
        self.assertEqual(out["prs"], 4)
        self.assertEqual(out["pairs"], dict(matched=[f"mv2sa/example#1@{H2[:7]}"],
                                            nativeOnly=[f"mv2sa/example#2@{H2[:7]}"],
                                            customOnly=[f"mv2sa/example#4@{H2[:7]}"]))
        self.assertEqual(out["finalCoverage"]["uncovered"], [f"mv2sa/example#3@{H2[:7]}"])
        self.assertEqual(out["finalCoverage"]["covered"], 3)
        self.assertEqual(out["digestDiscrepancies"], [dict(pr=f"mv2sa/example#2@{H2[:7]}", kind="body_digest_mismatch",
                                                           statusDigest="f" * 12, bodyDigest=good)])
        custom, copilot = out["clients"]["custom"], out["clients"]["copilot-pull-request-reviewer[bot]"]
        self.assertEqual((custom["rows"], custom["modelKnown"], custom["effortKnown"], custom["provenanceMissing"]), (4, 4, 2, 1))
        # unavailable telemetry (legacy/unknown effort/native identity) is separate from failed execution
        self.assertEqual(custom["failedExecution"], 2)
        self.assertEqual(custom["failureCategories"], {"rate_limited": 2})
        self.assertEqual(copilot["failedExecution"], 1)
        self.assertEqual(copilot["failureCategories"], {"unable_to_review": 1})
        self.assertEqual((copilot["telemetryUnavailable"], copilot["identityNotExposed"]), (0, 2))
        self.assertEqual(custom["telemetryUnavailable"], 2)
        self.assertEqual(out["clientsWithMissingData"], ["custom"])
        self.assertTrue(out["incomplete"])

    def test_complete_report_requires_no_missing_data(self):
        full = prov(configured=[], attempts=[dict(provider="openai", model="astra", effort="medium", outcome="succeeded")])
        out = report([self.entry(1, [comment(1, meta(), full)])])
        self.assertEqual((out["unknowns"], out["digestDiscrepancies"], out["finalCoverage"]["uncovered"]), (0, [], []))
        self.assertFalse(out["incomplete"])
        self.assertEqual(out["clients"]["custom"]["failedExecution"], 0)

    def test_empty_status_digest_with_missing_body_block_is_reported(self):
        out = report([self.entry(1, [comment(1, meta(), prov())], digest="a" * 12)])
        self.assertEqual(out["digestDiscrepancies"][0]["kind"], "body_block_absent")


def api_comments(*items):
    return list(items)


class ReviewFixes(unittest.TestCase):
    def test_untrusted_provenance_never_supplies_trigger_or_binding(self):
        for bad in (prov(head_sha=H1, trigger="benchmark", handled_comment_id=3),
                    {k: v for k, v in prov(trigger="benchmark", handled_comment_id=3).items() if k != "head_sha"}):
            row = run_collect([comment(1, meta(), bad)])["evidence"][0]
            self.assertNotIn("trigger", row)
            self.assertNotIn("handledCommentId", row)
            self.assertIsNot(row["benchmark"], True)
            self.assertIn(row["provenance"], ("head_mismatch", "unbound"))
        self.assertEqual(run_collect([comment(1, meta(), prov(attempts=3, configured="x"))])["evidence"][0]["route"]["attempts"], [])

    def test_later_blocking_review_overrides_earlier_approval(self):
        ev = run_collect([comment(1, meta(), prov(), created="2026-01-01T01:00:00Z"),
                          comment(2, meta(verdict="needs-changes"), prov(verdict="needs-changes"),
                                  created="2026-01-01T02:00:00Z")])
        self.assertFalse(reconstruct(ev, [], [])["atMerge"]["approvedOnFinal"])

    def test_exemption_reason_ignores_base_branch_name(self):
        ev = run_collect([comment(1, meta(), prov())])
        st = dict(id=1, context=MOD["PROVENANCE_CONTEXT"], state="success", created_at=BEFORE,
                  description="#7@robot-x | Exempt: external contributor (provenance optional)")
        self.assertEqual(reconstruct(ev, [st], [])["exemptions"][0]["reason"], "external")

    def test_post_merge_context_noise_is_not_reported_and_status_ties_resolve_by_id(self):
        ev = run_collect([comment(1, meta(), prov())])
        statuses = [status("ci/other", "failure", AFTER), status(MOD["GATE_CONTEXT"], "success", MERGED, sid=9),
                    status(MOD["GATE_CONTEXT"], "failure", MERGED, sid=3)]  # API lists newest first
        rec = reconstruct(ev, statuses, [])
        self.assertEqual(rec["atMerge"]["gate"]["state"], "success")
        self.assertEqual(rec["postMerge"], [])

    def test_report_ignores_post_merge_reviews_and_separates_skipped_from_failed(self):
        late = comment(1, meta(), prov(attempts=[dict(provider="a", model="m", effort="low", outcome="skipped",
                                                      failure_category="missing-credentials"),
                                                 dict(provider="o", model="n", effort="low", outcome="succeeded")],
                                       succeeded=dict(provider="o", model="n", effort="low")), created=AFTER)
        ev = run_collect([late])
        ev["number"] = 7
        out = report([(ev, reconstruct(ev, [], []))])
        self.assertEqual(out["finalCoverage"]["uncovered"], [f"mv2sa/example#7@{H2[:7]}"])
        self.assertEqual(out["pairs"]["customOnly"], [])
        custom = out["clients"]["custom"]
        self.assertEqual((custom["skippedAttempts"], custom["failedExecution"], custom["failureCategories"]), (1, 0, {}))

    def test_native_identity_not_exposed_does_not_make_report_incomplete(self):
        ev = run_collect([], reviews=[native(2, H2)])
        ev["number"] = 7
        out = report([(ev, reconstruct(ev, [], []))])
        self.assertEqual(out["clients"]["copilot-pull-request-reviewer[bot]"]["identityNotExposed"], 1)
        self.assertFalse(out["incomplete"])

    def test_output_never_contains_pr_text(self):
        secret = "SECRET-PR-TEXT"
        ev = run_collect([comment(1, meta(), prov())], pr_extra=dict(body=secret + "<!-- pr-provenance:v1 {} -->", title=secret))
        ev["number"] = 7
        blob = json.dumps([ev, reconstruct(ev, [], []), report([(ev, reconstruct(ev, [], []))])])
        self.assertNotIn(secret, blob)


class DigestParity(unittest.TestCase):
    def test_matches_js_canonical_digest_vector(self):
        payload = {"b": 1, "a": {"z": [1, 2.0, {"y": "\u00e9\u2603", "x": None}], "\U0001f600": True, "\uffff": False},
                   "c": "line\nbreak \u0001"}
        self.assertEqual(digest12(payload), "6b08ee0e58e2")  # computed with node using pr-intake.yml's algorithm

    def test_body_parser_follows_intake_rules(self):
        marker = "<!-- pr-provenance:v1 {\"a\":1} -->"
        expected = digest12(dict(a=1))
        cases = {
            "plain": (marker, "present"),
            "fenced": ("```js\n" + marker + "\n```", "absent"),
            "four-tick fence not closed by three": ("````\n```\n" + marker + "\n````", "absent"),
            "indented fence": ("   ```\n" + marker + "\n   ```", "absent"),
            "fence with info line stays open": ("```\n```js\n" + marker + "\n```", "absent"),
            "blockquote": ("> " + marker, "absent"),
            "inline code": ("`" + marker + "`", "absent"),
            "after inline code": ("`x` " + marker, "present"),
            "four-space indent is not a fence": ("    ```\n" + marker, "present"),
            "unterminated": ("<!-- pr-provenance:v1 {\"a\":1}", "invalid"),
            "not at start of comment": ("<!-- note pr-provenance:v1 {\"a\":1} -->", "absent"),
            "lone surrogate": ('<!-- pr-provenance:v1 {"a":"\\ud800"} -->', "invalid"),
        }
        for name, (body, status) in cases.items():
            got = body_provenance(body)
            self.assertEqual(got["status"], status, name)
            if status == "present":
                self.assertEqual(got["digest"], expected, name)


class Listing(unittest.TestCase):
    def test_latest_merged_by_merge_time_across_pages(self):
        listing = [dict(number=1, merged_at="2026-01-01T00:00:00Z"), dict(number=2, merged_at=None),
                   dict(number=3, merged_at="2026-01-05T00:00:00Z"), dict(number=4, merged_at="2026-01-03T00:00:00Z")]
        with patch("subprocess.check_output", return_value=json.dumps([listing[:2], listing[2:]])) as call:
            self.assertEqual(MOD["merged_numbers"]("mv2sa/example", 2), [3, 4])
        self.assertIn("--paginate", call.call_args[0][0])

    def test_cli_argument_validation(self):
        import sys
        for argv in (["x", "mv2sa/a"], ["x", "mv2sa/a", "--report", "1"], ["x", "other/a", "1"],
                     ["x", "mv2sa/a", "0"], ["x", "mv2sa/a", "--report", "--limit", "0"]):
            with patch.object(sys, "argv", argv), patch("sys.stderr"), self.assertRaises(SystemExit):
                MOD["main"]()


class RouteUnit(unittest.TestCase):
    def test_no_attempts_is_not_fallback(self):
        self.assertFalse(route(prov(attempts=[]), dict(head=H2))["fallback"])


if __name__ == "__main__":
    unittest.main()
