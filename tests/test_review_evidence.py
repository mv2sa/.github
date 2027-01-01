import base64
import json
import runpy
import subprocess
import unittest
from unittest.mock import patch

MOD = runpy.run_path("scripts/review-evidence.py")
collect, reconstruct, report, route = MOD["collect"], MOD["reconstruct"], MOD["report"], MOD["route"]
body_provenance, digest12, resolve_review_bot = MOD["body_provenance"], MOD["digest12"], MOD["resolve_review_bot"]

H1, H2, BASE = "1" * 40, "2" * 40, "b" * 40
REVIEW_BOT = "reviewerbot[bot]"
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


def comment(cid, meta, provenance, created=BEFORE, user=REVIEW_BOT, marker="meta"):
    lines = ["<h3>Code Review Summary</h3>", "body"]
    if provenance is not None:
        lines.append("<!-- pr-review-provenance:v1 " + (provenance if isinstance(provenance, str) else json.dumps(provenance)) + " -->")
    lines.append(f"<!-- pr-review-{marker} " + (meta if isinstance(meta, str) else json.dumps(meta)) + " -->")
    return dict(
        id=cid, created_at=created, updated_at=created,
        node_id=f"IC_kw_{cid}",
        user=dict(login=user), body="\n".join(lines),
    )


def comment_edit_status_payload(comments):
    nodes = []
    for row in comments:
        last_edited_at = row.get("_graphql_last_edited_at")
        if last_edited_at is None and row.get("updated_at") != row.get("created_at"):
            last_edited_at = row.get("updated_at")
        nodes.append(dict(id=row["node_id"], lastEditedAt=last_edited_at))
    return json.dumps([{
        "data": {
            "repository": {
                "pullRequest": {
                    "comments": {
                        "nodes": nodes,
                        "pageInfo": {"hasNextPage": False, "endCursor": None},
                    },
                },
            },
        },
    }])


def meta(head=H2, **over):
    return {**dict(schemaVersion=2, head=head, base="main", baseSha=BASE, verdict="approved", round=2,
                   mode="full", succeededModel="openai/astra"), **over}


def native(rid, head, state="APPROVED", at=BEFORE, body="", login="copilot-pull-request-reviewer[bot]"):
    return dict(id=rid, commit_id=head, state=state, submitted_at=at, body=body, user=dict(login=login, type="Bot"))


def run_collect(
    comments, reviews=(), pr_extra=None, review_bot=None, merge_base_sha=BASE, inline_comments=(),
):
    pr = dict(head=dict(sha=H2), base=dict(sha=BASE, ref="main"), labels=[], state="closed",
              created_at="2026-01-01T00:00:00Z", merged_at=MERGED,
              merge_commit_sha="c" * 40, user=dict(type="User"), body="")
    pr.update(pr_extra or {})
    with patch(
        "subprocess.check_output",
        side_effect=[
            json.dumps(pr),
            json.dumps([list(reviews)]),
            json.dumps([list(inline_comments)]),
            json.dumps([comments]),
            comment_edit_status_payload(comments),
        ],
    ):
        out = collect(
            "mv2sa/example",
            7,
            review_bot=review_bot or REVIEW_BOT,
        )
    if out.get("merged") and merge_base_sha is not None:
        out["mergeBaseSha"] = merge_base_sha
    return out


def status(context, state, at, number=7, text="", sid=0, base="main", creator="github-actions[bot]",
           description=None, target_url="https://github.com/mv2sa/example/actions/runs/1"):
    desc = description if description is not None else (f"#{number}@{base} | {text}" if base else f"#{number} | {text}")
    out = dict(id=sid, context=context, state=state, created_at=at, description=desc)
    if creator is not None:
        out["creator"] = dict(login=creator)
    if target_url is not None:
        out["target_url"] = target_url
    return out


def label(event, name, at):
    return dict(event=event, label=dict(name=name), created_at=at)


class RouteEvidence(unittest.TestCase):
    def test_graphql_comment_ids_are_opaque_and_support_large_rest_ids(self):
        large_id = 2**31 + 901
        row = comment(large_id, meta(), prov())
        result = run_collect([row])
        self.assertEqual(len(result["evidence"]), 1)
        self.assertEqual(result["commentEditStatuses"], {row["node_id"]: None})

    def test_missing_edit_timestamp_or_graphql_errors_fail_closed(self):
        pr = dict(head=dict(sha=H2), base=dict(sha=BASE, ref="main"), labels=[])
        row = comment(903, meta(), prov())
        good_shape = {
            "data": {
                "repository": {
                    "pullRequest": {
                        "comments": {
                            "nodes": [{"id": row["node_id"]}],
                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                        },
                    },
                },
            },
        }
        error_shape = {
            "data": good_shape["data"],
            "errors": [{"message": "partial response"}],
        }
        for malformed in (good_shape, error_shape):
            with self.subTest(malformed=malformed):
                with patch(
                    "subprocess.check_output",
                    side_effect=[
                        json.dumps(pr),
                        "[]",
                        "[]",
                        json.dumps([[row]]),
                        json.dumps([malformed]),
                    ],
                ):
                    result = collect("mv2sa/example", 7, review_bot=REVIEW_BOT)
                self.assertEqual(result["evidence"], [])
                self.assertEqual(
                    result["invalid"][0]["reason"],
                    "comment_edit_status_unavailable",
                )

    def test_graphql_edit_status_is_authoritative_for_same_second_edits(self):
        edited = comment(900, meta(), prov())
        edited["_graphql_last_edited_at"] = BEFORE
        result = run_collect([edited])
        self.assertEqual(result["evidence"], [])
        self.assertEqual(result["invalid"][0]["reason"], "edited_publisher_comment")

    def test_base_sync_report_preserves_verdict_without_scope_credit(self):
        base_sync = comment(
            901,
            meta(mode="base-sync", verdict="needs-changes"),
            prov(mode="base-sync", verdict="needs-changes"),
        )
        row = run_collect([base_sync])["evidence"][0]
        self.assertEqual(row["mode"], "base-sync")
        self.assertEqual(row["state"], "needs-changes")

    def test_malformed_reviewed_paths_are_rejected(self):
        for reviewed_paths in (["src/a.py", "src/a.py"], [1], "src/a.py"):
            with self.subTest(reviewed_paths=reviewed_paths):
                result = run_collect([
                    comment(902, meta(reviewedPaths=reviewed_paths), prov())
                ])
                self.assertEqual(result["evidence"], [])
                self.assertEqual(result["invalid"][0]["reason"], "malformed_review_meta")

    def test_size_limited_scope_attestation_is_preserved_as_unknown(self):
        for marker_id, status in (
            (904, "unknown_size_limit"),
            (908, "unknown_inspection_attestation"),
        ):
            with self.subTest(status=status):
                result = run_collect([
                    comment(marker_id, meta(reviewedPathsStatus=status), prov())
                ])
                self.assertEqual(len(result["evidence"]), 1)
                self.assertEqual(result["evidence"][0]["reviewedPathsStatus"], status)
                self.assertIsNone(result["evidence"][0]["reviewedPaths"])
        malformed = run_collect([
            comment(
                905,
                meta(reviewedPaths=["src/a.py"], reviewedPathsStatus="unknown_size_limit"),
                prov(),
            )
        ])
        self.assertEqual(malformed["evidence"], [])
        self.assertEqual(
            malformed["invalid"][0]["reason"],
            "malformed_review_meta",
        )

    def test_explicit_inspection_attestation_source_is_preserved(self):
        result = run_collect([
            comment(
                906,
                meta(
                    reviewedPaths=["src/a.py"],
                    reviewedPathsSource="reviewer_inspection_attestation_v1",
                ),
                prov(),
            )
        ])
        self.assertEqual(
            result["evidence"][0]["reviewedPathsSource"],
            "reviewer_inspection_attestation_v1",
        )
        malformed = run_collect([
            comment(
                907,
                meta(
                    reviewedPaths=["src/a.py"],
                    reviewedPathsSource="untrusted_inventory_copy",
                ),
                prov(),
            )
        ])
        self.assertEqual(malformed["evidence"], [])
        self.assertEqual(malformed["invalid"][0]["reason"], "malformed_review_meta")

    def test_route_exposes_revision_binding_for_integrity_revalidation(self):
        result = route(prov(), meta())
        self.assertEqual(result["revisionBinding"], {
            "headSha": H2,
            "baseSha": BASE,
            "baseRef": "main",
        })
        changed = route(prov(base_sha="e" * 40), meta())
        self.assertEqual(changed["revisionBinding"]["baseSha"], "e" * 40)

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
        self.assertIsNone(path["fallback"])

    def test_legacy_absent_malformed_and_wrong_head_provenance(self):
        cases = [(None, "absent"), ("{not json}", "malformed"), (prov(head_sha=H1), "head_mismatch")]
        for provenance, st in cases:
            row = run_collect([comment(1, meta(), provenance)])["evidence"][0]
            self.assertEqual(row["provenance"], st)
            path = row["route"]
            self.assertEqual((path["configured"], path["attempts"], path["source"], path["succeeded"]), ([], [], None, None))
            self.assertEqual(path["declaredModel"], "openai/astra")
            self.assertIsNone(path["fallback"])
        row = run_collect([comment(1, {k: v for k, v in meta().items() if k != "succeededModel"}, None)])["evidence"][0]
        self.assertIsNone(row["route"]["succeeded"])
        self.assertIsNone(row["route"]["declaredModel"])

    def test_malformed_provenance_footer_is_not_treated_as_absent(self):
        malformed_payloads = (
            "not-json",
            '{"head_sha":\n"' + H2 + '"}',
        )
        for payload in malformed_payloads:
            with self.subTest(payload=payload):
                row = run_collect([comment(1, meta(), payload)])["evidence"][0]
                self.assertEqual(row["provenance"], "malformed")
                self.assertEqual(row["route"]["status"], "malformed")

        body = (
            "<h3>Code Review Summary</h3>\nbody\n"
            "<!-- pr-review-provenance:v1 not-json -->\n"
            "<!-- pr-review-meta " + json.dumps(meta()) + " -->"
        )
        duplicated = run_collect([{
            "id": 2,
            "created_at": BEFORE,
            "updated_at": BEFORE,
            "node_id": "IC_kw_2",
            "user": {"login": REVIEW_BOT},
            "body": body,
        }])["evidence"][0]
        self.assertEqual(duplicated["provenance"], "malformed")

    def test_provenance_marker_quoted_in_findings_is_not_a_second_footer(self):
        def with_findings(evidence, extra=""):
            row = comment(1, meta(), prov())
            findings = json.dumps(dict(
                schema_version=1, status="present",
                findings=[dict(path="a.py", line=1, severity="P2", category="other",
                               title="Quoted marker", evidence=evidence)],
            )).replace("-->", "--\\u003e")
            row["body"] = row["body"].replace(
                "\n<!-- pr-review-provenance:v1 ",
                f"{extra}\n<!-- pr-review-findings:v1 {findings} -->\n<!-- pr-review-provenance:v1 ", 1,
            )
            return row

        quoted = "Rejects <!-- pr-review-provenance:v1 {} --> in text"
        for newline in ("\n", "\r\n"):
            with self.subTest(newline=newline):
                row = with_findings(quoted)
                row["body"] = row["body"].replace("\n", newline)
                result = run_collect([row])
                self.assertEqual(result["evidence"][0]["provenance"], "present")
                self.assertEqual(result["invalid"], [])
                self.assertTrue(reconstruct(result, [], [])["atMerge"]["approvedOnFinal"])

        duplicate = with_findings(quoted, "\n<!-- pr-review-provenance:v1 {} -->")
        unescaped = with_findings("plain")
        unescaped["body"] = unescaped["body"].replace(
            '"plain"', '"x --> <!-- pr-review-provenance:v1 {} -->"',
        )
        malformed = with_findings(quoted)
        malformed["body"] = malformed["body"].replace('{"schema_version"', '{broken "schema_version"')
        for name, row in (("duplicate", duplicate), ("unescaped", unescaped), ("malformed", malformed)):
            with self.subTest(case=name):
                result = run_collect([row])
                self.assertEqual(result["evidence"][0]["provenance"], "malformed")
                self.assertFalse(reconstruct(result, [], [])["atMerge"]["approvedOnFinal"])

    def test_shared_actions_comments_are_not_trusted_review_publisher_evidence(self):
        row = comment(
            53,
            meta(),
            prov(),
            user="github-actions[bot]",
        )
        result = run_collect([row])
        self.assertEqual(result["evidence"], [])
        self.assertEqual(result["reportRevisionTuples"], [])
        self.assertEqual(
            resolve_review_bot("mv2sa/example", "github-actions[bot]"),
            dict(
                status="unverified",
                login=None,
                source="cli",
                reason="shared_or_invalid_publisher_identity",
            ),
        )

    def test_edited_app_comment_cannot_supply_report_evidence(self):
        edited = comment(
            54,
            meta(head=H1, baseSha="a" * 40),
            prov(head_sha=H1, base_sha="a" * 40),
        )
        edited["updated_at"] = AFTER
        result = run_collect([edited])
        self.assertEqual(result["evidence"], [])
        self.assertEqual(result["reportRevisionTuples"], [])
        self.assertEqual(result["invalid"][0]["reason"], "edited_publisher_comment")

    def test_markerless_edited_publisher_comment_remains_invalid(self):
        edited = comment(55, meta(), prov())
        edited["body"] = "Review content removed"
        edited["updated_at"] = AFTER
        edited["_graphql_last_edited_at"] = AFTER
        result = run_collect([edited])
        self.assertEqual(result["evidence"], [])
        self.assertEqual(result["invalid"], [{
            "id": 55,
            "actor": "custom",
            "submitted": BEFORE,
            "editedAt": AFTER,
            "reason": "edited_publisher_comment",
        }])

    def test_identity_conflict_rejects_provenance_credit_and_retains_declared_model(self):
        row = run_collect([comment(1, meta(succeededModel="azure/sol"),
                                   prov(trigger="benchmark", handled_comment_id=5))])["evidence"][0]
        path = row["route"]
        self.assertEqual(row["provenance"], "conflict")
        self.assertEqual(path["status"], "conflict")
        self.assertEqual(path["conflicts"], ["succeeded_model_differs_from_meta"])
        self.assertIsNone(path["succeeded"])
        self.assertIsNone(path["source"])
        self.assertEqual(path["declaredModel"], "azure/sol")
        self.assertNotIn("trigger", row)
        self.assertNotIn("handledCommentId", row)
        self.assertIsNot(row["benchmark"], True)

    def test_provenance_coverage_conflicts_reject_approval_in_both_directions(self):
        for metadata_coverage, provenance_coverage in (
            ("COMPLETE", "INCOMPLETE"),
            ("INCOMPLETE", "COMPLETE"),
        ):
            with self.subTest(
                metadata_coverage=metadata_coverage,
                provenance_coverage=provenance_coverage,
            ):
                result = run_collect([comment(
                    60,
                    meta(coverage=metadata_coverage),
                    prov(coverage=provenance_coverage),
                )])
                row = result["evidence"][0]
                self.assertEqual(row["route"]["status"], "conflict")
                self.assertIn(
                    "coverage_differs_from_meta",
                    row["route"]["conflicts"],
                )
                self.assertFalse(
                    reconstruct(result, [], [])["atMerge"]["approvedOnFinal"]
                )

    def test_invalid_route_approvals_cannot_establish_or_clear_approval(self):
        malformed_approval = comment(
            2, meta(), "{not-json}", created="2026-01-01T18:00:00Z"
        )
        invalid_approvals = (
            comment(
                3,
                meta(verdict="approved"),
                prov(verdict="needs-changes"),
                created="2026-01-01T20:00:00Z",
            ),
            comment(
                4,
                meta(),
                prov(base_sha="e" * 40),
                created="2026-01-01T20:00:00Z",
            ),
            comment(
                5,
                meta(),
                prov(head_sha=None),
                created="2026-01-01T20:00:00Z",
            ),
        )
        for invalid_approval in invalid_approvals:
            with self.subTest(comment_id=invalid_approval["id"]):
                evidence = run_collect([
                    comment(1, meta(), prov(), created=BEFORE),
                    malformed_approval,
                    invalid_approval,
                ])
                reconstruction = reconstruct(evidence, [], [])
                self.assertFalse(reconstruction["latest"]["approvedOnFinal"])
                self.assertFalse(reconstruction["atMerge"]["approvedOnFinal"])
                invalid_row = next(
                    row for row in evidence["evidence"]
                    if row["id"] == invalid_approval["id"]
                )
                self.assertIn(
                    invalid_row["provenance"],
                    ("conflict", "unbound"),
                )

    def test_malformed_route_types_mark_provenance_malformed(self):
        for bad in (prov(attempts=3), prov(configured="x"), prov(attempts=["bad"]), prov(succeeded="openai/astra")):
            row = run_collect([comment(1, meta(), bad)])["evidence"][0]
            self.assertEqual(row["provenance"], "malformed")
            self.assertIsNone(row["route"]["succeeded"])
            self.assertIsNone(row["route"]["fallback"])

    def test_malformed_meta_is_recorded_not_fatal(self):
        result = run_collect([comment(5, "{bad}", None), comment(6, meta(), prov())])
        self.assertEqual(
            result["invalid"],
            [dict(id=5, actor="custom", submitted=BEFORE, reason="malformed_review_meta")],
        )
        self.assertEqual(len(result["evidence"]), 1)

    def test_structured_findings_are_revision_bound_and_text_is_not_emitted(self):
        annotation = dict(
            path="src/auth.ts",
            start_line=40,
            line=42,
            severity="P1",
            category="security",
            title="Authorization bypass",
            evidence="The access check can be skipped.",
            suggestion="return deny();",
            related_finding="comment:77:0",
            relationship="incomplete_fix",
        )
        row = comment(8, meta(verdict="needs-changes"), prov(verdict="needs-changes"))
        marker = "<!-- pr-review-findings:v1 " + json.dumps(
            dict(schema_version=1, status="present", findings=[annotation]), separators=(",", ":")
        ) + " -->"
        row["body"] = row["body"].replace(
            "<!-- pr-review-provenance:",
            marker + "\n<!-- pr-review-provenance:",
        )
        result = run_collect([row])
        finding = result["findings"][0]
        self.assertEqual(finding["finding_id"], "comment:8:0")
        self.assertEqual((finding["head"], finding["reviewer"], finding["round"], finding["mode"]),
                         (H2, "custom", 2, "full"))
        self.assertEqual((finding["path"], finding["start_line"], finding["line"]), ("src/auth.ts", 40, 42))
        self.assertEqual((finding["severity"], finding["category"], finding["relationship"]),
                         ("P1", "security", "incomplete_fix"))
        self.assertEqual(result["findingCoverage"][0]["status"], "present")
        serialized = json.dumps(result)
        self.assertNotIn(annotation["title"], serialized)
        self.assertNotIn(annotation["evidence"], serialized)
        self.assertNotIn(annotation["suggestion"], serialized)

    def test_finding_marker_verdict_must_match_blocker_presence(self):
        def collect_marker(verdict, findings):
            row = comment(80, meta(verdict=verdict), None)
            marker = "<!-- pr-review-findings:v1 " + json.dumps(
                dict(schema_version=1, status="present", findings=findings), separators=(",", ":")
            ) + " -->"
            row["body"] = row["body"].replace(
                "<!-- pr-review-meta ",
                marker + "\n<!-- pr-review-meta ",
            )
            return run_collect([row])

        blocker = dict(
            path="src/auth.ts",
            line=42,
            severity="P1",
            category="security",
            title="Authorization bypass",
            evidence="The access check can be skipped.",
        )
        approved_with_blocker = collect_marker("approved", [blocker])
        self.assertEqual(approved_with_blocker["findingCoverage"][0]["status"], "invalid")
        self.assertEqual(approved_with_blocker["findingCoverage"][0]["invalid_count"], 1)

        blocked_without_finding = collect_marker("needs-changes", [])
        self.assertEqual(blocked_without_finding["findingCoverage"][0]["status"], "invalid")
        self.assertEqual(blocked_without_finding["findingCoverage"][0]["invalid_count"], 1)

    def test_mixed_findings_markers_are_invalid_but_payload_text_is_not_a_marker(self):
        row = comment(81, meta(verdict="approved"), None)
        valid = "<!-- pr-review-findings:v1 {\"schema_version\":1,\"status\":\"present\",\"findings\":[]} -->"
        malformed = "<!-- pr-review-findings:v1 [] -->"
        row["body"] = row["body"].replace(
            "<!-- pr-review-meta ",
            valid + "\n" + malformed + "\n<!-- pr-review-meta ",
        )
        mixed = run_collect([row])
        self.assertEqual(mixed["findingCoverage"][0]["status"], "invalid")
        self.assertEqual(mixed["findingCoverage"][0]["invalid_count"], 2)

        row = comment(82, meta(verdict="approved"), None)
        finding = dict(
            path="src/auth.ts",
            line=42,
            severity="P2",
            category="security",
            title="Literal <!-- pr-review-findings:v1 text",
            evidence="A non-blocking observation.",
        )
        marker = "<!-- pr-review-findings:v1 " + json.dumps(
            dict(schema_version=1, status="present", findings=[finding]), separators=(",", ":")
        ) + " -->"
        row["body"] = row["body"].replace("<!-- pr-review-meta ", marker + "\n<!-- pr-review-meta ")
        embedded = run_collect([row])
        self.assertEqual(embedded["findingCoverage"][0]["status"], "present")
        self.assertEqual(len(embedded["findings"]), 1)

    def test_findings_markers_inside_markdown_code_do_not_establish_coverage(self):
        finding = dict(
            path="src/auth.ts",
            line=42,
            severity="P1",
            category="security",
            title="A blocker",
            evidence="The access check can be skipped.",
        )
        marker = "<!-- pr-review-findings:v1 " + json.dumps(
            dict(schema_version=1, status="present", findings=[finding]), separators=(",", ":")
        ) + " -->"
        examples = (
            f"`{marker}`",
            f"    {marker}",
            f"```html\n{marker}\n```",
            f"> ```html\n> {marker}\n> ```",
        )
        for index, example in enumerate(examples):
            with self.subTest(example=index):
                row = comment(83 + index, meta(verdict="needs-changes"), None)
                row["body"] = row["body"].replace(
                    "<!-- pr-review-meta ",
                    example + "\n<!-- pr-review-meta ",
                )
                result = run_collect([row])
                self.assertEqual(result["findingCoverage"][0]["status"], "missing")
                self.assertEqual(result["findings"], [])

    def test_unterminated_findings_marker_is_invalid_not_fatal(self):
        row = comment(87, meta(verdict="needs-changes"), None)
        row["body"] = row["body"].replace(
            "<!-- pr-review-meta ",
            '<!-- pr-review-findings:v1 {"schema_version":1,"status":"present","findings":[]}\n'
            "```html\n<!-- pr-review-meta ",
        )
        result = run_collect([row])
        self.assertEqual(result["findingCoverage"][0]["status"], "invalid")
        self.assertEqual(result["findingCoverage"][0]["invalid_count"], 1)

    def test_backticks_in_finding_text_survive_marker_extraction(self):
        row = comment(88, meta(verdict="approved"), None)
        finding = dict(
            path="src/auth.ts",
            line=42,
            severity="P2",
            category="security",
            title="Fix `handler before use.",
            evidence="The `verifyA()` call accepts an untrusted value.",
            suggestion="Call `verifyA()` after checking the subject.",
        )
        marker = "<!-- pr-review-findings:v1 " + json.dumps(
            dict(schema_version=1, status="present", findings=[finding]), separators=(",", ":")
        ) + " -->"
        row["body"] = row["body"].replace(
            "<!-- pr-review-meta ",
            marker + "\nProse outside the marker includes `code`.\n<!-- pr-review-meta ",
        )
        result = run_collect([row])
        self.assertEqual(result["findingCoverage"][0]["status"], "present")
        self.assertEqual(result["findings"][0]["evidence_digest"], MOD["_finding_digest"](finding))

    def test_inline_html_comment_text_does_not_hide_later_findings_marker(self):
        row = comment(90, meta(verdict="approved"), None)
        finding = dict(
            path="src/auth.ts",
            line=42,
            severity="P2",
            category="security",
            title="Documented non-blocking issue",
            evidence="The check needs clarification.",
        )
        marker = "<!-- pr-review-findings:v1 " + json.dumps(
            dict(schema_version=1, status="present", findings=[finding]), separators=(",", ":")
        ) + " -->"
        row["body"] = row["body"].replace(
            "<!-- pr-review-meta ",
            "Example `<!--`.\n" + marker + "\n<!-- pr-review-meta ",
        )
        result = run_collect([row])
        self.assertEqual(result["findingCoverage"][0]["status"], "present")
        self.assertEqual(len(result["findings"]), 1)

    def test_escaped_backtick_does_not_open_inline_code_around_marker(self):
        row = comment(91, meta(verdict="approved"), None)
        finding = dict(
            path="src/auth.ts",
            line=42,
            severity="P2",
            category="security",
            title="Check `value`.",
            evidence="The check needs clarification.",
        )
        marker = "<!-- pr-review-findings:v1 " + json.dumps(
            dict(schema_version=1, status="present", findings=[finding]), separators=(",", ":")
        ) + " -->"
        row["body"] = row["body"].replace(
            "<!-- pr-review-meta ",
            "Use \\` for a literal backtick.\n" + marker + "\n<!-- pr-review-meta ",
        )
        result = run_collect([row])
        self.assertEqual(result["findingCoverage"][0]["status"], "present")
        self.assertEqual(len(result["findings"]), 1)

    def test_escaped_backtick_can_close_an_open_inline_code_span(self):
        row = comment(92, meta(verdict="approved"), None)
        finding = dict(
            path="src/auth.ts",
            line=42,
            severity="P2",
            category="security",
            title="Check `value`.",
            evidence="The check needs clarification.",
        )
        marker = "<!-- pr-review-findings:v1 " + json.dumps(
            dict(schema_version=1, status="present", findings=[finding]), separators=(",", ":")
        ) + " -->"
        row["body"] = row["body"].replace(
            "<!-- pr-review-meta ",
            "Literal code `value\\` ends here.\n" + marker + "\n<!-- pr-review-meta ",
        )
        result = run_collect([row])
        self.assertEqual(result["findingCoverage"][0]["status"], "present")
        self.assertEqual(len(result["findings"]), 1)

    def test_escaped_multi_backtick_runs_do_not_crash_marker_extraction(self):
        for index, ticks in enumerate(("``", "```"), start=93):
            with self.subTest(ticks=ticks):
                row = comment(index, meta(verdict="approved"), None)
                finding = dict(
                    path="src/auth.ts",
                    line=42,
                    severity="P2",
                    category="security",
                    title="Check value.",
                    evidence="The check needs clarification.",
                )
                marker = "<!-- pr-review-findings:v1 " + json.dumps(
                    dict(schema_version=1, status="present", findings=[finding]),
                    separators=(",", ":"),
                ) + " -->"
                row["body"] = row["body"].replace(
                    "<!-- pr-review-meta ",
                    "Literal " + "\\" + ticks + " before marker.\n"
                    + marker + "\n<!-- pr-review-meta ",
                )
                result = run_collect([row])
                self.assertEqual(result["findingCoverage"][0]["status"], "present")
                self.assertEqual(len(result["findings"]), 1)

    def test_escaped_run_remainder_masks_marker_inside_inline_code(self):
        finding = dict(
            path="src/auth.ts",
            line=42,
            severity="P2",
            category="security",
            title="Marker inside code span",
            evidence="This structured text is inside inline code.",
        )
        marker = "<!-- pr-review-findings:v1 " + json.dumps(
            dict(schema_version=1, status="present", findings=[finding]), separators=(",", ":")
        ) + " -->"
        for index, ticks in enumerate(("``", "```"), start=95):
            with self.subTest(ticks=ticks):
                row = comment(index, meta(verdict="approved"), None)
                opening = "Example " + "\\" + ticks + " before marker.\n"
                closing = "`" * (len(ticks) - 1) + " tail\n"
                row["body"] = row["body"].replace(
                    "<!-- pr-review-meta ", opening + marker + closing + "<!-- pr-review-meta "
                )
                result = run_collect([row])
                self.assertEqual(result["findingCoverage"][0]["status"], "missing")
                self.assertEqual(result["findings"], [])

    def test_unpaired_surrogate_in_finding_text_is_invalid_not_fatal(self):
        row = comment(89, meta(verdict="needs-changes"), None)
        finding = dict(
            path="src/auth.ts",
            line=42,
            severity="P1",
            category="security",
            title="Invalid Unicode",
            evidence="Lone surrogate: \ud800",
        )
        marker = "<!-- pr-review-findings:v1 " + json.dumps(
            dict(schema_version=1, status="present", findings=[finding]), separators=(",", ":")
        ) + " -->"
        row["body"] = row["body"].replace("<!-- pr-review-meta ", marker + "\n<!-- pr-review-meta ")
        result = run_collect([row])
        self.assertEqual(result["findingCoverage"][0]["status"], "invalid")
        self.assertEqual(result["findingCoverage"][0]["invalid_count"], 1)

    def test_invalid_finding_path_is_diagnostic_not_emitted(self):
        row = comment(9, meta(), prov())
        marker = "<!-- pr-review-findings:v1 " + json.dumps(
            dict(schema_version=1, status="present", findings=[
                dict(path="../outside", line=1, severity="P1", category="correctness",
                     title="Bad path", evidence="Must be rejected.")
            ]),
            separators=(",", ":"),
        ) + " -->"
        row["body"] = row["body"].replace(
            "<!-- pr-review-provenance:",
            marker + "\n<!-- pr-review-provenance:",
        )
        result = run_collect([row])
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["findingCoverage"][0]["status"], "invalid")
        self.assertEqual(result["findingCoverage"][0]["invalid_count"], 1)

    def test_boolean_finding_schema_version_is_invalid(self):
        row = comment(10, meta(), prov())
        marker = '<!-- pr-review-findings:v1 {"schema_version":true,"status":"present","findings":[]} -->'
        row["body"] = row["body"].replace(
            "<!-- pr-review-provenance:",
            marker + "\n<!-- pr-review-provenance:",
        )
        result = run_collect([row])
        self.assertEqual(result["findingCoverage"][0]["status"], "invalid")
        self.assertEqual(result["findingCoverage"][0]["invalid_count"], 1)

    def test_unknown_benchmark_scope_does_not_enter_finding_observations(self):
        row = comment(11, {key: value for key, value in meta().items() if key != "schemaVersion"}, prov())
        marker = "<!-- pr-review-findings:v1 " + json.dumps(
            dict(schema_version=1, status="present", findings=[dict(
                path="src/auth.ts",
                line=42,
                severity="P1",
                category="security",
                title="Authorization bypass",
                evidence="The access check can be skipped.",
            )]),
            separators=(",", ":"),
        ) + " -->"
        row["body"] = row["body"].replace(
            "<!-- pr-review-provenance:",
            marker + "\n<!-- pr-review-provenance:",
        )
        result = run_collect([row])
        self.assertEqual(result["evidence"][0]["benchmark"], None)
        self.assertEqual(result["findingCoverage"][0]["status"], "unknown")
        self.assertEqual(result["findings"], [])

    def test_native_bot_inline_finding_keeps_revision_and_digest_only(self):
        review = native(20, H2, "CHANGES_REQUESTED", login="coderabbitai[bot]")
        inline = dict(
            id=31,
            pull_request_review_id=20,
            user=dict(login="coderabbitai[bot]", type="Bot"),
            commit_id=H2,
            original_commit_id=H1,
            created_at=BEFORE,
            path="src/parser.py",
            side="RIGHT",
            start_side="RIGHT",
            start_line=8,
            line=9,
            body="**BLOCKER · P1 High** — **Reject malformed input**\n\nParser accepts invalid data.",
        )
        result = run_collect([], reviews=[review], inline_comments=[inline])
        finding = result["findings"][0]
        self.assertEqual((finding["reviewer"], finding["head"]), ("coderabbitai[bot]", H2))
        self.assertEqual((finding["path"], finding["start_line"], finding["line"]), ("src/parser.py", 8, 9))
        self.assertEqual((finding["severity"], finding["category"]), ("P1", "unknown"))
        self.assertEqual(result["findingCoverage"][0]["status"], "inline_only")
        self.assertNotIn("Parser accepts invalid data", json.dumps(result))

    def test_native_bot_inline_unpaired_surrogate_is_ignored_without_crashing(self):
        review = native(21, H2, "CHANGES_REQUESTED", login="coderabbitai[bot]")
        inline = dict(
            id=32,
            pull_request_review_id=21,
            user=dict(login="coderabbitai[bot]", type="Bot"),
            commit_id=H2,
            original_commit_id=H2,
            created_at=BEFORE,
            path="src/parser.py",
            side="RIGHT",
            start_side="RIGHT",
            start_line=None,
            line=9,
            body="**BLOCKER · P1 High** — Lone surrogate: \ud800",
        )
        result = run_collect([], reviews=[review], inline_comments=[inline])
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["findingCoverage"][0]["status"], "inline_only")

    def test_native_inline_original_coordinates_use_original_revision(self):
        review = native(21, H1, "CHANGES_REQUESTED", login="coderabbitai[bot]")
        inline = dict(
            id=32,
            pull_request_review_id=21,
            user=dict(login="coderabbitai[bot]", type="Bot"),
            commit_id=H2,
            original_commit_id=H1,
            created_at=BEFORE,
            path="src/parser.py",
            side="RIGHT",
            start_line=14,
            start_side="RIGHT",
            line=15,
            original_line=9,
            original_start_line=8,
            body="**BLOCKER · P1 High** — Parser regression.",
        )
        result = run_collect([], reviews=[review], inline_comments=[inline])
        self.assertEqual(result["findings"][0]["head"], H1)
        self.assertEqual(result["findings"][0]["start_line"], 8)
        self.assertEqual(result["findings"][0]["line"], 9)

        inline["side"] = "LEFT"
        rejected = run_collect([], reviews=[review], inline_comments=[inline])
        self.assertEqual(rejected["findings"], [])

    def test_malformed_revision_metadata_is_rejected_before_row_indexing(self):
        malformed = (
            ("head", ["not-a-head"]),
            ("verdict", None),
            ("verdict", "unknown"),
            ("verdict", ["approved"]),
            ("base", {"ref": "main"}),
            ("baseSha", ["not-a-sha"]),
            ("mode", {"name": "full"}),
            ("round", True),
        )
        for field, value in malformed:
            with self.subTest(field=field, value=value):
                metadata = dict(meta(), **{field: value})
                result = run_collect([comment(50, metadata, prov())])
                self.assertEqual(result["evidence"], [])
                self.assertEqual(
                    result["invalid"],
                    [dict(
                        id=50,
                        actor="custom",
                        submitted=BEFORE,
                        reason="malformed_review_meta",
                    )],
                )

    def test_invalid_report_still_exposes_valid_revision_observation(self):
        metadata = meta(verdict="unsupported")
        result = run_collect([comment(51, metadata, prov(verdict="unsupported"))])
        self.assertEqual(result["evidence"], [])
        self.assertEqual(result["reportRevisionTuples"], [{
            "head": H2, "baseSha": BASE, "baseRef": "main",
        }])

    def test_report_kind_is_preserved_for_integrity_reconciliation(self):
        result = run_collect([
            comment(52, meta(kind="trust-boundary"), prov()),
        ])
        self.assertEqual(result["evidence"][0]["kind"], "trust-boundary")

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
        self.assertEqual(merged["staleApprovals"], [dict(source="comment", id=1)])
        self.assertEqual([(r["source"], r["id"]) for r in merged["finalRevision"]], [("comment", 2), ("review", 4)])
        self.assertEqual([p["head"] for p in merged["priorRevisions"]], [H1])
        self.assertTrue(merged["approvedOnFinal"])
        self.assertEqual({(e["kind"], e.get("context") or e.get("label") or e.get("id")) for e in rec["postMerge"]},
                         {("review", 3), ("status", MOD["GATE_CONTEXT"]), ("label", "review:approved"), ("label", "review:needed")})
        self.assertEqual(rec["missing"], [])
        self.assertEqual(rec["absentGates"], [])

    def test_unapproved_final_revision_with_stale_prior_approval(self):
        ev = self.evidence([comment(1, meta(head=H1), prov(head_sha=H1)),
                            comment(2, meta(verdict="needs-changes"), prov(verdict="needs-changes")),
                            comment(3, meta(), prov(), created=AFTER)])
        rec = reconstruct(ev, [], [])
        self.assertFalse(rec["atMerge"]["approvedOnFinal"])
        self.assertTrue(rec["latest"]["approvedOnFinal"])
        self.assertEqual(rec["atMerge"]["staleApprovals"], [dict(source="comment", id=1)])
        self.assertEqual(rec["changedSinceMerge"], ["approvedOnFinal"])

    def test_missing_evidence_vs_absent_gates_are_separated(self):
        row = comment(1, {k: v for k, v in meta().items() if k != "baseSha"}, prov())
        rec = reconstruct(self.evidence([row, comment(9, "{bad}", None)]), [], [])
        self.assertEqual(
            rec["missing"],
            [
                "custom_review_base_unverified",
                "unparsed_review_1",
                "unparsed_review_9",
            ],
        )
        self.assertEqual(rec["absentGates"], ["review_gate_status_at_merge", "provenance_status_at_merge"])
        # When a gate status exists post-merge, the gate WAS configured, so its absence at merge is in missing
        rec_late = reconstruct(self.evidence([row]), [status(MOD["GATE_CONTEXT"], "success", AFTER)], [])
        self.assertIn("review_gate_status_at_merge", rec_late["missing"])
        self.assertEqual(rec_late["absentGates"], ["provenance_status_at_merge"])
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

    def test_later_unbound_blocker_withholds_older_approval(self):
        approval_time = "2026-01-01T10:00:00Z"
        blocker_time = "2026-01-01T11:00:00Z"
        unbound_meta = meta(verdict="needs-changes")
        unbound_meta.pop("baseSha")
        comments = [
            comment(1, meta(), prov(), created=approval_time),
            comment(
                2,
                unbound_meta,
                prov(verdict="needs-changes"),
                created=blocker_time,
            ),
        ]

        evidence = self.evidence(comments)
        result = reconstruct(evidence, [], [])
        self.assertFalse(result["atMerge"]["approvedOnFinal"])
        self.assertFalse(result["latest"]["approvedOnFinal"])
        self.assertEqual(
            result["latest"]["invalidPublisherComments"],
            [{
                "id": 2,
                "reason": "unbound_review_provenance",
                "submitted": blocker_time,
            }],
        )

        later_approval = comment(
            3,
            meta(),
            prov(),
            created="2026-01-01T12:00:00Z",
        )
        recovered = reconstruct(self.evidence(comments + [later_approval]), [], [])
        self.assertTrue(recovered["atMerge"]["approvedOnFinal"])


class BlockerRegressions(unittest.TestCase):
    def test_provenance_digest_requires_canonical_witness_after_pr_and_base_prefix(self):
        invalid_descriptions = [
            "#7@main | Advisory would fail: sha256:abcdef012345",
            "#8@main | OK v1 sha256:abcdef012345",
            "#7 | OK v1 sha256:abcdef012345",
            "#7@main | failure text OK v1 sha256:abcdef012345",
        ]
        for description in invalid_descriptions:
            with self.subTest(description=description):
                view = MOD["_prov_status_at"](
                    [status(MOD["PROVENANCE_CONTEXT"], "success", BEFORE, description=description)],
                    7,
                    "main",
                    pr_created_at="2026-01-01T00:00:00Z",
                )
                self.assertIsNone(view["digest"])

        valid = MOD["_prov_status_at"](
            [
                status(
                    MOD["PROVENANCE_CONTEXT"],
                    "success",
                    BEFORE,
                    description="#7@main | OK v1 sha256:abcdef012345 | ai_assisted/auto_collected",
                )
            ],
            7,
            "main",
            pr_created_at="2026-01-01T00:00:00Z",
        )
        self.assertEqual(valid["digest"], "abcdef012345")

        unicode_base = "release/" + "😀" * 30
        legacy_display = "release/" + "😀" * 15 + "…"
        legacy = MOD["_prov_status_at"](
            [
                status(
                    MOD["PROVENANCE_CONTEXT"],
                    "success",
                    BEFORE,
                    description=f"#7@{legacy_display} | OK v1 sha256:abcdef012345",
                )
            ],
            7,
            unicode_base,
            pr_created_at="2026-01-01T00:00:00Z",
        )
        self.assertEqual(legacy["digest"], "abcdef012345")

    def test_provenance_witness_is_bounded_to_pr_lifetime_and_cutoff(self):
        own = status(
            MOD["PROVENANCE_CONTEXT"],
            "success",
            "2026-01-01T13:00:00Z",
            description="#7@main | OK v1 sha256:abcdef012345",
        )
        peer_after = status(
            MOD["PROVENANCE_CONTEXT"],
            "success",
            "2026-01-03T01:00:00Z",
            number=8,
            description="#8@main | OK v1 sha256:abcdef012345",
        )
        bounded = MOD["_prov_status_at"](
            [own, peer_after],
            7,
            "main",
            until="2026-01-03T00:00:00Z",
            pr_created_at="2026-01-01T12:00:00Z",
        )
        self.assertEqual(bounded["digest"], "abcdef012345")

        before_pr = dict(own, created_at="2026-01-01T11:59:59Z")
        self.assertIsNone(
            MOD["_prov_status_at"](
                [before_pr],
                7,
                "main",
                pr_created_at="2026-01-01T12:00:00Z",
            )
        )
        malformed_time = dict(own, created_at="yesterday")
        self.assertIsNone(
            MOD["_prov_status_at"](
                [malformed_time],
                7,
                "main",
                pr_created_at="2026-01-01T12:00:00Z",
            )
        )

    def test_hashed_base_status_prefix_is_exactly_bound_to_full_base_ref(self):
        import hashlib

        base_ref = "release/" + "x" * 120
        base_hash = hashlib.sha256(base_ref.encode("utf-8")).hexdigest()[:12]
        prefix = f"#{7}@{base_ref[:15]}…~{base_hash} | "
        valid = status(
            MOD["PROVENANCE_CONTEXT"],
            "success",
            BEFORE,
            description=prefix + "OK v1 sha256:abcdef012345",
        )
        view = MOD["_prov_status_at"](
            [valid],
            7,
            base_ref,
            pr_created_at="2026-01-01T00:00:00Z",
        )
        self.assertEqual(view["digest"], "abcdef012345")
        wrong_hash = dict(valid, description=prefix.replace(base_hash, "0" * 12)
                          + "OK v1 sha256:abcdef012345")
        self.assertIsNone(
            MOD["_prov_status_at"](
                [wrong_hash],
                7,
                base_ref,
                pr_created_at="2026-01-01T00:00:00Z",
            )["digest"]
        )

    def test_blocker1_wrong_publisher_and_prefixless_statuses_are_ignored(self):
        ev = run_collect([comment(1, meta(), prov())])
        statuses = [
            status(MOD["GATE_CONTEXT"], "success", "2026-01-01T08:00:00Z", sid=1),
            status(MOD["GATE_CONTEXT"], "failure", "2026-01-01T09:00:00Z", sid=2, creator="spoofed-bot[bot]"),
            status(MOD["GATE_CONTEXT"], "failure", "2026-01-01T09:30:00Z", sid=3, description="no prefix at all"),
            status(MOD["PROVENANCE_CONTEXT"], "success", "2026-01-01T08:00:00Z", text="OK v1 sha256:abcdef012345", sid=4),
            status(MOD["PROVENANCE_CONTEXT"], "failure", "2026-01-01T09:00:00Z", text="spoof", sid=5, creator="other[bot]"),
            status(MOD["GATE_CONTEXT"], "pending", AFTER, sid=6, creator="spoofed-bot[bot]"),
        ]
        rec = reconstruct(ev, statuses, [])
        self.assertEqual(rec["atMerge"]["gate"]["state"], "success")
        self.assertEqual(rec["atMerge"]["provenance"]["state"], "success")
        self.assertEqual(rec["atMerge"]["provenance"]["digest"], "abcdef012345")
        self.assertEqual(rec["postMerge"], [])

    def test_blocker1_shared_head_invalidation_supersedes_earlier_peer_success(self):
        ev = run_collect([comment(1, meta(), prov())])
        statuses = [
            status(MOD["PROVENANCE_CONTEXT"], "success", "2026-01-01T08:00:00Z", number=7,
                   text="OK v1 sha256:abcdef012345", sid=1),
            status(MOD["PROVENANCE_CONTEXT"], "pending", "2026-01-01T09:00:00Z", number=99, base="",
                   text="Evaluating PR provenance...", sid=2),
        ]
        rec = reconstruct(ev, statuses, [])
        p = rec["atMerge"]["provenance"]
        self.assertEqual(p["state"], "pending")
        self.assertIsNone(p["digest"])
        self.assertTrue(p["supersededByOtherPr"])
        self.assertEqual(p["witness"]["digest"], "abcdef012345")

    def test_blocker1_shared_head_peer_witness_uses_own_digest_when_primary_succeeds(self):
        ev = run_collect([comment(1, meta(), prov())])
        statuses = [
            status(MOD["PROVENANCE_CONTEXT"], "pending", "2026-01-01T08:00:00Z", number=7,
                   text="OK v1 sha256:111111111111", sid=1),
            status(MOD["PROVENANCE_CONTEXT"], "success", "2026-01-01T08:01:00Z", number=8,
                   text="OK v1 sha256:222222222222", sid=2),
        ]
        rec = reconstruct(ev, statuses, [])
        p = rec["atMerge"]["provenance"]
        self.assertEqual(p["state"], "success")
        self.assertEqual(p["digest"], "111111111111")
        # Another PR's exemption must never be credited to this PR
        exempt_other = [
            status(MOD["PROVENANCE_CONTEXT"], "success", "2026-01-01T08:01:00Z", number=8,
                   text="Exempt: automated bot PR", sid=2),
        ]
        self.assertEqual(reconstruct(ev, exempt_other, [])["exemptions"], [])

    def test_blocker1_three_pr_shared_head_peer_witness_chain_finalizes_on_same_run(self):
        ev = run_collect([comment(1, meta(), prov())])
        statuses = [
            status(
                MOD["PROVENANCE_CONTEXT"],
                "pending",
                "2026-01-01T08:00:00Z",
                number=7,
                text="OK v1 sha256:111111111111",
                sid=1,
            ),
            status(
                MOD["PROVENANCE_CONTEXT"],
                "pending",
                "2026-01-01T08:01:00Z",
                number=8,
                text="OK v1 sha256:222222222222",
                sid=2,
            ),
            status(
                MOD["PROVENANCE_CONTEXT"],
                "pending",
                "2026-01-01T08:02:00Z",
                number=9,
                base="release",
                text="OK v1 sha256:333333333333",
                sid=3,
            ),
            status(
                MOD["PROVENANCE_CONTEXT"],
                "success",
                "2026-01-01T08:03:00Z",
                number=9,
                base="release",
                text="OK v1 sha256:333333333333",
                sid=4,
            ),
        ]
        result = reconstruct(ev, statuses, [])["atMerge"]["provenance"]
        self.assertEqual(result["digest"], "111111111111")
        self.assertTrue(result["witnessFinalized"])

        different_run = [dict(row) for row in statuses]
        different_run[2]["target_url"] = "https://github.com/mv2sa/example/actions/runs/2"
        self.assertIsNone(reconstruct(ev, different_run, [])["atMerge"]["provenance"]["digest"])

        malformed_peer = [dict(row) for row in statuses]
        malformed_peer[1]["description"] = "#8@main | advisory OK v1 sha256:222222222222"
        self.assertIsNone(reconstruct(ev, malformed_peer, [])["atMerge"]["provenance"]["digest"])

    def test_blocker2_post_merge_dismissal_restores_merge_time_approval(self):
        ev = run_collect([], reviews=[native(10, H2, state="DISMISSED", at="2026-01-01T08:00:00Z")])
        events = [dict(event="review_dismissed", created_at=AFTER,
                       dismissed_review=dict(review_id=10, state="approved"))]
        rec = reconstruct(ev, [], events)
        self.assertTrue(rec["atMerge"]["approvedOnFinal"])
        self.assertFalse(rec["latest"]["approvedOnFinal"])
        self.assertEqual(rec["changedSinceMerge"], ["approvedOnFinal"])
        self.assertEqual(rec["postMerge"][0]["kind"], "review_dismissed")

    def test_edited_later_blocker_withholds_current_and_merge_time_approval(self):
        blocker_created = "2026-01-01T18:00:00Z"
        blocker = comment(
            2,
            meta(verdict="needs-changes"),
            prov(verdict="needs-changes"),
            created=blocker_created,
        )
        blocker["_graphql_last_edited_at"] = blocker_created
        evidence = run_collect([
            comment(1, meta(), prov(), created=BEFORE),
            blocker,
        ])
        reconstruction = reconstruct(evidence, [], [])
        self.assertFalse(reconstruction["latest"]["approvedOnFinal"])
        self.assertFalse(reconstruction["atMerge"]["approvedOnFinal"])
        self.assertEqual(
            reconstruction["atMerge"]["invalidPublisherComments"][0]["reason"],
            "edited_publisher_comment",
        )

    def test_edited_non_report_dispatch_receipt_is_not_an_approval_blocker(self):
        receipt = {
            "id": 20,
            "node_id": "IC_kw_20",
            "created_at": BEFORE,
            "updated_at": "2026-01-01T12:01:00Z",
            "user": {"login": REVIEW_BOT},
            "body": (
                "<!-- mv2sa-dispatch:123:7:v1:custom:"
                + ("a" * 64)
                + " -->\nDispatch recorded."
            ),
            "_graphql_last_edited_at": "2026-01-01T12:01:00Z",
        }
        evidence = run_collect([receipt])
        self.assertEqual(evidence["evidence"], [])
        self.assertEqual(evidence["invalid"], [])

    def test_unparseable_later_publisher_report_withholds_older_approval(self):
        malformed = comment(
            3,
            "{not-json}",
            None,
            created="2026-01-01T18:00:00Z",
        )
        evidence = run_collect([
            comment(1, meta(), prov(), created=BEFORE),
            malformed,
        ])
        reconstruction = reconstruct(evidence, [], [])
        self.assertFalse(reconstruction["latest"]["approvedOnFinal"])
        self.assertFalse(reconstruction["atMerge"]["approvedOnFinal"])

    def test_earlier_malformed_report_does_not_suppress_newer_verified_approval(self):
        malformed = comment(
            3,
            "{not-json}",
            None,
            created="2026-01-01T10:00:00Z",
        )
        evidence = run_collect([
            malformed,
            comment(1, meta(), prov(), created=BEFORE),
        ])
        reconstruction = reconstruct(evidence, [], [])
        self.assertTrue(reconstruction["latest"]["approvedOnFinal"])
        self.assertTrue(reconstruction["atMerge"]["approvedOnFinal"])
        self.assertEqual(len(reconstruction["latest"]["invalidPublisherComments"]), 1)
        self.assertEqual(len(reconstruction["atMerge"]["invalidPublisherComments"]), 1)

    def test_post_merge_edit_keeps_merge_time_state_conservative(self):
        edited = comment(4, meta(), prov(), created=BEFORE)
        edited["updated_at"] = AFTER
        edited["_graphql_last_edited_at"] = AFTER
        evidence = run_collect([
            comment(1, meta(), prov(), created=BEFORE),
            edited,
        ])
        reconstruction = reconstruct(evidence, [], [])
        self.assertFalse(reconstruction["atMerge"]["approvedOnFinal"])
        self.assertFalse(reconstruction["latest"]["approvedOnFinal"])
        self.assertEqual(len(reconstruction["atMerge"]["invalidPublisherComments"]), 1)
        self.assertEqual(
            reconstruction["atMerge"]["invalidPublisherComments"][0]["editedAt"],
            AFTER,
        )
        self.assertEqual(
            reconstruction["latest"]["invalidPublisherComments"][0]["editedAt"],
            AFTER,
        )

    def test_post_merge_edit_of_pre_merge_blocker_stays_unresolved_at_merge(self):
        blocker = comment(
            4,
            meta(verdict="needs-changes"),
            prov(verdict="needs-changes"),
            created="2026-01-01T18:00:00Z",
        )
        blocker["updated_at"] = AFTER
        blocker["_graphql_last_edited_at"] = AFTER
        evidence = run_collect([
            comment(1, meta(), prov(), created=BEFORE),
            blocker,
        ])
        reconstruction = reconstruct(evidence, [], [])
        self.assertFalse(reconstruction["atMerge"]["approvedOnFinal"])
        self.assertFalse(reconstruction["latest"]["approvedOnFinal"])
        self.assertEqual(len(reconstruction["atMerge"]["invalidPublisherComments"]), 1)
        self.assertEqual(
            reconstruction["atMerge"]["invalidPublisherComments"][0]["editedAt"],
            AFTER,
        )

    def test_advisory_and_benchmark_approvals_cannot_clear_invalid_reports(self):
        malformed = comment(
            2,
            "{not-json}",
            None,
            created="2026-01-01T18:00:00Z",
        )
        later_advisory = comment(
            3,
            meta(),
            prov(),
            created="2026-01-01T20:00:00Z",
            marker="advisory",
        )
        later_benchmark = comment(
            4,
            meta(benchmark=True),
            prov(),
            created="2026-01-01T20:00:00Z",
        )
        for later in (later_advisory, later_benchmark):
            with self.subTest(comment_id=later["id"]):
                evidence = run_collect([
                    comment(1, meta(), prov(), created=BEFORE),
                    malformed,
                    later,
                ])
                reconstruction = reconstruct(evidence, [], [])
                self.assertFalse(reconstruction["latest"]["approvedOnFinal"])
                self.assertFalse(reconstruction["atMerge"]["approvedOnFinal"])

    def test_missing_or_truncated_later_report_metadata_withholds_approval(self):
        malformed_bodies = (
            "<h3>Code Review Summary</h3>\nreview finished without metadata",
            "<h3>Code Review Summary</h3>\n<!-- pr-review-meta {\"head\":",
            "<h3>Code Review Summary</h3>\n<!-- pr-review-meta [\"approved\"] -->",
        )
        for body in malformed_bodies:
            with self.subTest(body=body):
                malformed = comment(3, meta(), prov(), created="2026-01-01T18:00:00Z")
                malformed["body"] = body
                evidence = run_collect([
                    comment(1, meta(), prov(), created=BEFORE),
                    malformed,
                ])
                reconstruction = reconstruct(evidence, [], [])
                self.assertFalse(reconstruction["latest"]["approvedOnFinal"])
                self.assertFalse(reconstruction["atMerge"]["approvedOnFinal"])
                self.assertEqual(
                    reconstruction["atMerge"]["invalidPublisherComments"][0]["reason"],
                    "malformed_review_meta",
                )

    def test_post_merge_invalid_report_is_excluded_from_merge_time_view(self):
        malformed = comment(4, "{not-json}", None, created=AFTER)
        evidence = run_collect([
            comment(1, meta(), prov(), created=BEFORE),
            malformed,
        ])
        reconstruction = reconstruct(evidence, [], [])
        self.assertTrue(reconstruction["atMerge"]["approvedOnFinal"])
        self.assertFalse(reconstruction["latest"]["approvedOnFinal"])
        self.assertEqual(reconstruction["atMerge"]["invalidPublisherComments"], [])
        self.assertEqual(len(reconstruction["latest"]["invalidPublisherComments"]), 1)

    def test_blocker2_undated_dismissal_and_base_change_mark_unknown_and_incomplete(self):
        # Undated dismissal
        ev_d = run_collect([], reviews=[native(10, H2, state="DISMISSED", at=BEFORE)])
        ev_d["number"] = 7
        rec_d = reconstruct(ev_d, [], [])
        self.assertIn("undated_dismissed_review_10", rec_d["missing"])
        rep_d = report([(ev_d, rec_d)])
        self.assertTrue(rep_d["incomplete"])
        self.assertEqual(rep_d["reconstructionGaps"], [dict(pr=f"mv2sa/example#7@{H2[:7]}", gap="undated_dismissed_review_10")])

        # Post-merge base_ref_changed makes merge-time custom base binding unknown
        ev_b = run_collect([comment(1, meta(), prov(), created=BEFORE)])
        ev_b["number"] = 7
        rec_b = reconstruct(ev_b, [], [dict(event="base_ref_changed", created_at=AFTER)])
        self.assertIsNone(rec_b["atMerge"]["finalRevision"][0]["current"])
        self.assertFalse(rec_b["atMerge"]["approvedOnFinal"])
        self.assertIn("merge_base_unverified", rec_b["missing"])
        self.assertEqual(rec_b["postMerge"][0]["kind"], "base_ref_changed")

        # Pre-merge base_ref_changed after review makes that review stale at merge
        rec_pre = reconstruct(ev_b, [], [dict(event="base_ref_changed", created_at="2026-01-01T18:00:00Z")])
        self.assertIs(rec_pre["atMerge"]["finalRevision"][0]["current"], False)
        self.assertFalse(rec_pre["atMerge"]["approvedOnFinal"])

    def test_blocker3_unverified_custom_and_comment_only_reviews_do_not_grant_or_clear_decisions(self):
        # Unverified custom review (missing baseSha -> current is None) cannot approve
        ev_unv = run_collect([comment(1, {k: v for k, v in meta().items() if k != "baseSha"}, prov())])
        self.assertFalse(reconstruct(ev_unv, [], [])["atMerge"]["approvedOnFinal"])

        # COMMENTED follow-up by same bot must not erase its earlier CHANGES_REQUESTED
        ev_comm = run_collect(
            [comment(1, meta(), prov(), created="2026-01-01T05:00:00Z")],
            reviews=[
                native(10, H2, state="CHANGES_REQUESTED", at="2026-01-01T06:00:00Z", login="coderabbitai[bot]"),
                native(11, H2, state="COMMENTED", at="2026-01-01T07:00:00Z", login="coderabbitai[bot]"),
            ],
        )
        rec = reconstruct(ev_comm, [], [])
        self.assertFalse(rec["atMerge"]["approvedOnFinal"])
        self.assertEqual(len(rec["atMerge"]["finalRevision"]), 3)

    def test_unknown_base_same_head_blocker_withholds_an_older_approval(self):
        blocking = comment(
            2,
            meta(verdict="needs-changes", base=None, baseSha=None),
            None,
            created="2026-01-01T18:00:00Z",
        )
        evidence = run_collect([
            comment(1, meta(), prov(), created=BEFORE),
            blocking,
        ])
        reconstruction = reconstruct(evidence, [], [])
        for name, view in (
            ("latest", reconstruction["latest"]),
            ("atMerge", reconstruction["atMerge"]),
        ):
            with self.subTest(view=name):
                blocker = next(row for row in view["finalRevision"] if row["id"] == 2)
                self.assertIsNone(blocker["current"])
                self.assertEqual(blocker["state"], "needs-changes")
                self.assertFalse(view["approvedOnFinal"])

    def test_blocker4_spell_decomposer_inline_wrapper_is_not_native_review(self):
        wrapper = native(
            50, H2, state="COMMENTED", at=BEFORE, login="spell-decomposer[bot]",
            body=f"Spell Decomposer attached 2 inline blocker annotation(s) for HEAD `{H2[:7]}`.",
        )
        ev = run_collect([comment(1, meta(), prov(), user="spell-decomposer[bot]")],
                         reviews=[wrapper], review_bot="spell-decomposer[bot]")
        ev["number"] = 7
        self.assertEqual(len(ev["evidence"]), 1)
        self.assertEqual(len(ev["hostedWrappers"]), 1)
        out = report([(ev, reconstruct(ev, [], []))])
        self.assertEqual(out["pairs"]["matched"], [])
        self.assertEqual(out["pairs"]["customOnly"], [f"mv2sa/example#7@{H2[:7]}"])

        # Wrapper alone (no summary) must not count as coverage
        ev_only = run_collect([], reviews=[wrapper], review_bot="spell-decomposer[bot]")
        ev_only["number"] = 8
        out_only = report([(ev_only, reconstruct(ev_only, [], []))])
        self.assertEqual(out_only["finalCoverage"]["uncovered"], [f"mv2sa/example#8@{H2[:7]}"])

    def test_blocker5_central_reviewer_resolution_and_unverified_gap(self):
        self.assertEqual(resolve_review_bot("mv2sa/a", "spell-decomposer[bot]"),
                         dict(status="configured", login="spell-decomposer[bot]", source="cli"))
        self.assertEqual(resolve_review_bot("mv2sa/a", "github-actions[bot]")["status"],
                         "unverified")
        wf_yml = base64.b64encode(b"uses: mv2sa/.github/.github/workflows/pr-intake.yml@sha\nwith:\n  review-bot-login: spell-decomposer[bot]\n").decode()
        with patch("subprocess.check_output", side_effect=[
            json.dumps([dict(name="pr-intake.yml")]),
            json.dumps(dict(content=wf_yml)),
        ]):
            self.assertEqual(resolve_review_bot("mv2sa/a")["login"], "spell-decomposer[bot]")
        # Client ID set without verified login and no successful central run -> unverified attribution gap
        with patch("subprocess.check_output", side_effect=[
            json.dumps([]),
            json.dumps(dict(variables=[dict(name="CENTRAL_REVIEW_APP_CLIENT_ID", value="Iv23abc")])),
            json.dumps(dict(workflow_runs=[])),
        ]):
            central = resolve_review_bot("mv2sa/a")
        self.assertEqual(central["status"], "unverified")
        self.assertIsNone(central["login"])
        ev = run_collect([comment(1, meta(), prov())])
        ev["number"] = 7
        rep = report([(ev, reconstruct(ev, [], []))], central_reviewer=central)
        self.assertTrue(rep["incomplete"])
        self.assertEqual(rep["centralReviewer"]["reason"], "central_app_client_id_without_verified_login")
        # Config lookup error -> unverified
        with patch("subprocess.check_output", side_effect=[json.dumps([]), subprocess.CalledProcessError(1, "gh")]):
            self.assertEqual(resolve_review_bot("mv2sa/a")["status"], "unverified")

    def test_single_pr_cli_resolves_default_publisher_and_surfaces_identity_gap(self):
        globals_ = MOD["main"].__globals__
        calls = []
        output = {}

        def collect_for_bot(repo, number, review_bot):
            calls.append((repo, number, review_bot))
            return dict(repo=repo, number=number, evidence=[])

        def capture_print(value, **_kwargs):
            output["json"] = value

        for central, expected_gap in (
            (
                dict(
                    status="configured",
                    login="spell-decomposer[bot]",
                    source="repo_workflow",
                ),
                None,
            ),
            (
                dict(
                    status="unverified",
                    login=None,
                    source="central_variable",
                    reason="central_app_client_id_without_verified_login",
                ),
                "central_reviewer_identity_unverified",
            ),
        ):
            with self.subTest(status=central["status"]):
                calls.clear()
                output.clear()
                with patch.dict(
                    globals_,
                    {
                        "resolve_review_bot": lambda _repo, _login, central=central: central,
                        "collect": collect_for_bot,
                    },
                ), patch("sys.argv", ["review-evidence.py", "mv2sa/example", "7"]), patch(
                    "builtins.print", capture_print
                ):
                    MOD["main"]()
                result = json.loads(output["json"])
                self.assertEqual(calls, [("mv2sa/example", 7, central["login"])])
                self.assertEqual(result["centralReviewer"], central)
                if expected_gap:
                    self.assertEqual(result["evidenceGaps"], [expected_gap])
                    self.assertTrue(result["incomplete"])
                else:
                    self.assertNotIn("evidenceGaps", result)

    def test_blocker6_and_7_invalid_unverified_and_stale_gaps_propagate_to_report(self):
        # Conflict in route evidence is not credited as modelKnown
        ev_c = run_collect([comment(1, meta(succeededModel="azure/sol"), prov())])
        ev_c["number"] = 1
        rep_c = report([(ev_c, reconstruct(ev_c, [], []))])
        self.assertEqual(rep_c["clients"]["custom"]["modelKnown"], 0)
        self.assertEqual(rep_c["clients"]["custom"]["effortKnown"], 0)
        self.assertTrue(rep_c["incomplete"])

        # Native review + unreadable custom marker -> incomplete: True
        ev_bad = run_collect([comment(9, "{bad}", None)], reviews=[native(2, H2)])
        ev_bad["number"] = 2
        rep_bad = report([(ev_bad, reconstruct(ev_bad, [], []))])
        self.assertEqual(rep_bad["invalidEvidence"], [dict(pr=f"mv2sa/example#2@{H2[:7]}", id=9, reason="malformed_review_meta")])
        self.assertTrue(rep_bad["incomplete"])

        # Native review + base-unverified custom review -> NOT matched, flagged in baseUnverified + incomplete
        ev_unv = run_collect([comment(1, {k: v for k, v in meta().items() if k != "baseSha"}, prov())],
                             reviews=[native(2, H2)])
        ev_unv["number"] = 3
        rep_unv = report([(ev_unv, reconstruct(ev_unv, [], []))])
        self.assertEqual(rep_unv["pairs"]["matched"], [])
        self.assertEqual(rep_unv["pairs"]["unverified"], [f"mv2sa/example#3@{H2[:7]}"])
        self.assertEqual(rep_unv["finalCoverage"]["baseUnverified"], [f"mv2sa/example#3@{H2[:7]}"])
        self.assertTrue(rep_unv["incomplete"])

        # Native review + stale custom review -> nativeOnly (not matched)
        ev_stale = run_collect([comment(1, meta(baseSha="a" * 40), prov())], reviews=[native(2, H2)])
        ev_stale["number"] = 4
        rep_stale = report([(ev_stale, reconstruct(ev_stale, [], []))])
        self.assertEqual(rep_stale["pairs"]["matched"], [])
        self.assertEqual(rep_stale["pairs"]["nativeOnly"], [f"mv2sa/example#4@{H2[:7]}"])


class Round2Regressions(unittest.TestCase):
    def test_r2_blocker1_malformed_nested_attempt_does_not_abort_report(self):
        bad_prov = prov(attempts=[dict(provider="azure", model="sol", effort="xhigh", outcome="failed",
                                       failure_category=["unhashable"], http_status=429, exit_code=1)])
        ev_bad = run_collect([comment(1, meta(), bad_prov)])
        ev_bad["number"] = 1
        self.assertEqual(ev_bad["evidence"][0]["provenance"], "malformed")
        ev_good = run_collect([comment(2, meta(), prov())])
        ev_good["number"] = 2
        out = report([(ev_bad, reconstruct(ev_bad, [], [])), (ev_good, reconstruct(ev_good, [], []))])
        self.assertEqual(out["prs"], 2)
        self.assertEqual(out["clients"]["custom"]["modelKnown"], 1)
        self.assertEqual(out["clients"]["custom"]["provenanceMissing"], 1)
        self.assertTrue(out["incomplete"])
        # Non-int http_status (including bool) also marks malformed
        self.assertEqual(route(prov(attempts=[dict(provider="a", model="b", effort="low", outcome="failed",
                                                   http_status=True)]), meta())["status"], "malformed")

    def test_r2_blocker2_interrupted_peer_witness_not_activated_and_exempt_branch_not_exemption(self):
        ev = run_collect([comment(1, meta(), prov())])
        # Interrupted run 1 leaves pending peer witness; unrelated run 2 posts advisory success
        statuses = [
            status(MOD["PROVENANCE_CONTEXT"], "pending", "2026-01-01T08:00:00Z", number=7,
                   text="OK v1 sha256:111111111111", sid=1, target_url="https://github.com/mv2sa/example/actions/runs/1"),
            status(MOD["PROVENANCE_CONTEXT"], "pending", "2026-01-01T09:00:00Z", number=8, base="",
                   text="Evaluating PR provenance...", sid=2, target_url="https://github.com/mv2sa/example/actions/runs/2"),
            status(MOD["PROVENANCE_CONTEXT"], "success", "2026-01-01T09:01:00Z", number=8,
                   text="Advisory (would fail): missing", sid=3, target_url="https://github.com/mv2sa/example/actions/runs/2"),
        ]
        rec = reconstruct(ev, statuses, [])
        p = rec["atMerge"]["provenance"]
        self.assertEqual(p["state"], "success")
        self.assertIsNone(p["digest"])
        self.assertFalse(p["witnessFinalized"])
        self.assertEqual(p["witness"]["digest"], "111111111111")
        self.assertIn("provenance_witness_unfinalized", rec["missing"])
        rep = report([(ev, rec)])
        self.assertTrue(rep["incomplete"])
        self.assertEqual(rep["reconstructionGaps"],
                         [dict(pr=f"mv2sa/example#7@{H2[:7]}", gap="provenance_witness_unfinalized")])

        # Base branch containing "Exempt" must not trigger exemption
        ev_ex = run_collect([comment(1, meta(), prov())], pr_extra=dict(base=dict(ref="release/Exempt", sha=BASE)))
        st_ex = status(MOD["PROVENANCE_CONTEXT"], "success", BEFORE, number=7, base="release/Exempt",
                       text="OK v1 sha256:abcdef012345 | ai_assisted/auto_collected")
        self.assertEqual(reconstruct(ev_ex, [st_ex], [])["exemptions"], [])

    def test_r2_blocker3_same_ref_sha_drift_and_unknown_merge_base_no_gate_wildcard(self):
        # Same-ref SHA drift: pr.base.sha moved to DRIFT, but mergeBaseSha was BASE -> valid at merge, stale in latest
        drift = "d" * 40
        ev_drift = run_collect([comment(1, meta(baseSha=BASE), prov())],
                               pr_extra=dict(base=dict(ref="main", sha=drift)), merge_base_sha=BASE)
        rec_drift = reconstruct(ev_drift, [], [])
        self.assertIs(rec_drift["atMerge"]["finalRevision"][0]["current"], True)
        self.assertTrue(rec_drift["atMerge"]["approvedOnFinal"])
        self.assertIs(rec_drift["latest"]["finalRevision"][0]["current"], False)

        # Without historical mergeBaseSha, latest pr.base.sha must NOT certify merge-time custom binding
        ev_no_mb = run_collect([comment(1, meta(baseSha=BASE), prov())], merge_base_sha=None)
        rec_no_mb = reconstruct(ev_no_mb, [], [])
        self.assertIsNone(rec_no_mb["atMerge"]["finalRevision"][0]["current"])
        self.assertFalse(rec_no_mb["atMerge"]["approvedOnFinal"])
        self.assertIn("merge_base_unverified", rec_no_mb["missing"])

        # Unknown merge base (post-merge base_ref_changed) with gate statuses for multiple targets -> gate is None
        ev_multi = run_collect([comment(1, meta(), prov())])
        statuses = [
            status(MOD["GATE_CONTEXT"], "success", "2026-01-01T07:00:00Z", number=7, base="dev", sid=1),
            status(MOD["GATE_CONTEXT"], "failure", "2026-01-01T08:00:00Z", number=7, base="main", sid=2),
        ]
        rec_multi = reconstruct(ev_multi, statuses, [dict(event="base_ref_changed", created_at=AFTER)])
        self.assertIsNone(rec_multi["atMerge"]["gate"])

    def test_r2_blocker4_unresolved_dismissals_withhold_approval_and_do_not_count_as_coverage(self):
        # Bot A approved, Bot B dismissed on final head at unknown time -> withhold positive approval
        ev_undated = run_collect([], reviews=[
            native(1, H2, state="APPROVED", at=BEFORE, login="copilot-pull-request-reviewer[bot]"),
            native(2, H2, state="DISMISSED", at=BEFORE, login="coderabbitai[bot]"),
        ])
        self.assertFalse(reconstruct(ev_undated, [], [])["atMerge"]["approvedOnFinal"])

        # Post-merge dismissal with unknown prior state -> withholds approval and does not count as verified coverage
        ev_unk = run_collect([], reviews=[
            native(1, H2, state="APPROVED", at=BEFORE, login="copilot-pull-request-reviewer[bot]"),
            native(2, H2, state="DISMISSED", at=BEFORE, login="coderabbitai[bot]"),
        ])
        events_unk = [dict(event="review_dismissed", created_at=AFTER,
                           dismissed_review=dict(review_id=2, state=None))]
        rec_unk = reconstruct(ev_unk, [], events_unk)
        self.assertFalse(rec_unk["atMerge"]["approvedOnFinal"])
        self.assertIn("dismissed_review_state_unknown_2", rec_unk["missing"])

        ev_only_unk = run_collect([], reviews=[native(2, H2, state="DISMISSED", at=BEFORE, login="coderabbitai[bot]")])
        ev_only_unk["number"] = 7
        rep_only_unk = report([(ev_only_unk, reconstruct(ev_only_unk, [], events_unk))])
        self.assertEqual(rep_only_unk["finalCoverage"]["uncovered"], [f"mv2sa/example#7@{H2[:7]}"])
        self.assertTrue(rep_only_unk["incomplete"])

    def test_r2_blocker5_central_only_run_resolution_and_unresolved_wrapper_excluded(self):
        # Central-only deployment: resolves from main run log ONLY when client-id matches current App
        matching_log = (
            "Discover PRs needing custom review\tMint read-only GitHub App token across installed repositories\t"
            "2026-12-30T05:56:24Z   client-id: Iv23abc\n"
            "Discover PRs needing custom review\tScan installed repositories for /review requests\t"
            "2026-12-30T05:56:25Z   REVIEW_BOT_LOGIN: spell-decomposer[bot]\n"
        )
        with patch("subprocess.check_output", side_effect=[
            json.dumps([]),
            json.dumps(dict(variables=[dict(name="CENTRAL_REVIEW_APP_CLIENT_ID", value="Iv23abc")])),
            json.dumps(dict(workflow_runs=[dict(id=555, conclusion="success")])),
            json.dumps(dict(jobs=[dict(id=777, name="Discover PRs needing custom review")])),
            matching_log,
        ]):
            central = resolve_review_bot("mv2sa/example")
        self.assertEqual(central, dict(status="configured", login="spell-decomposer[bot]",
                                       source="central_workflow_run:555"))

        # Previous App's run must NOT be trusted after CENTRAL_REVIEW_APP_CLIENT_ID rotates
        stale_log = (
            "Discover PRs needing custom review\tMint read-only GitHub App token across installed repositories\t"
            "2026-12-30T05:56:24Z   client-id: Iv23OLD\n"
            "Discover PRs needing custom review\tScan installed repositories for /review requests\t"
            "2026-12-30T05:56:25Z   REVIEW_BOT_LOGIN: old-bot[bot]\n"
        )
        with patch("subprocess.check_output", side_effect=[
            json.dumps([]),
            json.dumps(dict(variables=[dict(name="CENTRAL_REVIEW_APP_CLIENT_ID", value="Iv23NEW")])),
            json.dumps(dict(workflow_runs=[dict(id=554, conclusion="success")])),
            json.dumps(dict(jobs=[dict(id=776, name="Discover PRs needing custom review")])),
            stale_log,
        ]):
            stale_central = resolve_review_bot("mv2sa/example")
        self.assertEqual(stale_central["status"], "unverified")
        self.assertIsNone(stale_central["login"])

        # Even if identity is unavailable (review_bot=None), Spell Decomposer wrapper is kept out of native coverage
        wrapper = native(
            50, H2, state="COMMENTED", at=BEFORE, login="spell-decomposer[bot]",
            body=f"Spell Decomposer attached 2 inline blocker annotation(s) for HEAD `{H2[:7]}`.",
        )
        ev = run_collect([], reviews=[wrapper], review_bot=None)
        ev["number"] = 7
        self.assertEqual(ev["evidence"], [])
        self.assertEqual(len(ev["unresolvedWrappers"]), 1)
        out = report([(ev, reconstruct(ev, [], []))])
        self.assertEqual(out["finalCoverage"]["uncovered"], [f"mv2sa/example#7@{H2[:7]}"])

    def test_r2_blocker6_late_gate_status_propagates_to_report_incomplete(self):
        full = prov(configured=[], attempts=[dict(provider="openai", model="astra", effort="medium", outcome="succeeded")])
        ev = run_collect([comment(1, meta(), full)])
        ev["number"] = 7
        # Absent gate (never configured) -> complete
        rep_absent = report([(ev, reconstruct(ev, [], []))])
        self.assertFalse(rep_absent["incomplete"])
        self.assertEqual(rep_absent["reconstructionGaps"], [])
        # Configured gate first observed post-merge -> missing at merge -> incomplete in report
        rec_late = reconstruct(ev, [status(MOD["GATE_CONTEXT"], "success", AFTER)], [])
        rep_late = report([(ev, rec_late)])
        self.assertTrue(rep_late["incomplete"])
        self.assertEqual(rep_late["reconstructionGaps"],
                         [dict(pr=f"mv2sa/example#7@{H2[:7]}", gap="review_gate_status_at_merge")])

    def test_r3_blocker3_at_merge_distinguishes_squash_vs_multicommit_rebase(self):
        at_merge_fn = MOD["at_merge"]
        pr_base = dict(head=dict(sha=H2), base=dict(sha=BASE, ref="main"), labels=[], state="closed",
                       merged_at=MERGED, merge_commit_sha="m" * 40, user=dict(type="User"), body="", commits=3)
        custom_c = comment(1, meta(baseSha=BASE), prov())

        # 1. Multi-commit squash merge: 1 parent == pr.base.sha -> verified
        with patch("subprocess.check_output", side_effect=[
            json.dumps(pr_base), "[]", "[]", json.dumps([[custom_c]]),
            comment_edit_status_payload([custom_c]),
            json.dumps(dict(parents=[dict(sha=BASE)])), "[]", "[]",
        ]):
            sq = at_merge_fn("mv2sa/example", 7, review_bot=REVIEW_BOT)
        self.assertEqual(sq["mergeBaseSha"], BASE)
        self.assertIs(sq["reconstruction"]["atMerge"]["finalRevision"][0]["current"], True)
        self.assertTrue(sq["reconstruction"]["atMerge"]["approvedOnFinal"])

        # 2. Multi-commit rebase merge: 1 parent is previous rebased PR commit != pr.base.sha -> unknown (not stale!)
        rebased_parent = "e" * 40
        with patch("subprocess.check_output", side_effect=[
            json.dumps(pr_base), "[]", "[]", json.dumps([[custom_c]]),
            comment_edit_status_payload([custom_c]),
            json.dumps(dict(parents=[dict(sha=rebased_parent)])), "[]", "[]",
        ]):
            rb = at_merge_fn("mv2sa/example", 7, review_bot=REVIEW_BOT)
        self.assertIsNone(rb["mergeBaseSha"])
        self.assertIsNone(rb["reconstruction"]["atMerge"]["finalRevision"][0]["current"])
        self.assertFalse(rb["reconstruction"]["atMerge"]["approvedOnFinal"])
        self.assertIn("merge_base_unverified", rb["reconstruction"]["missing"])

        # 3. Single-commit PR (commits=1) with 1 parent -> verified even if pr.base.sha drifted
        pr_one = dict(pr_base, commits=1, base=dict(sha="d" * 40, ref="main"))
        with patch("subprocess.check_output", side_effect=[
            json.dumps(pr_one), "[]", "[]", json.dumps([[custom_c]]),
            comment_edit_status_payload([custom_c]),
            json.dumps(dict(parents=[dict(sha=BASE)])), "[]", "[]",
        ]):
            one = at_merge_fn("mv2sa/example", 7, review_bot=REVIEW_BOT)
        self.assertEqual(one["mergeBaseSha"], BASE)
        self.assertIs(one["reconstruction"]["atMerge"]["finalRevision"][0]["current"], True)

        # 4. Standard 2-parent merge commit [BASE, H2] -> verified
        with patch("subprocess.check_output", side_effect=[
            json.dumps(pr_base), "[]", "[]", json.dumps([[custom_c]]),
            comment_edit_status_payload([custom_c]),
            json.dumps(dict(parents=[dict(sha=BASE), dict(sha=H2)])), "[]", "[]",
        ]):
            mc = at_merge_fn("mv2sa/example", 7, review_bot=REVIEW_BOT)
        self.assertEqual(mc["mergeBaseSha"], BASE)
        self.assertIs(mc["reconstruction"]["atMerge"]["finalRevision"][0]["current"], True)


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
                                            customOnly=[f"mv2sa/example#4@{H2[:7]}"],
                                            unverified=[]))
        self.assertEqual(out["finalCoverage"]["uncovered"], [f"mv2sa/example#3@{H2[:7]}"])
        self.assertEqual(out["finalCoverage"]["covered"], 3)
        self.assertEqual(out["digestDiscrepancies"], [dict(pr=f"mv2sa/example#2@{H2[:7]}", kind="body_digest_mismatch",
                                                           statusDigest="f" * 12, bodyDigest=good)])
        custom, copilot = out["clients"]["custom"], out["clients"]["copilot-pull-request-reviewer[bot]"]
        self.assertEqual((custom["rows"], custom["modelKnown"], custom["effortKnown"], custom["provenanceMissing"]), (4, 3, 2, 1))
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

    def test_advisory_benchmark_and_disputed_provenance_do_not_cover_pairs(self):
        policy_only_unverified = self.entry(
            9, [comment(9, meta(kind="trust-boundary"), prov())]
        )
        policy_only_unverified[1]["atMerge"]["finalRevision"][0]["current"] = None
        entries = [
            self.entry(
                1,
                [comment(1, meta(), prov(), marker="advisory")],
                [native(11, H2)],
            ),
            self.entry(
                2,
                [comment(2, meta(benchmark=True), prov())],
                [native(12, H2)],
            ),
            self.entry(
                3,
                [comment(3, meta(), prov(head_sha=H1))],
                [native(13, H2)],
            ),
            self.entry(4, [comment(4, meta(), prov(), marker="advisory")]),
            self.entry(5, [comment(5, meta(benchmark=True), prov())]),
            self.entry(6, [comment(6, meta(), prov(head_sha=H1))]),
            self.entry(
                7,
                [comment(7, meta(kind="trust-boundary"), prov())],
                [native(17, H2)],
            ),
            self.entry(8, [comment(8, meta(kind="trust-boundary"), prov())]),
            policy_only_unverified,
        ]
        out = report(entries)

        self.assertEqual(
            out["pairs"],
            dict(
                matched=[],
                nativeOnly=[f"mv2sa/example#{n}@{H2[:7]}" for n in (1, 2, 3, 7)],
                customOnly=[],
                unverified=[],
            ),
        )
        self.assertEqual(out["finalCoverage"]["covered"], 4)
        self.assertEqual(
            out["finalCoverage"]["uncovered"],
            [f"mv2sa/example#{n}@{H2[:7]}" for n in (4, 5, 6, 8, 9)],
        )
        self.assertEqual(len(out["invalidEvidence"]), 2)

    def test_incomplete_noncontradictory_binding_is_unverified_even_when_metadata_is_current(self):
        entry = self.entry(
            10,
            [comment(10, meta(), prov(base_sha=None))],
            [native(20, H2)],
        )
        key = f"mv2sa/example#10@{H2[:7]}"
        row = entry[1]["atMerge"]["finalRevision"][0]
        self.assertIs(row["current"], True)
        self.assertFalse(MOD["_positive_decision_route_valid"](row))
        self.assertFalse(MOD["_custom_route_disputed"](row))

        out = report([entry])

        self.assertEqual(out["pairs"]["unverified"], [key])
        self.assertEqual(out["pairs"]["nativeOnly"], [])
        self.assertEqual(out["finalCoverage"]["baseUnverified"], [key])
        self.assertTrue(out["incomplete"])

    def test_empty_status_digest_with_missing_body_block_is_reported(self):
        out = report([self.entry(1, [comment(1, meta(), prov())], digest="a" * 12)])
        self.assertEqual(out["digestDiscrepancies"][0]["kind"], "body_block_absent")


class ReviewFixes(unittest.TestCase):
    def test_untrusted_provenance_never_supplies_trigger_or_binding(self):
        for bad in (prov(head_sha=H1, trigger="benchmark", handled_comment_id=3),
                    {k: v for k, v in prov(trigger="benchmark", handled_comment_id=3).items() if k != "head_sha"}):
            row = run_collect([comment(1, meta(), bad)])["evidence"][0]
            self.assertNotIn("trigger", row)
            self.assertNotIn("handledCommentId", row)
            self.assertIsNot(row["benchmark"], True)
            self.assertIn(row["provenance"], ("head_mismatch", "unbound"))

    def test_later_blocking_review_overrides_earlier_approval(self):
        ev = run_collect([comment(1, meta(), prov(), created="2026-01-01T01:00:00Z"),
                          comment(2, meta(verdict="needs-changes"), prov(verdict="needs-changes"),
                                  created="2026-01-01T02:00:00Z")])
        self.assertFalse(reconstruct(ev, [], [])["atMerge"]["approvedOnFinal"])

    def test_trust_boundary_approval_is_not_technical_or_invalid_evidence_recovery(self):
        standalone = run_collect([
            comment(1, meta(kind="trust-boundary"), prov())
        ])
        self.assertFalse(reconstruct(standalone, [], [])["atMerge"]["approvedOnFinal"])

        earlier_approval = comment(
            2, meta(), prov(), created="2026-01-01T10:00:00Z"
        )
        malformed = comment(
            3, "{bad}", None, created="2026-01-01T11:00:00Z"
        )
        later_policy_approval = comment(
            4,
            meta(kind="trust-boundary"),
            prov(),
            created="2026-01-01T12:00:00Z",
        )
        unresolved = run_collect([
            earlier_approval, malformed, later_policy_approval
        ])
        self.assertFalse(reconstruct(unresolved, [], [])["atMerge"]["approvedOnFinal"])

        policy_blocker = run_collect([
            comment(5, meta(), prov(), created="2026-01-01T10:00:00Z"),
            comment(
                6,
                meta(kind="trust-boundary", verdict="needs-changes"),
                prov(verdict="needs-changes"),
                created="2026-01-01T12:00:00Z",
            ),
        ])
        self.assertFalse(reconstruct(policy_blocker, [], [])["atMerge"]["approvedOnFinal"])

    def test_exemption_reason_ignores_base_branch_name(self):
        ev = run_collect([comment(1, meta(), prov())])
        st = status(MOD["PROVENANCE_CONTEXT"], "success", BEFORE, base="robot-x",
                    text="Exempt: external contributor (provenance optional)")
        ev["baseRef"] = "robot-x"
        self.assertEqual(reconstruct(ev, [st], [])["exemptions"][0]["reason"], "external")

    def test_post_merge_context_noise_is_not_reported_and_status_ties_resolve_by_id(self):
        ev = run_collect([comment(1, meta(), prov())])
        statuses = [status("ci/other", "failure", AFTER), status(MOD["GATE_CONTEXT"], "success", MERGED, sid=9),
                    status(MOD["GATE_CONTEXT"], "failure", MERGED, sid=3)]
        rec = reconstruct(ev, statuses, [])
        self.assertEqual(rec["atMerge"]["gate"]["state"], "success")
        self.assertEqual(rec["postMerge"], [])

    def test_report_ignores_post_merge_reviews_and_separates_skipped_from_failed(self):
        late = comment(1, meta(succeededModel="o/n"), prov(attempts=[dict(provider="a", model="m", effort="low", outcome="skipped",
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
        for name, (body, st) in cases.items():
            got = body_provenance(body)
            self.assertEqual(got["status"], st, name)
            if st == "present":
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
    def test_fallback_distinguishes_unknown_false_and_true(self):
        self.assertIsNone(route(prov(attempts=[]), dict(head=H2))["fallback"])
        self.assertIs(route(prov(attempts=[dict(provider="o", model="m", effort="low", outcome="succeeded")]),
                            dict(head=H2))["fallback"], False)
        self.assertIs(route(prov(), dict(head=H2))["fallback"], True)


if __name__ == "__main__":
    unittest.main()
