"""Exercise Spell Decomposer presentation banner, file:line linkifier, and inline diff annotation helpers."""

import json
from pathlib import Path
import subprocess
import unittest

import yaml


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/pr-review.yml"
STEPS = yaml.safe_load(WORKFLOW.read_text())["jobs"]["review"]["steps"]
POST_SCRIPT, = (
    step["with"]["script"]
    for step in STEPS
    if step.get("name", "").startswith("Verify verdict, post signed review comment")
)
START = "// --- BEGIN REVIEW PRESENTATION & INLINE FORMATTER ---"
END = "// --- END REVIEW PRESENTATION & INLINE FORMATTER ---"
PRESENTATION_JS = POST_SCRIPT.split(START, 1)[1].split(END, 1)[0]
PUBLICATION_HELPER = WORKFLOW.parents[2] / "scripts/review-publication.cjs"


def run_js(expr, payload):
    code = (
        PRESENTATION_JS
        + "\nconst payload = JSON.parse(process.env.PAYLOAD);\n"
        + f"const result = ({expr});\n"
        + "process.stdout.write(JSON.stringify(result));\n"
    )
    res = subprocess.run(
        ["node", "-e", code],
        env={"PAYLOAD": json.dumps(payload), "PATH": "/usr/local/bin:/usr/bin:/bin"},
        text=True,
        capture_output=True,
        check=True,
    )
    return json.loads(res.stdout)


def run_publication_js(expr, payload):
    code = (
        f"const {{ attachReviewProvenance, parseReviewResponse }} = require({json.dumps(str(PUBLICATION_HELPER))});\n"
        + "\nconst payload = JSON.parse(process.env.PAYLOAD);\n"
        + f"const result = ({expr});\n"
        + "process.stdout.write(JSON.stringify(result));\n"
    )
    res = subprocess.run(
        ["node", "-e", code],
        env={"PAYLOAD": json.dumps(payload), "PATH": "/usr/local/bin:/usr/bin:/bin"},
        text=True,
        capture_output=True,
        check=True,
    )
    return json.loads(res.stdout)


class ReviewPresentationTests(unittest.TestCase):
    def test_review_response_normalizes_coverage_and_keeps_exact_revision_checks(self):
        head = "a" * 40
        meta = {"head": head, "base": "main", "verdict": "approved", "coverage": "complete",
                "tradeoff": False, "needsEvidence": False}
        result = run_publication_js(
            """(() => {
              const options = { expectedHead: payload.head, baseRef: payload.base };
              const render = (meta) => `**Verdict: APPROVED**\\r\\n**Trade-off check:** NONE\\r\\nReviewed HEAD: \\`${payload.head}\\`\\r\\n<!-- pr-review-meta ${JSON.stringify(meta)} -->`;
              const invalid = [{ head: "wrong" }, { base: "wrong" }, { coverage: undefined },
                { tradeoff: "false" }];
              return { valid: parseReviewResponse(render(payload), options),
                rejected: invalid.map(patch => {
                  try { parseReviewResponse(render({ ...payload, ...patch }), options); }
                  catch (error) { return error.message; }
                  return null;
                }) };
            })()""",
            meta,
        )
        self.assertEqual(result["valid"], {
            "meta": meta, "coverage": "COMPLETE",
            "bodyWithoutMarker": f"**Verdict: APPROVED**\n**Trade-off check:** NONE\nReviewed HEAD: `{head}`",
        })
        for error, phrase in zip(result["rejected"], ("metadata head", "metadata base", "explicit coverage", "boolean 'tradeoff'")):
            self.assertIn(phrase, error)

    def test_svg_assets_exist_and_are_well_formed(self):
        assets = Path(__file__).resolve().parents[1] / "assets/spell-decomposer"
        for name in ("dissecting.svg", "approved.svg", "needs-changes.svg"):
            svg = (assets / name).read_text(encoding="utf-8")
            self.assertTrue(svg.startswith("<svg "), name)
            self.assertIn("@keyframes", svg, name)
            self.assertNotIn("<script", svg.lower(), name)

    def test_banner_and_linkifier_behavior(self):
        md = "\n".join([
            "<h3>Code Review Summary</h3>",
            "1. 🔴 **BLOCKER · P0 Critical** (`src/auth/token.ts:42`) and (`src/auth/token.ts:50–55`)",
            "Already linked: [`src/auth/token.ts:42`](https://example.com/already)",
            "Unknown file untouched: `src/nonexistent.ts:12`",
            "```ts",
            "// inside fence: `src/auth/token.ts:42` must NOT be linkified",
            "```",
        ])
        out = run_js(
            "prependSpellDecomposerBanner(linkifyFileLineCitations(payload.md, { owner: 'mv2sa', repo: 'demo', headSha: payload.sha, changedPaths: new Set(payload.paths) }), 'needs-changes')",
            {"md": md, "sha": "a" * 40, "paths": ["src/auth/token.ts"]},
        )
        self.assertTrue(out.startswith("<h3>Code Review Summary</h3>\n\n<p><img "))
        self.assertIn("assets/spell-decomposer/needs-changes.svg", out)
        self.assertIn(
            f"[`src/auth/token.ts:42`](https://github.com/mv2sa/demo/blob/{'a' * 40}/src/auth/token.ts#L42)",
            out,
        )
        self.assertIn(
            f"[`src/auth/token.ts:50–55`](https://github.com/mv2sa/demo/blob/{'a' * 40}/src/auth/token.ts#L50-L55)",
            out,
        )
        self.assertIn("[`src/auth/token.ts:42`](https://example.com/already)", out)
        self.assertIn("Unknown file untouched: `src/nonexistent.ts:12`", out)
        self.assertIn("// inside fence: `src/auth/token.ts:42` must NOT be linkified", out)

        approved = run_js(
            "prependSpellDecomposerBanner('<h3>Code Review Summary</h3>\\n\\nAll clear.', 'approved')",
            {},
        )
        self.assertTrue(approved.startswith("<h3>Code Review Summary</h3>\n\n<p><img "))
        self.assertIn("assets/spell-decomposer/approved.svg", approved)

    def test_inline_extraction_and_diff_hunk_validation(self):
        patch = "\n".join([
            "diff --git a/src/app.ts b/src/app.ts",
            "--- a/src/app.ts",
            "+++ b/src/app.ts",
            "@@ -10,4 +10,7 @@ function run() {",
            " const a = 1;",
            "-const b = 2;",
            "+const b = 3;",
            "+const c = 4;",
            "+const d = 5;",
            "+++ counter;",
            " return a + b;",
            "}",
        ])
        annotations = [
            {"path": "src/app.ts", "line": 11, "severity": "P0", "title": "Auth bypass", "body": "Fix check.", "suggestion": "const b = safe(3);"},
            {"path": "src/app.ts", "start_line": 12, "line": 13, "severity": "P1", "title": "Null deref", "body": "Guard c/d.", "suggestion": "const c = 4;\nconst d = 5;"},
            {"path": "src/app.ts", "line": 11, "severity": "P1", "title": "Duplicate line", "body": "Should dedup."},
            {"path": "src/app.ts", "line": 99, "severity": "P1", "title": "Out of hunk", "body": "Must drop."},
            {"path": "src/app.ts", "line": 10, "severity": "P2", "title": "Non-blocking", "body": "Inline skips P2."},
            {"path": "src/app.ts", "line": 14, "severity": "P1", "title": "C increment line", "body": "Line starting with +++ inside hunk must stay valid.", "suggestion": "foo\n```\nbar"},
            {"path": "src/app.ts", "line": 15, "severity": "P1", "title": "Post-increment line", "body": "Lines after +++ inside hunk must also remain valid."},
        ]
        findings = [{
            "path": "src/app.ts",
            "start_line": 12,
            "line": 13,
            "severity": "P1",
            "category": "correctness",
            "title": "Null deref",
            "evidence": "The caller can pass null.",
            "related_finding": "comment:12:0",
            "relationship": "incomplete_fix",
        }]
        finding_marker = "<!-- pr-review-findings:v1 " + json.dumps({
            "schema_version": 1, "status": "present", "findings": findings,
        }) + " -->"
        summary = (
            f"<h3>Code Review Summary</h3>\nBody.\n<!-- pr-review-inline {json.dumps(annotations)} -->\n"
            f"{finding_marker}\n<!-- pr-review-inline [broken json -->"
        )
        out = run_js(
            "(() => { const ex = extractInlineAnnotations(payload.summary); const hunks = parseDiffRightHunks(payload.patch); return { body: ex.body, valid: buildValidInlineComments(ex.inlineAnnotations, hunks), findingStatus: ex.findingStatus, findings: ex.reviewFindings }; })()",
            {"summary": summary, "patch": patch},
        )
        self.assertNotIn("pr-review-inline", out["body"])
        self.assertNotIn("pr-review-findings", out["body"])
        self.assertEqual(len(out["valid"]), 4)
        self.assertEqual(out["findingStatus"], "present")
        self.assertEqual(out["findings"], findings)
        self.assertEqual(out["valid"][0]["line"], 11)
        self.assertIn("BLOCKER · P0 Critical", out["valid"][0]["body"])
        self.assertIn("```suggestion\nconst b = safe(3);\n```", out["valid"][0]["body"])
        self.assertEqual(out["valid"][1]["start_line"], 12)
        self.assertEqual(out["valid"][1]["line"], 13)
        self.assertEqual(out["valid"][1]["start_side"], "RIGHT")
        self.assertEqual(out["valid"][2]["line"], 14)
        self.assertNotIn("```suggestion", out["valid"][2]["body"])
        self.assertEqual(out["valid"][3]["line"], 15)

    def test_invalid_or_duplicate_finding_markers_fail_closed(self):
        malformed = "<!-- pr-review-findings:v1 {broken} -->"
        valid = "<!-- pr-review-findings:v1 {\"schema_version\":1,\"status\":\"present\",\"findings\":[]} -->"
        duplicate = "\n".join([
            valid,
            valid,
        ])
        mixed_non_object = valid + "\n<!-- pr-review-findings:v1 [] -->"
        mixed_malformed = valid + "\n<!-- pr-review-findings:v1 not-json -->"
        unterminated_extra = valid + "\n<!-- pr-review-findings:v1"
        for body in (malformed, duplicate, mixed_non_object, mixed_malformed, unterminated_extra):
            with self.subTest(body=body):
                out = run_js(
                    "extractInlineAnnotations(payload.body)",
                    {"body": "<h3>Code Review Summary</h3>\n" + body},
                )
                self.assertEqual(out["findingStatus"], "invalid")
                self.assertEqual(out["reviewFindings"], [])
        out = run_js(
            "normalizeReviewFindings(payload)",
            {"schema_version": True, "status": "present", "findings": []},
        )
        self.assertEqual(out, {"status": "invalid", "findings": []})

    def test_marker_like_text_inside_finding_json_is_not_an_extra_declaration(self):
        finding = {
            "path": "src/app.ts",
            "line": 42,
            "severity": "P2",
            "category": "correctness",
            "title": "Literal <!-- pr-review-findings:v1 text and `subjectId`.",
            "evidence": "A non-blocking observation involving `verifyA()`.",
        }
        marker = {"schema_version": 1, "status": "present", "findings": [finding]}
        finding["title"] = "Literal <!-- pr-review-findings:v1 text and `subjectId"
        body = (
            "<h3>Code Review Summary</h3>\n<!-- pr-review-findings:v1 "
            + json.dumps(marker)
            + " -->\nProse outside the marker includes `code`."
        )
        out = run_js(
            "extractInlineAnnotations(payload.body, 'approved')",
            {"body": body},
        )
        self.assertEqual(out["findingStatus"], "present")
        self.assertEqual(out["reviewFindings"], [finding])

    def test_inline_html_comment_text_does_not_hide_later_findings_marker(self):
        finding = {
            "path": "src/app.ts",
            "line": 42,
            "severity": "P2",
            "category": "correctness",
            "title": "Documented non-blocking issue",
            "evidence": "The check needs clarification.",
        }
        marker = {
            "schema_version": 1,
            "status": "present",
            "findings": [finding],
        }
        body = (
            "<h3>Code Review Summary</h3>\n"
            "Example `<!--`.\n"
            "<!-- pr-review-findings:v1 " + json.dumps(marker) + " -->"
        )
        out = run_js(
            "extractInlineAnnotations(payload.body, 'approved')",
            {"body": body},
        )
        self.assertEqual(out["findingStatus"], "present")
        self.assertEqual(out["reviewFindings"], [finding])

    def test_escaped_backtick_does_not_open_inline_code_around_marker(self):
        finding = {
            "path": "src/app.ts",
            "line": 42,
            "severity": "P2",
            "category": "correctness",
            "title": "Check value.",
            "evidence": "The check needs clarification.",
        }
        marker = {
            "schema_version": 1,
            "status": "present",
            "findings": [finding],
        }
        body = (
            "<h3>Code Review Summary</h3>\n"
            "Use \\` for a literal backtick.\n"
            "<!-- pr-review-findings:v1 " + json.dumps(marker) + " -->"
        )
        out = run_js(
            "extractInlineAnnotations(payload.body, 'approved')",
            {"body": body},
        )
        self.assertEqual(out["findingStatus"], "present")
        self.assertEqual(out["reviewFindings"], [finding])

    def test_escaped_backtick_can_close_an_open_inline_code_span(self):
        finding = {
            "path": "src/app.ts",
            "line": 42,
            "severity": "P2",
            "category": "correctness",
            "title": "Check `value`.",
            "evidence": "The check needs clarification.",
        }
        marker = {
            "schema_version": 1,
            "status": "present",
            "findings": [finding],
        }
        body = (
            "<h3>Code Review Summary</h3>\n"
            "Literal code `value\\` ends here.\n"
            "<!-- pr-review-findings:v1 " + json.dumps(marker) + " -->"
        )
        out = run_js(
            "extractInlineAnnotations(payload.body, 'approved')",
            {"body": body},
        )
        self.assertEqual(out["findingStatus"], "present")
        self.assertEqual(out["reviewFindings"], [finding])

    def test_escaped_multi_backtick_runs_do_not_crash_marker_extraction(self):
        finding = {
            "path": "src/app.ts",
            "line": 42,
            "severity": "P2",
            "category": "correctness",
            "title": "Check value.",
            "evidence": "The check needs clarification.",
        }
        marker = {
            "schema_version": 1,
            "status": "present",
            "findings": [finding],
        }
        for ticks in ("``", "```"):
            with self.subTest(ticks=ticks):
                body = (
                    "<h3>Code Review Summary</h3>\n"
                    "Literal " + "\\" + ticks + " before marker.\n"
                    "<!-- pr-review-findings:v1 " + json.dumps(marker) + " -->"
                )
                out = run_js(
                    "extractInlineAnnotations(payload.body, 'approved')",
                    {"body": body},
                )
                self.assertEqual(out["findingStatus"], "present")
                self.assertEqual(out["reviewFindings"], [finding])

    def test_escaped_run_remainder_masks_marker_inside_inline_code(self):
        finding = {
            "path": "src/app.ts",
            "line": 42,
            "severity": "P2",
            "category": "correctness",
            "title": "Marker inside code span",
            "evidence": "This structured text is inside inline code.",
        }
        marker = {
            "schema_version": 1,
            "status": "present",
            "findings": [finding],
        }
        for ticks in ("``", "```"):
            with self.subTest(ticks=ticks):
                opening = "Example " + "\\" + ticks + " before marker.\n"
                closing = "`" * (len(ticks) - 1) + " tail\n"
                body = (
                    "<h3>Code Review Summary</h3>\n"
                    + opening
                    + "<!-- pr-review-findings:v1 " + json.dumps(marker) + " -->\n"
                    + closing
                )
                out = run_js(
                    "extractInlineAnnotations(payload.body, 'approved')",
                    {"body": body},
                )
                self.assertEqual(out["findingStatus"], "missing")
                self.assertEqual(out["reviewFindings"], [])

    def test_unpaired_surrogate_in_finding_text_is_invalid(self):
        finding = {
            "path": "src/app.ts",
            "line": 42,
            "severity": "P2",
            "category": "correctness",
            "title": "A valid title",
            "evidence": "Lone surrogate: \ud800",
        }
        out = run_js(
            "normalizeReviewFindings(payload.marker, 'approved')",
            {"marker": {"schema_version": 1, "status": "present", "findings": [finding]}},
        )
        self.assertEqual(out, {"status": "invalid", "findings": []})

    def test_findings_markers_inside_markdown_code_are_ignored_and_preserved(self):
        marker = {
            "schema_version": 1,
            "status": "present",
            "findings": [{
                "path": "src/app.ts",
                "line": 42,
                "severity": "P2",
                "category": "correctness",
                "title": "Example",
                "evidence": "Shown as documentation only.",
            }],
        }
        example = "<!-- pr-review-findings:v1 " + json.dumps(marker) + " -->"
        examples = (
            f"`{example}`",
            f"    {example}",
            f"```html\n{example}\n```",
            f"> ```html\n> {example}\n> ```",
        )
        for index, code_example in enumerate(examples):
            with self.subTest(example=index):
                body = f"<h3>Code Review Summary</h3>\n{code_example}\n"
                out = run_js(
                    "extractInlineAnnotations(payload.body, 'approved')",
                    {"body": body},
                )
                self.assertEqual(out["findingStatus"], "missing")
                self.assertEqual(out["reviewFindings"], [])
                self.assertIn(example, out["body"])

    def test_unterminated_findings_marker_is_invalid(self):
        body = '<h3>Code Review Summary</h3>\n<!-- pr-review-findings:v1 {"schema_version":1,"status":"present","findings":[]}'
        out = run_js(
            "extractInlineAnnotations(payload.body, 'approved')",
            {"body": body},
        )
        self.assertEqual(out["findingStatus"], "invalid")
        self.assertEqual(out["reviewFindings"], [])

    def test_structured_finding_presence_must_match_review_verdict(self):
        blocker = {
            "path": "src/app.ts",
            "line": 42,
            "severity": "P1",
            "category": "correctness",
            "title": "A blocker",
            "evidence": "A concrete failure.",
        }
        present_blocker = {"schema_version": 1, "status": "present", "findings": [blocker]}
        empty = {"schema_version": 1, "status": "present", "findings": []}
        nonblocking = {
            "schema_version": 1,
            "status": "present",
            "findings": [{**blocker, "severity": "P2"}],
        }
        self.assertEqual(
            run_js("normalizeReviewFindings(payload.marker, payload.verdict)", {
                "marker": present_blocker, "verdict": "approved",
            }),
            {"status": "invalid", "findings": []},
        )
        self.assertEqual(
            run_js("normalizeReviewFindings(payload.marker, payload.verdict)", {
                "marker": empty, "verdict": "needs-changes",
            }),
            {"status": "invalid", "findings": []},
        )
        self.assertEqual(
            run_js("normalizeReviewFindings(payload.marker, payload.verdict)", {
                "marker": nonblocking, "verdict": "approved",
            })["status"],
            "present",
        )
        body = "<h3>Code Review Summary</h3>\n<!-- pr-review-findings:v1 " + json.dumps(present_blocker) + " -->"
        extracted = run_js(
            "extractInlineAnnotations(payload.body, payload.verdict)",
            {"body": body, "verdict": "approved"},
        )
        self.assertEqual(extracted["findingStatus"], "invalid")
        self.assertEqual(extracted["reviewFindings"], [])

    def test_oversized_structured_findings_fall_back_without_losing_verdict(self):
        finding = {
            "path": "src/app.ts",
            "line": 42,
            "severity": "P2",
            "category": "correctness",
            "title": "A" * 240,
            "evidence": "E" * 2000,
            "suggestion": "S" * 1000,
        }
        payload = {
            "bodyWithoutMarker": "<h3>Code Review Summary</h3>\nReview retained.",
            "findingStatus": "present",
            "reviewFindings": [],
            "provenance": {"succeeded": {"provider": "test", "model": "reviewer", "effort": "high"}},
            "expectedHead": "a" * 40,
            "expectedBaseSha": "b" * 40,
            "baseRef": "main",
            "reviewRound": 2,
            "reviewMode": "full",
            "verdict": "approved",
            "tradeoff": False,
            "needsEvidence": False,
        }
        output = run_publication_js(
            "attachReviewProvenance({ ...payload, reviewFindings: Array.from({length: 200}, () => ({ ...payload.finding })) })",
            {**payload, "finding": finding},
        )
        marker = next(
            line for line in output.splitlines()
            if line.startswith("<!-- pr-review-findings:v1 ")
        )
        findings = json.loads(marker[len("<!-- pr-review-findings:v1 "):-4])
        self.assertEqual(findings, {"schema_version": 1, "status": "invalid", "findings": []})
        self.assertIn("Review retained.", output)
        self.assertIn('"verdict":"approved"', output)
        self.assertLess(len(output.encode("utf-8")), 65_536)


if __name__ == "__main__":
    unittest.main()
