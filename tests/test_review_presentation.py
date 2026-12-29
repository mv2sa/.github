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


class ReviewPresentationTests(unittest.TestCase):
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
        summary = f"<h3>Code Review Summary</h3>\nBody.\n<!-- pr-review-inline {json.dumps(annotations)} -->\n<!-- pr-review-inline [broken json -->"
        out = run_js(
            "(() => { const ex = extractInlineAnnotations(payload.summary); const hunks = parseDiffRightHunks(payload.patch); return { body: ex.body, valid: buildValidInlineComments(ex.inlineAnnotations, hunks) }; })()",
            {"summary": summary, "patch": patch},
        )
        self.assertNotIn("pr-review-inline", out["body"])
        self.assertEqual(len(out["valid"]), 4)
        self.assertEqual(out["valid"][0]["line"], 11)
        self.assertIn("BLOCKER · P0 Critical", out["valid"][0]["body"])
        self.assertIn("```suggestion\nconst b = safe(3);\n```", out["valid"][0]["body"])
        self.assertEqual(out["valid"][1]["start_line"], 12)
        self.assertEqual(out["valid"][1]["line"], 13)
        self.assertEqual(out["valid"][1]["start_side"], "RIGHT")
        self.assertEqual(out["valid"][2]["line"], 14)
        self.assertNotIn("```suggestion", out["valid"][2]["body"])
        self.assertEqual(out["valid"][3]["line"], 15)


if __name__ == "__main__":
    unittest.main()
