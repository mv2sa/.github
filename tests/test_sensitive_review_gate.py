"""Exercise additive sensitive-path technical review and independent SHA-bound human approval gates."""

import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
REVIEW_WF = yaml.safe_load((ROOT / ".github/workflows/pr-review.yml").read_text(encoding="utf-8"))
INTAKE_WF = yaml.safe_load((ROOT / ".github/workflows/pr-intake.yml").read_text(encoding="utf-8"))

REVIEW_STEPS = REVIEW_WF["jobs"]["review"]["steps"]
TRUST_STEP = next(s for s in REVIEW_STEPS if s.get("id") == "trust")
STATE_STEP = next(s for s in REVIEW_STEPS if s.get("id") == "state")
DECISION_SOURCE_STEP = next(s for s in REVIEW_STEPS if s.get("id") == "decision-source")
CONTEXT_HELPER = ROOT / "scripts/review-context-decisions.py"
PUBLICATION_HELPER = ROOT / "scripts/review-publication.cjs"
POST_STEP = next(s for s in REVIEW_STEPS if s.get("id") == "post")
FAIL_STEP = next(
    s for s in REVIEW_STEPS if s.get("name", "").startswith("Record failed central review attempt")
)
IMMUTABLE_STEP = next(s for s in REVIEW_STEPS if s.get("id") == "immutable")
INTAKE_STEP = next(s for s in INTAKE_WF["jobs"]["intake"]["steps"] if s.get("id") == "sync")

DEFAULT_SENSITIVE_REGEX = REVIEW_WF[True]["workflow_call"]["inputs"]["sensitive-path-regex"]["default"]

HEAD_1 = "1" * 40
HEAD_2 = "2" * 40
BASE_SHA = "b" * 40


def run_trust_step(changed_paths, regex=DEFAULT_SENSITIVE_REGEX):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        ctx = root / ".review-context"
        ctx.mkdir()
        (ctx / "changed-paths.json").write_text(json.dumps(changed_paths), encoding="utf-8")
        harness = (
            "const outputs = {}, notices = [];\n"
            "const core = {\n"
            "  setOutput: (k, v) => { outputs[k] = v; },\n"
            "  notice: (m) => notices.push(m),\n"
            "};\n"
            "(async () => {\n"
            + TRUST_STEP["with"]["script"]
            + "\n})().catch(e => { outputs.error = e.message; })"
            ".finally(() => console.log(JSON.stringify({ outputs, notices })));\n"
        )
        env = {**os.environ, "SENSITIVE_PATH_REGEX": regex}
        res = subprocess.run(
            ["node", "-e", harness],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(res.stdout)
        sens_path = ctx / "sensitive-paths.json"
        data["sensitivePaths"] = json.loads(sens_path.read_text(encoding="utf-8")) if sens_path.exists() else None
        return data


def run_post_step(
    review_markdown,
    *,
    changed_paths,
    sensitive_paths,
    sensitive_hit=None,
    head=HEAD_1,
    base_sha=BASE_SHA,
    base_ref="main",
    review_round=1,
    review_mode="full",
    convergence_cap=4,
    rotate=False,
    benchmark=False,
    enable_review_gate=True,
    progress_comment_id=0,
    reviewable_paths=None,
):
    if sensitive_hit is None:
        sensitive_hit = len(sensitive_paths) > 0
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        ctx = root / ".review-context"
        ctx.mkdir()
        (ctx / "changed-paths.json").write_text(json.dumps(changed_paths), encoding="utf-8")
        if sensitive_paths is not None:
            (ctx / "sensitive-paths.json").write_text(json.dumps(sensitive_paths), encoding="utf-8")
        (ctx / "pr.patch").write_text("", encoding="utf-8")
        if reviewable_paths is not None:
            (ctx / "reviewable-paths.json").write_text(
                json.dumps(reviewable_paths), encoding="utf-8"
            )
        (root / "review-comment.md").write_text(review_markdown, encoding="utf-8")
        (root / "review-provenance.json").write_text(
            json.dumps({
                "configured": [{"provider": "openai", "model": "gpt-6.3-astra", "effort": "medium"}],
                "attempts": [{
                    "provider": "openai",
                    "model": "gpt-6.3-astra",
                    "effort": "medium",
                    "outcome": "succeeded",
                    "failure_category": None,
                    "http_status": None,
                    "exit_code": 0,
                }],
                "succeeded": {"provider": "openai", "model": "gpt-6.3-astra", "effort": "medium"},
            }),
            encoding="utf-8",
        )
        harness = (
            "const state = { comments: [], deleted: [], dispatches: [], reviews: [], outputs: {}, notices: [], warnings: [], error: null };\n"
            "const context = { repo: { owner: 'mv2sa', repo: 'agent-toolkit' } };\n"
            f"const pr = {{ state: 'open', draft: false, head: {{ sha: {json.dumps(head)} }}, base: {{ sha: {json.dumps(base_sha)}, ref: {json.dumps(base_ref)} }} }};\n"
            "const github = {\n"
            "  rest: {\n"
            "    pulls: {\n"
            "      get: async () => ({ data: pr }),\n"
            "      createReview: async (args) => state.reviews.push(args),\n"
            "    },\n"
            "    issues: {\n"
            "      createComment: async (args) => { state.comments.push(args); return { data: { id: 900 } }; },\n"
            "      deleteComment: async (args) => state.deleted.push(args),\n"
            "      addLabels: async () => {},\n"
            "    },\n"
            "    actions: {\n"
            "      createWorkflowDispatch: async (args) => state.dispatches.push(args),\n"
            "    },\n"
            "  },\n"
            "};\n"
            "const core = {\n"
            "  setOutput: (k, v) => { state.outputs[k] = v; },\n"
            "  notice: (m) => state.notices.push(m),\n"
            "  warning: (m) => state.warnings.push(m),\n"
            "};\n"
            "(async () => {\n"
            + POST_STEP["with"]["script"]
            + "\n})().catch(e => { state.error = e.message; })"
            ".finally(() => console.log(JSON.stringify(state)));\n"
        )
        env = {
            **os.environ,
            "RUNNER_TEMP": str(root),
            "REVIEW_PUBLICATION_CODE": str(PUBLICATION_HELPER),
            "TARGET_REPO": "",
            "ROTATE": "true" if rotate else "false",
            "COPILOT_FALLBACK": "false",
            "BENCHMARK_MODE": "true" if benchmark else "false",
            "HANDLED_COMMENT_ID": "0",
            "PROGRESS_COMMENT_ID": str(progress_comment_id),
            "PR_NUMBER": "74",
            "REVIEW_HEAD_SHA": head,
            "BASE_SHA": base_sha,
            "BASE_REF": base_ref,
            "DEFAULT_BRANCH": "main",
            "REVIEW_ROUND": str(review_round),
            "REVIEW_MODE": review_mode,
            "CONVERGENCE_CAP": str(convergence_cap),
            "SENSITIVE_HIT": "true" if sensitive_hit else "false",
            "INTAKE_WORKFLOW": "pr-intake.yml",
            "ENABLE_REVIEW_GATE": "true" if enable_review_gate else "false",
        }
        res = subprocess.run(
            ["node", "-e", harness],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        return json.loads(res.stdout)


def run_fail_step(*, head=HEAD_1, base_sha=BASE_SHA, base_ref="main", trigger="manual", progress_comment_id=55):
    harness = (
        "const state = { comments: [], deleted: [], error: null };\n"
        "const context = { serverUrl: 'https://github.com', runId: 12345, repo: { owner: 'mv2sa', repo: '.github' } };\n"
        "const github = {\n"
        "  paginate: async (method, args) => method(args),\n"
        "  rest: {\n"
        "    issues: {\n"
        "      listComments: async () => [],\n"
        "      createComment: async (args) => state.comments.push(args),\n"
        "      deleteComment: async (args) => state.deleted.push(args),\n"
        "    },\n"
        "  },\n"
        "};\n"
        "(async () => {\n"
        + FAIL_STEP["with"]["script"]
        + "\n})().catch(e => { state.error = e.message; })"
        ".finally(() => console.log(JSON.stringify(state)));\n"
    )
    env = {
        **os.environ,
        "TARGET_REPO": "agent-toolkit",
        "PR_NUMBER": "74",
        "REVIEW_HEAD_SHA": head,
        "BASE_SHA": base_sha,
        "BASE_REF": base_ref,
        "TRIGGER": trigger,
        "COMMENT_ID": "10",
        "PROGRESS_COMMENT_ID": str(progress_comment_id),
    }
    res = subprocess.run(["node", "-e", harness], env=env, capture_output=True, text=True, check=True)
    return json.loads(res.stdout)


def make_review_body(
    *,
    head=HEAD_1,
    base="main",
    verdict="approved",
    coverage="COMPLETE",
    tradeoff=False,
    needs_evidence=False,
    include_coverage_field=True,
    reviewed_paths=(),
):
    display_verdict = {
        "approved": "APPROVED",
        "needs-changes": "NEEDS_CHANGES",
        "incomplete": "INCOMPLETE",
    }[verdict]
    display_tradeoff = "REQUIRED" if tradeoff else "NONE"
    meta = {
        "head": head,
        "base": base,
        "verdict": verdict,
        "tradeoff": tradeoff,
        "needsEvidence": needs_evidence,
        "round": 1,
        "mode": "full",
    }
    if include_coverage_field:
        meta["coverage"] = coverage
    parts = [
        "<h3>Code Review Summary</h3>",
        "",
        "**For the maintainer:** Technical review completed.",
        "",
        f"**Verdict:** {display_verdict}",
        "**Blockers:** 0 (0 P0 Critical, 0 P1 High) · **Non-blocking:** 0",
        f"**Trade-off check:** {display_tradeoff}",
        "Review round: 1 (`full`)",
        f"Reviewed HEAD: `{head}`",
        "",
    ]
    if tradeoff:
        parts.extend([
            "### Trade-off check for owner (`human:tradeoff-review`)",
            "**Approach taken:** Chose option A over option B.",
            "**Why it needs your nod:** Changes downstream compatibility.",
            "**Decision needed:** Accept option A?",
            "",
        ])
    parts.extend([
        "### Blockers",
        "",
        "No technical blockers in this pass.",
        f"<!-- pr-review-inspected-paths:v1 {json.dumps(list(reviewed_paths))} -->",
        '<!-- pr-review-findings:v1 {"schema_version":1,"status":"present","findings":[]} -->',
        f"<!-- pr-review-meta {json.dumps(meta)} -->",
    ])
    return "\n".join(parts)


class IntakeHarness:
    """Stateful runner for .github/workflows/pr-intake.yml sync script."""

    def __init__(
        self,
        *,
        pr_number=74,
        head=HEAD_1,
        base_sha=BASE_SHA,
        base_ref="main",
        author="mv2sa",
        author_association="OWNER",
        draft=False,
        files=None,
        changed_files=None,
        perms=None,
        review_bot_login="mv2sa-pr-reviewer[bot]",
        sensitive_path_regex=DEFAULT_SENSITIVE_REGEX,
        enable_review_gate=True,
    ):
        self.pr_number = pr_number
        self.head = head
        self.base_sha = base_sha
        self.base_ref = base_ref
        self.author = author
        self.author_association = author_association
        self.draft = draft
        self.files = list(files or [])
        self.changed_files = changed_files if changed_files is not None else len(self.files)
        self.perms = dict(perms or {"mv2sa": "admin", "collab": "write", "external": "none"})
        self.review_bot_login = review_bot_login
        self.sensitive_path_regex = sensitive_path_regex
        self.enable_review_gate = enable_review_gate
        self.labels = []
        self.comments = []
        self.timeline = []
        self.statuses = []
        self._next_id = 100

    def _tick_id(self):
        self._next_id += 1
        return self._next_id

    def _ts(self, idx=None):
        n = idx if idx is not None else self._next_id
        return f"2026-12-31T00:{(n // 60) % 60:02d}:{n % 60:02d}Z"

    def add_comment(self, login, body, user_type="Bot"):
        cid = self._tick_id()
        ts = self._ts(cid)
        self.comments.append({
            "id": cid,
            "created_at": ts,
            "user": {"login": login, "type": user_type},
            "body": body,
        })
        self.timeline.append({
            "event": "commented",
            "id": cid,
            "created_at": ts,
            "actor": {"login": login, "type": user_type},
        })
        return cid

    def apply_label_event(self, actor_login, label_name, *, event_type="labeled", actor_type="User", event_head=None):
        eid = self._tick_id()
        ts = self._ts(eid)
        if event_type == "labeled":
            if label_name not in self.labels:
                self.labels.append(label_name)
        else:
            if label_name in self.labels:
                self.labels.remove(label_name)
        self.timeline.append({
            "event": event_type,
            "id": eid,
            "created_at": ts,
            "label": {"name": label_name},
            "actor": {"login": actor_login, "type": actor_type},
        })
        return self.run(
            event_name="pull_request_target",
            action=event_type,
            changed_label=label_name,
            event_head=event_head or self.head,
        )

    def push_head(self, new_head, files=None, changed_files=None):
        self.head = new_head
        if files is not None:
            self.files = list(files)
            self.changed_files = changed_files if changed_files is not None else len(self.files)
        return self.run(event_name="pull_request_target", action="synchronize", event_head=new_head)

    def latest_gate_status(self, sha=None):
        target = sha or self.head
        matching = [
            s for s in self.statuses
            if s["sha"] == target and s["context"] == "mv2sa/review-gate" and s["state"] != "pending"
        ]
        return matching[-1] if matching else None

    def run(
        self,
        *,
        event_name="workflow_dispatch",
        action="",
        changed_label="",
        event_head=None,
        event_base=None,
        invalidate_approval=False,
    ):
        state_in = {
            "pr": {
                "number": self.pr_number,
                "state": "open",
                "draft": self.draft,
                "body": "Fixes #56",
                "additions": sum(f.get("additions", 1) for f in self.files),
                "deletions": sum(f.get("deletions", 0) for f in self.files),
                "changed_files": self.changed_files,
                "head": {"sha": self.head},
                "base": {"sha": self.base_sha, "ref": self.base_ref},
                "user": {"login": self.author, "type": "User"},
                "author_association": self.author_association,
                "labels": [{"name": n} for n in self.labels],
            },
            "files": self.files,
            "perms": self.perms,
            "comments": self.comments,
            "timeline": self.timeline,
            "statuses": self.statuses,
            "nextId": self._next_id,
            "eventName": event_name,
            "action": action,
            "changedLabel": changed_label,
            "eventHead": event_head or self.head,
            "eventBase": event_base or self.base_ref,
        }
        harness = r"""
        const st = JSON.parse(process.env.STATE);
        const warnings = [], notices = [], infos = [];
        let nextId = st.nextId;
        const tick = () => { nextId += 1; return nextId; };
        const tsFor = (n) => `2026-12-31T00:${String(Math.floor(n / 60) % 60).padStart(2, '0')}:${String(n % 60).padStart(2, '0')}Z`;
        const context = {
          serverUrl: 'https://github.com',
          runId: 777,
          repo: { owner: 'mv2sa', repo: 'agent-toolkit' },
          eventName: st.eventName,
          payload: {
            action: st.action,
            label: st.changedLabel ? { name: st.changedLabel } : undefined,
            pull_request: {
              head: { sha: st.eventHead },
              base: { ref: st.eventBase },
            },
          },
        };
        const github = {
          paginate: async (fn, params) => fn(params),
          graphql: async () => ({ repository: { pullRequest: { closingIssuesReferences: { totalCount: 1 } } } }),
          rest: {
            pulls: {
              get: async () => ({ data: JSON.parse(JSON.stringify(st.pr)) }),
              list: async () => [JSON.parse(JSON.stringify(st.pr))],
              listFiles: async () => st.files,
            },
            issues: {
              get: async () => ({ data: { number: 56 } }),
              getLabel: async () => ({ data: {} }),
              createLabel: async () => ({ data: {} }),
              addLabels: async ({ labels }) => {
                for (const name of labels) {
                  if (!st.pr.labels.some(l => l.name === name)) {
                    st.pr.labels.push({ name });
                    const id = tick();
                    st.timeline.push({
                      event: 'labeled',
                      id,
                      created_at: tsFor(id),
                      label: { name },
                      actor: { login: 'github-actions[bot]', type: 'Bot' },
                    });
                  }
                }
              },
              removeLabel: async ({ name }) => {
                const before = st.pr.labels.length;
                st.pr.labels = st.pr.labels.filter(l => l.name !== name);
                if (st.pr.labels.length !== before) {
                  const id = tick();
                  st.timeline.push({
                    event: 'unlabeled',
                    id,
                    created_at: tsFor(id),
                    label: { name },
                    actor: { login: 'github-actions[bot]', type: 'Bot' },
                  });
                }
              },
              listComments: async () => st.comments,
              createComment: async ({ body }) => {
                const id = tick();
                const c = { id, created_at: tsFor(id), user: { login: 'github-actions[bot]', type: 'Bot' }, body };
                st.comments.push(c);
                st.timeline.push({ event: 'commented', id, created_at: c.created_at, actor: c.user });
                return { data: c };
              },
              updateComment: async ({ comment_id, body }) => {
                const c = st.comments.find(x => x.id === comment_id);
                if (c) c.body = body;
              },
              listEventsForTimeline: async () => st.timeline,
            },
            repos: {
              getCollaboratorPermissionLevel: async ({ username }) => {
                if (!(username in st.perms)) throw Object.assign(new Error('404'), { status: 404 });
                return { data: { permission: st.perms[username], role_name: st.perms[username] } };
              },
              compareCommitsWithBasehead: async () => ({ data: { files: st.files } }),
              listCommitStatusesForRef: async ({ ref }) => st.statuses.filter(s => s.sha === ref),
              createCommitStatus: async ({ sha, context: ctx, state, description }) => {
                const id = tick();
                st.statuses.push({
                  id,
                  sha,
                  context: ctx,
                  state,
                  description,
                  created_at: tsFor(id),
                  creator: { login: 'github-actions[bot]' },
                });
              },
            },
          },
        };
        const core = {
          info: (m) => infos.push(m),
          notice: (m) => notices.push(m),
          warning: (m) => warnings.push(m),
        };
        let error = null;
        (async () => {
        """ + INTAKE_STEP["with"]["script"] + r"""
        })().catch(e => { error = e.message; }).finally(() => {
          console.log(JSON.stringify({
            labels: st.pr.labels.map(l => l.name),
            comments: st.comments,
            timeline: st.timeline,
            statuses: st.statuses,
            nextId,
            warnings,
            notices,
            error,
          }));
        });
        """
        env = {
            **os.environ,
            "STATE": json.dumps(state_in),
            "PR_NUMBER": str(self.pr_number),
            "REQUIRE_ISSUE": "true",
            "BLOCK_ON_MISSING_ISSUE": "true",
            "ENABLE_REVIEW_GATE": "true" if self.enable_review_gate else "false",
            "INVALIDATE_APPROVAL": "true" if invalidate_approval else "false",
            "ALLOWED_MEDIA_PREFIXES": "docs/demos/",
            "EXTRA_SIZE_EXCLUDES": "",
            "SOFT_SIZE_LIMIT": "4000",
            "SIZE_LIMIT_INCLUDE_TESTS": "true",
            "REVIEW_BOT_LOGIN": self.review_bot_login,
            "SENSITIVE_PATH_REGEX": self.sensitive_path_regex,
        }
        res = subprocess.run(["node", "-e", harness], env=env, capture_output=True, text=True, check=True)
        out = json.loads(res.stdout)
        if out["error"] is not None:
            raise AssertionError(f"pr-intake.yml script threw unexpected error: {out['error']}")
        self.labels = out["labels"]
        self.comments = out["comments"]
        self.timeline = out["timeline"]
        self.statuses = out["statuses"]
        self._next_id = out["nextId"]
        return out


class SensitiveReviewGateTests(unittest.TestCase):
    def test_immutable_context_python_compiles_and_checks_merge_base_blobs(self):
        lines = IMMUTABLE_STEP["run"].splitlines()
        start = next(i for i, line in enumerate(lines) if line.strip() == "python3 - <<'PY'")
        end = next(i for i in range(start + 1, len(lines)) if lines[i].strip() == "PY")
        source = "\n".join(lines[start + 1:end]) + "\n"
        compile(source, ".github/workflows/pr-review.yml:immutable", "exec")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def git(*args):
                return subprocess.run(
                    ["git", *args],
                    cwd=root,
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout.strip()

            git("init", "-q")
            git("config", "user.name", "Review test")
            git("config", "user.email", "review-test@example.invalid")
            git("checkout", "-b", "base")
            (root / "deleted.txt").write_text("merge-base deletion\n", encoding="utf-8")
            (root / ".gitattributes").write_text("*.marked -diff\n", encoding="utf-8")
            (root / "deleted.marked").write_text(
                "text deleted with binary-style diff attributes\n", encoding="utf-8"
            )
            (root / "huge-source.txt").write_bytes(b"x" * 1_000_000 + b"\n")
            (root / "small-source.txt").write_text(
                "small source marker\n" * 40, encoding="utf-8"
            )
            (root / "old.marked").write_text(
                "text renamed with binary-style diff attributes\n", encoding="utf-8"
            )
            git("add", "--all")
            git("commit", "-q", "-m", "merge base")
            merge_base = git("rev-parse", "HEAD")

            git("checkout", "-q", "-b", "pr")
            (root / "huge-source.txt").rename(root / "huge-renamed.txt")
            (root / "huge-renamed.txt").write_bytes(b"x" * 999_999 + b"\n")
            (root / "small-source.txt").rename(root / "small-renamed.txt")
            (root / "old.marked").rename(root / "new.marked")
            (root / "deleted.txt").unlink()
            (root / "deleted.marked").unlink()
            git("add", "--all")
            git("commit", "-q", "-m", "PR changes")
            head_sha = git("rev-parse", "HEAD")

            git("checkout", "-q", "base")
            (root / "small-source.txt").write_bytes(b"y" * 1_000_000 + b"\n")
            (root / "deleted.txt").unlink()
            git("add", "--all")
            git("commit", "-q", "-m", "base branch advances")
            base_sha = git("rev-parse", "HEAD")
            self.assertNotEqual(merge_base, base_sha)

            ctx = root / ".review-context"
            (ctx / "head").mkdir(parents=True)
            subprocess.run(
                ["python3", "-c", source],
                cwd=root,
                env={
                    **os.environ,
                    "BASE_SHA": base_sha,
                    "REVIEW_HEAD_SHA": head_sha,
                },
                capture_output=True,
                text=True,
                check=True,
            )
            changed = json.loads((ctx / "changed-paths.json").read_text(encoding="utf-8"))
            reviewable = set(json.loads((ctx / "reviewable-paths.json").read_text(encoding="utf-8")))
            self.assertIn("deleted.txt", changed)
            self.assertIn("deleted.txt", reviewable)
            self.assertIn("deleted.marked", reviewable)
            self.assertIn("old.marked", reviewable)
            self.assertIn("small-source.txt", reviewable)
            self.assertIn("small-renamed.txt", reviewable)
            self.assertIn("huge-renamed.txt", reviewable)
            self.assertNotIn("huge-source.txt", reviewable)
            self.assertEqual(
                (ctx / "linked" / "base" / "deleted.marked").read_text(encoding="utf-8"),
                "text deleted with binary-style diff attributes\n",
            )
            self.assertEqual(
                (ctx / "linked" / "base" / "old.marked").read_text(encoding="utf-8"),
                "text renamed with binary-style diff attributes\n",
            )

    def test_oversized_reviewed_paths_preserve_verdict_and_mark_scope_unknown(self):
        paths = [
            f"src/{index:04d}-{'x' * 36}.py"
            for index in range(2_000)
        ]
        posted = run_post_step(
            make_review_body(verdict="approved", coverage="COMPLETE", reviewed_paths=paths),
            changed_paths=paths,
            sensitive_paths=[],
            sensitive_hit=False,
            reviewable_paths=paths,
        )
        self.assertIsNone(posted["error"])
        body = posted["comments"][0]["body"]
        marker = body.rsplit("<!-- pr-review-meta ", 1)[1].split(" -->", 1)[0]
        metadata = json.loads(marker)
        self.assertEqual(metadata["verdict"], "approved")
        self.assertEqual(metadata["reviewedPathsStatus"], "unknown_size_limit")
        self.assertNotIn("reviewedPaths", metadata)

    def test_braces_in_reviewed_paths_remain_compatible_with_metadata_readers(self):
        path = "docs/{policy}.md"
        posted = run_post_step(
            make_review_body(verdict="approved", coverage="COMPLETE", reviewed_paths=[path]),
            changed_paths=[path],
            sensitive_paths=[],
            sensitive_hit=False,
            reviewable_paths=[path],
        )
        self.assertIsNone(posted["error"])
        body = posted["comments"][0]["body"]
        self.assertIn(r"\u007bpolicy\u007d", body)
        final_line = body.splitlines()[-1]
        for reader_pattern in (
            r"<!-- pr-review-meta (\{[^\n]*\}) -->\s*$",
            r"^\s*<!-- pr-review-meta (\{[^{}\n]*\}) -->\s*$",
            r"^\s*<!-- pr-review-(?:meta|advisory) (\{[^{}\n]*\}) -->\s*$",
        ):
            match = re.search(reader_pattern, final_line)
            self.assertIsNotNone(match)
            metadata = json.loads(match.group(1))
            self.assertEqual(metadata["reviewedPaths"], [path])

    def test_scope_attestation_uses_explicit_inspected_paths_not_available_inventory(self):
        paths = ["src/a.py", "src/b.py"]
        posted = run_post_step(
            make_review_body(reviewed_paths=["src/a.py"]),
            changed_paths=paths,
            sensitive_paths=[],
            sensitive_hit=False,
            reviewable_paths=paths,
        )
        self.assertIsNone(posted["error"])
        body = posted["comments"][0]["body"]
        metadata = json.loads(body.rsplit("<!-- pr-review-meta ", 1)[1].split(" -->", 1)[0])
        self.assertEqual(metadata["reviewedPaths"], ["src/a.py"])
        self.assertEqual(
            metadata["reviewedPathsSource"],
            "reviewer_inspection_attestation_v1",
        )
        self.assertNotIn("pr-review-inspected-paths", body)
        self.assertEqual(body.count("pr-review-findings:v1"), 1)
        findings_marker = body.rsplit("<!-- pr-review-findings:v1 ", 1)[1].split(" -->", 1)[0]
        self.assertEqual(json.loads(findings_marker)["status"], "present")

        valid_marker = '<!-- pr-review-inspected-paths:v1 ["src/a.py"] -->'
        for case, review_body in (
            (
                "embedded-in-prose",
                make_review_body(reviewed_paths=["src/a.py"]).replace(
                    valid_marker,
                    f"Example: {valid_marker}",
                    1,
                ),
            ),
            (
                "multiline-inspection-marker",
                make_review_body(reviewed_paths=["src/a.py"]).replace(
                    valid_marker,
                    '<!-- pr-review-inspected-paths:v1\n["src/a.py"] -->',
                    1,
                ),
            ),
            (
                "multiline-findings-marker",
                make_review_body(reviewed_paths=["src/a.py"]).replace(
                    '<!-- pr-review-findings:v1 {"schema_version":1,"status":"present","findings":[]} -->',
                    '<!-- pr-review-findings:v1\n{"schema_version":1,"status":"present","findings":[]} -->',
                    1,
                ),
            ),
            (
                "unterminated-findings-marker",
                make_review_body(reviewed_paths=["src/a.py"]).replace(
                    '<!-- pr-review-findings:v1 {"schema_version":1,"status":"present","findings":[]} -->',
                    '<!-- pr-review-findings:v1 {"schema_version":1,"status":"present","findings":[]}',
                    1,
                ),
            ),
            (
                "blockquote",
                make_review_body(reviewed_paths=["src/a.py"]).replace(
                    valid_marker,
                    f"> {valid_marker}",
                    1,
                ),
            ),
        ):
            with self.subTest(case=case):
                untrusted = run_post_step(
                    review_body,
                    changed_paths=paths,
                    sensitive_paths=[],
                    sensitive_hit=False,
                    reviewable_paths=paths,
                )
                untrusted_body = untrusted["comments"][0]["body"]
                untrusted_meta = json.loads(
                    untrusted_body.rsplit("<!-- pr-review-meta ", 1)[1].split(" -->", 1)[0]
                )
                self.assertNotIn("reviewedPaths", untrusted_meta)
                self.assertEqual(
                    untrusted_meta["reviewedPathsStatus"],
                    "unknown_inspection_attestation",
                )

        unterminated_inspection = make_review_body(
            reviewed_paths=["src/a.py"]
        ).replace(valid_marker, '<!-- pr-review-inspected-paths:v1 ["src/a.py"]', 1)
        untrusted = run_post_step(
            unterminated_inspection,
            changed_paths=paths,
            sensitive_paths=[],
            sensitive_hit=False,
            reviewable_paths=paths,
        )
        untrusted_body = untrusted["comments"][0]["body"]
        untrusted_meta = json.loads(
            untrusted_body.rsplit("<!-- pr-review-meta ", 1)[1].split(" -->", 1)[0]
        )
        self.assertNotIn("reviewedPaths", untrusted_meta)
        self.assertEqual(
            untrusted_meta["reviewedPathsStatus"],
            "unknown_inspection_attestation",
        )

        for case, review_body in (
            (
                "missing",
                make_review_body().replace(
                    "<!-- pr-review-inspected-paths:v1 [] -->\n",
                    "",
                    1,
                ),
            ),
            (
                "duplicate",
                make_review_body(reviewed_paths=["src/a.py", "src/a.py"]),
            ),
        ):
            with self.subTest(case=case):
                unverified = run_post_step(
                    review_body,
                    changed_paths=paths,
                    sensitive_paths=[],
                    sensitive_hit=False,
                    reviewable_paths=paths,
                )
                self.assertIsNone(unverified["error"])
                unverified_body = unverified["comments"][0]["body"]
                unverified_meta = json.loads(
                    unverified_body.rsplit("<!-- pr-review-meta ", 1)[1].split(" -->", 1)[0]
                )
                self.assertNotIn("reviewedPaths", unverified_meta)
                self.assertEqual(
                    unverified_meta["reviewedPathsStatus"],
                    "unknown_inspection_attestation",
                )

        unavailable = run_post_step(
            make_review_body(reviewed_paths=["src/unreadable.py"]),
            changed_paths=paths + ["src/unreadable.py"],
            sensitive_paths=[],
            sensitive_hit=False,
            reviewable_paths=paths,
        )
        self.assertIsNone(unavailable["error"])
        unavailable_body = unavailable["comments"][0]["body"]
        unavailable_meta = json.loads(
            unavailable_body.rsplit("<!-- pr-review-meta ", 1)[1].split(" -->", 1)[0]
        )
        self.assertNotIn("reviewedPaths", unavailable_meta)
        self.assertEqual(
            unavailable_meta["reviewedPathsStatus"],
            "unknown_inspection_attestation",
        )

    def test_pr_review_workflow_never_skips_technical_review_on_sensitive_paths(self):
        for step in REVIEW_STEPS:
            cond = str(step.get("if", ""))
            self.assertNotIn(
                "sensitive_hit",
                cond,
                f"Step {step.get('name')!r} must not short-circuit technical review on sensitive_hit",
            )
        intake_default = INTAKE_WF[True]["workflow_call"]["inputs"]["sensitive-path-regex"]["default"]
        self.assertEqual(intake_default, DEFAULT_SENSITIVE_REGEX)

    def test_trust_step_records_sensitive_paths_without_suppressing_review(self):
        hit = run_trust_step(["src/app.py", "CONTRIBUTING.md", ".github/workflows/ci.yml", "sub/AGENTS.md"])
        self.assertEqual(hit["outputs"]["sensitive_hit"], "true")
        self.assertEqual(hit["outputs"]["sensitive_count"], "3")
        self.assertEqual(
            hit["sensitivePaths"],
            [".github/workflows/ci.yml", "CONTRIBUTING.md", "sub/AGENTS.md"],
        )

        clean = run_trust_step(["src/app.py", "tests/test_app.py"])
        self.assertEqual(clean["outputs"]["sensitive_hit"], "false")
        self.assertEqual(clean["outputs"]["sensitive_count"], "0")
        self.assertEqual(clean["sensitivePaths"], [])

    def test_acceptance_1_clean_technical_review_without_human_approval_blocks_on_human_gate(self):
        changed = ["CONTRIBUTING.md", "src/app.py"]
        sensitive = ["CONTRIBUTING.md"]
        posted = run_post_step(
            make_review_body(head=HEAD_1, verdict="approved", coverage="COMPLETE", tradeoff=False),
            changed_paths=changed,
            sensitive_paths=sensitive,
        )
        self.assertIsNone(posted["error"])
        self.assertEqual(len(posted["comments"]), 1)
        self.assertEqual(len(posted["dispatches"]), 1)
        body = posted["comments"][0]["body"]
        self.assertTrue(body.startswith("<h3>Code Review Summary</h3>"))
        self.assertIn("assets/spell-decomposer/approved.svg", body)
        self.assertIn("**Verdict:** APPROVED", body)
        self.assertIn("**Trade-off check:** REQUIRED", body)
        self.assertIn(f"Reviewed base: `main` (`{BASE_SHA}`)", body)
        self.assertIn("Coverage: `COMPLETE` (2 changed path(s), including 1 sensitive path(s))", body)
        self.assertIn("#### Sensitive-path human approval required", body)
        self.assertIn("- `CONTRIBUTING.md`", body)

        meta_line = body.splitlines()[-1]
        meta = json.loads(meta_line[len("<!-- pr-review-meta "):-len(" -->")])
        self.assertEqual(meta["verdict"], "approved")
        self.assertEqual(meta["coverage"], "COMPLETE")
        self.assertTrue(meta["tradeoff"])
        self.assertTrue(meta["sensitive"])
        self.assertFalse(meta["designTradeoff"])

        intake = IntakeHarness(files=[{"filename": "CONTRIBUTING.md"}, {"filename": "src/app.py"}])
        intake.run(event_name="pull_request_target", action="opened")
        self.assertIn("review:needed", intake.labels)
        self.assertIn("human:tradeoff-review", intake.labels)

        intake.add_comment("mv2sa-pr-reviewer[bot]", body)
        intake.run(event_name="workflow_dispatch")

        self.assertIn("review:approved", intake.labels)
        self.assertNotIn("review:needs-changes", intake.labels)
        self.assertIn("human:tradeoff-review", intake.labels)
        self.assertNotIn("human:tradeoff-approved", intake.labels)
        gate = intake.latest_gate_status()
        self.assertEqual(gate["state"], "failure")
        self.assertEqual(gate["description"], "#74@main | Code approved; blocked by: human:tradeoff-review")

    def test_acceptance_2_human_approval_present_does_not_waive_blocked_or_incomplete_review(self):
        files = [{"filename": ".github/workflows/ci.yml"}]
        intake = IntakeHarness(files=files)
        intake.run(event_name="pull_request_target", action="opened")

        # Owner approves sensitive change on H1 before technical review finishes.
        intake.apply_label_event("mv2sa", "human:tradeoff-approved")
        self.assertIn("human:tradeoff-approved", intake.labels)
        self.assertNotIn("human:tradeoff-review", intake.labels)
        self.assertIn("review:needed", intake.labels)
        gate_pre = intake.latest_gate_status()
        self.assertEqual(gate_pre["state"], "failure")
        self.assertEqual(gate_pre["description"], "#74@main | Blocked by: review:needed (trade-off approved)")

        # 2a. Technical review returns INCOMPLETE: stays on review:needed (not approved, not needs-changes).
        incomplete_post = run_post_step(
            make_review_body(head=HEAD_1, verdict="incomplete", coverage="INCOMPLETE", tradeoff=False),
            changed_paths=[".github/workflows/ci.yml"],
            sensitive_paths=[".github/workflows/ci.yml"],
        )
        self.assertIsNone(incomplete_post["error"])
        inc_body = incomplete_post["comments"][0]["body"]
        self.assertIn("**Verdict:** INCOMPLETE", inc_body)
        self.assertIn("Coverage: `INCOMPLETE`", inc_body)
        self.assertIn("assets/spell-decomposer/needs-changes.svg", inc_body)
        self.assertNotIn("assets/spell-decomposer/approved.svg", inc_body)

        intake.add_comment("mv2sa-pr-reviewer[bot]", inc_body)
        intake.run(event_name="workflow_dispatch")
        self.assertIn("review:needed", intake.labels)
        self.assertNotIn("review:approved", intake.labels)
        self.assertNotIn("review:needs-changes", intake.labels)
        self.assertIn("human:tradeoff-approved", intake.labels)
        gate_inc = intake.latest_gate_status()
        self.assertEqual(gate_inc["state"], "failure")
        self.assertEqual(gate_inc["description"], "#74@main | Blocked by: review:needed (trade-off approved)")

        # 2b. Technical review finds real P0/P1 blockers -> review:needs-changes keeps PR blocked.
        blocked_post = run_post_step(
            make_review_body(head=HEAD_1, verdict="needs-changes", coverage="COMPLETE", tradeoff=False),
            changed_paths=[".github/workflows/ci.yml"],
            sensitive_paths=[".github/workflows/ci.yml"],
        )
        self.assertIsNone(blocked_post["error"])
        intake.add_comment("mv2sa-pr-reviewer[bot]", blocked_post["comments"][0]["body"])
        intake.run(event_name="workflow_dispatch")
        self.assertIn("review:needs-changes", intake.labels)
        self.assertNotIn("review:approved", intake.labels)
        gate_blocked = intake.latest_gate_status()
        self.assertEqual(gate_blocked["state"], "failure")
        self.assertEqual(gate_blocked["description"], "#74@main | Blocked by: review:needs-changes (trade-off approved)")

        # 2c. Model cannot smuggle verdict=approved with coverage=INCOMPLETE or missing coverage
        # (fail closed in both pr-review.yml post/provider validators and pr-intake.yml).
        bad_post = run_post_step(
            make_review_body(head=HEAD_1, verdict="approved", coverage="INCOMPLETE", tradeoff=False),
            changed_paths=[".github/workflows/ci.yml"],
            sensitive_paths=[".github/workflows/ci.yml"],
        )
        self.assertIn("Cannot issue 'approved' verdict when review coverage is INCOMPLETE", bad_post["error"])
        self.assertEqual(bad_post["comments"], [])

        missing_cov_post = run_post_step(
            make_review_body(head=HEAD_1, verdict="approved", include_coverage_field=False, tradeoff=False),
            changed_paths=[".github/workflows/ci.yml"],
            sensitive_paths=[".github/workflows/ci.yml"],
        )
        self.assertIn("Approved review verdict requires explicit coverage: 'COMPLETE'", missing_cov_post["error"])
        self.assertEqual(missing_cov_post["comments"], [])

        # ROTATE provider validator also rejects newly generated approvals missing explicit coverage.
        run_step_script = next(
            s["run"] for s in REVIEW_STEPS if s.get("name", "").startswith("Run read-only PR review agent")
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".review-context").mkdir()
            (root / ".review-context/focus.txt").write_text("", encoding="utf-8")
            cli = root / "opencode"
            cli.write_text("#!/bin/bash\ncat response.json\n", encoding="utf-8")
            cli.chmod(0o700)
            missing_body = make_review_body(head=HEAD_1, verdict="approved", include_coverage_field=False, tradeoff=False)
            (root / "response.json").write_text(
                json.dumps({"type": "text", "part": {"messageID": "m1", "text": missing_body}}),
                encoding="utf-8",
            )
            env = {
                "PATH": f"{root}:/usr/bin:/bin",
                "RUNNER_TEMP": str(root),
                "ROTATE": "true",
                "ACTIVE_MODELS": "openai/example",
                "OPENAI_API_KEY": "fake-key",
                "PR_NUMBER": "74",
                "REVIEW_HEAD_SHA": HEAD_1,
                "BASE_REF": "main",
                "REVIEW_ROUND": "1",
                "REVIEW_MODE": "full",
            }
            res = subprocess.run(
                ["bash", "-e", "-c", run_step_script],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertFalse((root / "review-comment.md").exists())

        for bad_cov_json in ('"INCOMPLETE"', "null", "false"):
            with self.subTest(intake_coverage=bad_cov_json):
                spoofed_intake = IntakeHarness(files=files)
                spoofed_intake.run(event_name="pull_request_target", action="opened")
                spoofed_intake.apply_label_event("mv2sa", "human:tradeoff-approved")
                spoofed_intake.add_comment(
                    "mv2sa-pr-reviewer[bot]",
                    f'<h3>Code Review Summary</h3>\n<!-- pr-review-meta {{"head":"{HEAD_1}","base":"main","verdict":"approved","coverage":{bad_cov_json},"tradeoff":true,"sensitive":true,"designTradeoff":false}} -->',
                )
                spoofed_intake.run(event_name="workflow_dispatch")
                self.assertIn("review:needed", spoofed_intake.labels)
                self.assertNotIn("review:approved", spoofed_intake.labels)
                self.assertEqual(spoofed_intake.latest_gate_status()["state"], "failure")

        # 2d. Failed review execution reports INCOMPLETE explicitly and removes progress comment.
        failed = run_fail_step(head=HEAD_1, base_sha=BASE_SHA, base_ref="main", trigger="manual", progress_comment_id=55)
        self.assertIsNone(failed["error"])
        self.assertEqual(len(failed["deleted"]), 1)
        self.assertEqual(failed["deleted"][0]["comment_id"], 55)
        self.assertEqual(len(failed["comments"]), 1)
        fail_body = failed["comments"][0]["body"]
        self.assertIn("**INCOMPLETE**", fail_body)
        self.assertIn(f"`{HEAD_1[:7]}`", fail_body)
        self.assertIn("`main`", fail_body)
        attempt_line = fail_body.splitlines()[-1]
        attempt = json.loads(attempt_line[len("<!-- pr-review-attempt "):-len(" -->")])
        self.assertEqual(attempt["status"], "INCOMPLETE")
        self.assertEqual(attempt["outcome"], "failed")

    def test_acceptance_3_both_independent_technical_review_and_human_approval_allow_on_same_head(self):
        files = [{"filename": ".github/workflows/ci.yml"}]
        clean_post = run_post_step(
            make_review_body(head=HEAD_1, verdict="approved", coverage="COMPLETE", tradeoff=False),
            changed_paths=[".github/workflows/ci.yml"],
            sensitive_paths=[".github/workflows/ci.yml"],
        )
        self.assertIsNone(clean_post["error"])
        clean_body = clean_post["comments"][0]["body"]

        # 3a. Clean automated review first, then owner applies human:tradeoff-approved on H1.
        intake_a = IntakeHarness(files=files)
        intake_a.run(event_name="pull_request_target", action="opened")
        intake_a.add_comment("mv2sa-pr-reviewer[bot]", clean_body)
        intake_a.run(event_name="workflow_dispatch")
        self.assertEqual(intake_a.latest_gate_status()["state"], "failure")

        intake_a.apply_label_event("mv2sa", "human:tradeoff-approved")
        self.assertIn("review:approved", intake_a.labels)
        self.assertIn("human:tradeoff-approved", intake_a.labels)
        self.assertNotIn("human:tradeoff-review", intake_a.labels)
        gate_a = intake_a.latest_gate_status()
        self.assertEqual(gate_a["state"], "success")
        self.assertIn("Approved", gate_a["description"])
        self.assertIn("(trade-off approved)", gate_a["description"])

        # 3b. PR #74 order: owner applies human:tradeoff-approved on H1 first, then clean review finishes on H1.
        intake_b = IntakeHarness(files=files)
        intake_b.run(event_name="pull_request_target", action="opened")
        intake_b.apply_label_event("mv2sa", "human:tradeoff-approved")
        self.assertEqual(intake_b.latest_gate_status()["state"], "failure")

        intake_b.add_comment("mv2sa-pr-reviewer[bot]", clean_body)
        intake_b.run(event_name="workflow_dispatch")
        self.assertIn("review:approved", intake_b.labels)
        self.assertIn("human:tradeoff-approved", intake_b.labels)
        self.assertNotIn("human:tradeoff-review", intake_b.labels)
        gate_b = intake_b.latest_gate_status()
        self.assertEqual(gate_b["state"], "success")
        self.assertIn("(trade-off approved)", gate_b["description"])

        # 3c. Owner pre-approved H1, then review flags a NEW design trade-off -> must re-block on human:tradeoff-review.
        design_post = run_post_step(
            make_review_body(head=HEAD_1, verdict="approved", coverage="COMPLETE", tradeoff=True),
            changed_paths=[".github/workflows/ci.yml"],
            sensitive_paths=[".github/workflows/ci.yml"],
        )
        design_meta = json.loads(
            design_post["comments"][0]["body"].splitlines()[-1][len("<!-- pr-review-meta "):-len(" -->")]
        )
        self.assertTrue(design_meta["sensitive"])
        self.assertTrue(design_meta["designTradeoff"])

        intake_c = IntakeHarness(files=files)
        intake_c.run(event_name="pull_request_target", action="opened")
        intake_c.apply_label_event("mv2sa", "human:tradeoff-approved")
        intake_c.add_comment("mv2sa-pr-reviewer[bot]", design_post["comments"][0]["body"])
        intake_c.run(event_name="workflow_dispatch")
        self.assertIn("review:approved", intake_c.labels)
        self.assertIn("human:tradeoff-review", intake_c.labels)
        self.assertNotIn("human:tradeoff-approved", intake_c.labels)
        self.assertEqual(intake_c.latest_gate_status()["state"], "failure")

        # 3d. Co-applied review:approved + human:tradeoff-approved on sensitive PR works in both event orders.
        for first_label, second_label in [
            ("review:approved", "human:tradeoff-approved"),
            ("human:tradeoff-approved", "review:approved"),
        ]:
            with self.subTest(order=(first_label, second_label)):
                intake_d = IntakeHarness(files=files)
                intake_d.run(event_name="pull_request_target", action="opened")
                # Simulate GitHub dropdown applying both labels before event 1 runs.
                intake_d.labels = [l for l in intake_d.labels if l != "review:needed"]
                for lbl in (first_label, second_label):
                    if lbl not in intake_d.labels:
                        intake_d.labels.append(lbl)
                    eid = intake_d._tick_id()
                    intake_d.timeline.append({
                        "event": "labeled",
                        "id": eid,
                        "created_at": intake_d._ts(eid),
                        "label": {"name": lbl},
                        "actor": {"login": "mv2sa", "type": "User"},
                    })
                intake_d.run(event_name="pull_request_target", action="labeled", changed_label=first_label)
                self.assertEqual(intake_d.latest_gate_status()["state"], "failure")
                intake_d.run(event_name="pull_request_target", action="labeled", changed_label=second_label)
                self.assertEqual(intake_d.latest_gate_status()["state"], "success")

    def test_acceptance_4_head_changes_invalidate_stale_approvals_independently_and_non_sensitive_stays_normal(self):
        files = [{"filename": ".github/workflows/ci.yml"}]
        intake = IntakeHarness(files=files, author="mv2sa", author_association="OWNER")
        intake.run(event_name="pull_request_target", action="opened")

        clean_h1 = run_post_step(
            make_review_body(head=HEAD_1, verdict="approved", coverage="COMPLETE", tradeoff=False),
            changed_paths=[".github/workflows/ci.yml"],
            sensitive_paths=[".github/workflows/ci.yml"],
            head=HEAD_1,
        )
        intake.add_comment("mv2sa-pr-reviewer[bot]", clean_h1["comments"][0]["body"])
        intake.run(event_name="workflow_dispatch")
        intake.apply_label_event("mv2sa", "human:tradeoff-approved")
        self.assertEqual(intake.latest_gate_status(HEAD_1)["state"], "success")

        # Pre-re-review invalidation on SAME HEAD H1 revokes review:approved but keeps human:tradeoff-approved witness.
        intake.run(event_name="workflow_dispatch", invalidate_approval=True)
        self.assertIn("review:needed", intake.labels)
        self.assertNotIn("review:approved", intake.labels)
        self.assertIn("human:tradeoff-approved", intake.labels)
        inv_status = intake.latest_gate_status(HEAD_1)
        self.assertEqual(inv_status["state"], "failure")
        self.assertIn("(trade-off approved)", inv_status["description"])

        # Re-approve H1 cleanly via new bot review on same H1 -> succeeds again.
        intake.add_comment("mv2sa-pr-reviewer[bot]", clean_h1["comments"][0]["body"])
        intake.run(event_name="workflow_dispatch")
        self.assertEqual(intake.latest_gate_status(HEAD_1)["state"], "success")

        # New commit H2 pushed: BOTH review:approved AND human:tradeoff-approved MUST be invalidated on H2!
        intake.push_head(HEAD_2, files=files)
        self.assertIn("review:needed", intake.labels)
        self.assertNotIn("review:approved", intake.labels)
        self.assertIn("human:tradeoff-review", intake.labels)
        self.assertNotIn("human:tradeoff-approved", intake.labels)
        gate_h2 = intake.latest_gate_status(HEAD_2)
        self.assertEqual(gate_h2["state"], "failure")
        self.assertEqual(gate_h2["description"], "#74@main | Blocked by: review:needed, human:tradeoff-review")
        self.assertNotIn("(trade-off approved)", gate_h2["description"])

        # Clean review on H2 without renewed human approval keeps H2 blocked on human:tradeoff-review.
        clean_h2 = run_post_step(
            make_review_body(head=HEAD_2, verdict="approved", coverage="COMPLETE", tradeoff=False),
            changed_paths=[".github/workflows/ci.yml"],
            sensitive_paths=[".github/workflows/ci.yml"],
            head=HEAD_2,
        )
        intake.add_comment("mv2sa-pr-reviewer[bot]", clean_h2["comments"][0]["body"])
        intake.run(event_name="workflow_dispatch")
        self.assertIn("review:approved", intake.labels)
        self.assertIn("human:tradeoff-review", intake.labels)
        self.assertEqual(intake.latest_gate_status(HEAD_2)["state"], "failure")

        # Owner deleting human:tradeoff-review without applying human:tradeoff-approved cannot bypass sensitive gate.
        intake.apply_label_event("mv2sa", "human:tradeoff-review", event_type="unlabeled")
        self.assertIn("human:tradeoff-review", intake.labels)
        self.assertEqual(intake.latest_gate_status(HEAD_2)["state"], "failure")

        # Bots and non-admin collaborators cannot supply human:tradeoff-approved.
        for actor, actor_type in [
            ("mv2sa-pr-reviewer[bot]", "Bot"),
            ("github-actions[bot]", "Bot"),
            ("collab", "User"),
        ]:
            with self.subTest(unauthorized_actor=actor):
                intake.apply_label_event(actor, "human:tradeoff-approved", actor_type=actor_type)
                self.assertNotIn("human:tradeoff-approved", intake.labels)
                self.assertIn("human:tradeoff-review", intake.labels)
                self.assertEqual(intake.latest_gate_status(HEAD_2)["state"], "failure")

        # Authorized owner approval on H2 clears the gate.
        intake.apply_label_event("mv2sa", "human:tradeoff-approved")
        self.assertEqual(intake.latest_gate_status(HEAD_2)["state"], "success")

        # Truncated file list fails closed (requires human:tradeoff-approved even if visible paths look non-sensitive).
        trunc = IntakeHarness(files=[{"filename": "src/app.py"}], changed_files=5000)
        trunc.run(event_name="pull_request_target", action="opened")
        self.assertIn("human:tradeoff-review", trunc.labels)

        # Draft synchronize on sensitive PR drops stale human:tradeoff-approved.
        draft_pr = IntakeHarness(files=files, draft=True)
        draft_pr.labels = ["human:tradeoff-approved"]
        draft_pr.push_head(HEAD_2, files=files)
        self.assertNotIn("human:tradeoff-approved", draft_pr.labels)

        # Non-sensitive PR retains normal review and merge requirements (no human:tradeoff-review).
        normal = IntakeHarness(files=[{"filename": "src/app.py"}])
        normal.run(event_name="pull_request_target", action="opened")
        self.assertIn("review:needed", normal.labels)
        self.assertNotIn("human:tradeoff-review", normal.labels)

        normal_post = run_post_step(
            make_review_body(head=HEAD_1, verdict="approved", coverage="COMPLETE", tradeoff=False),
            changed_paths=["src/app.py"],
            sensitive_paths=[],
        )
        self.assertIsNone(normal_post["error"])
        normal_meta = json.loads(
            normal_post["comments"][0]["body"].splitlines()[-1][len("<!-- pr-review-meta "):-len(" -->")]
        )
        self.assertNotIn("sensitive", normal_meta)
        self.assertFalse(normal_meta["tradeoff"])

        normal.add_comment("mv2sa-pr-reviewer[bot]", normal_post["comments"][0]["body"])
        normal.run(event_name="workflow_dispatch")
        self.assertIn("review:approved", normal.labels)
        self.assertNotIn("human:tradeoff-review", normal.labels)
        self.assertEqual(normal.latest_gate_status()["state"], "success")

    def test_review_helpers_load_from_called_revision_or_stop_before_checkout(self):
        self.assertEqual(DECISION_SOURCE_STEP["env"], {"REVIEW_WORKFLOW_SHA": "${{ job.workflow_sha }}"})
        self.assertEqual(DECISION_SOURCE_STEP["if"], STATE_STEP["if"])
        self.assertEqual(STATE_STEP["env"]["REVIEW_CONTEXT_CODE"], "${{ steps.decision-source.outputs.context }}")
        self.assertEqual(POST_STEP["env"]["REVIEW_PUBLICATION_CODE"], "${{ steps.decision-source.outputs.publication }}")
        checkout = next(step for step in REVIEW_STEPS if step.get("uses", "").startswith("actions/checkout@"))
        self.assertLess(REVIEW_STEPS.index(DECISION_SOURCE_STEP), REVIEW_STEPS.index(checkout))
        helpers = {"context": CONTEXT_HELPER, "publication": PUBLICATION_HELPER}
        catalog = json.loads((ROOT / "policy/workflow-compatibility.json").read_text())
        for helper in helpers.values():
            self.assertIn(str(helper.relative_to(ROOT)), catalog["workflows"]["pr-review.yml"]["dependencies"])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            curl = root / "curl"
            curl.write_text(
                '#!/bin/bash\n'
                'url="${@: -1}"\n'
                'printf "%s\\n" "$url" >> "$RUNNER_TEMP/curl-args"\n'
                'if [[ "$FAKE_CURL_STATUS" == 404 && "$url" == */review-publication.cjs ]]; then exit 22; fi\n'
                'cp "$FIXTURE_SCRIPTS/${url##*/}" "${@: -4:1}"\n'
                'if [[ "$FAKE_CURL_STATUS" == 302 ]]; then printf 302; else printf 200; fi\n'
            )
            curl.chmod(0o755)
            output = root / "output"
            args_log = root / "curl-args"
            for sha, http_status, expected_status in [("", "200", 1), ("refs/heads/main", "200", 1),
                                                        (HEAD_1, "404", 22), (HEAD_1, "302", 1), (HEAD_1, "200", 0)]:
                with self.subTest(sha=sha, http_status=http_status):
                    args_log.unlink(missing_ok=True)
                    output.write_text("")
                    result = subprocess.run(
                        ["bash", "-e", "-c", DECISION_SOURCE_STEP["run"]],
                        env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "GITHUB_OUTPUT": str(output),
                             "RUNNER_TEMP": tmp, "REVIEW_WORKFLOW_SHA": sha, "FIXTURE_SCRIPTS": str(CONTEXT_HELPER.parent),
                             "FAKE_CURL_STATUS": http_status},
                        capture_output=True, text=True,
                    )
                    self.assertEqual(result.returncode, expected_status, result.stderr)
                    if sha == HEAD_1:
                        expected_helpers = [CONTEXT_HELPER] if http_status == "302" else list(helpers.values())
                        self.assertEqual(args_log.read_text().splitlines(), [
                            f"https://raw.githubusercontent.com/mv2sa/.github/{sha}/scripts/{helper.name}"
                            for helper in expected_helpers
                        ])
                    else:
                        self.assertFalse(args_log.exists())
                    if expected_status:
                        self.assertEqual(output.read_text(), "")
                    else:
                        paths = dict(line.split("=", 1) for line in output.read_text().splitlines())
                        self.assertEqual(paths.keys(), helpers.keys())
                        for name, helper in helpers.items():
                            self.assertEqual(Path(paths[name]).read_bytes(), helper.read_bytes())

    def test_context_decisions_keep_only_matching_prior_review_metadata(self):
        decisions = runpy.run_path(str(CONTEXT_HELPER))
        self.assertEqual(decisions["parse_review_focus"](" /review full\tπ $HOME\r\n/ignored"), (True, "π $HOME"))
        self.assertEqual(decisions["parse_review_focus"]("/review fullish\nignored"), (False, "fullish"))
        self.assertEqual([decisions["parse_convergence_cap"](value) for value in ["", "bad", "3.5", "NaN"]],
                         [4, 4, 3, 0])

        def comment(number, meta, login="github-actions[bot]", tail=""):
            return {"id": number, "user": {"login": login},
                    "body": f"<h3>Code Review Summary</h3>\r\n<!-- pr-review-meta {meta} -->{tail}"}

        approve = json.dumps({"head": HEAD_1, "base": "main", "coverage": "complete"})
        incomplete = json.dumps({"head": HEAD_2, "base": "main", "coverage": False})
        comments = [
            comment(8, incomplete, login="reviewer[bot]"), comment(5, "{broken}"),
            comment(4, approve, tail="\r\nTrailing text"), comment(3, approve, login="untrusted[bot]"),
            comment(2, approve.replace("main", "stable")), comment(1, approve),
        ]
        selected = decisions["select_prior_reviews"](comments, {"github-actions[bot]", "reviewer[bot]"}, "main")
        self.assertEqual([item["id"] for item in selected], [1, 8])
        self.assertEqual([decisions["is_incomplete_review"](item) for item in selected], [False, True])

    def test_state_step_preserves_partial_findings_and_forces_full_after_incomplete_review(self):
        def run_state(issue_comments):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                ctx = root / ".review-context"
                (ctx / "linked").mkdir(parents=True)
                (ctx / "pr.json").write_text(
                    json.dumps({"title": "PR", "body": "", "author": {"login": "mv2sa"}}),
                    encoding="utf-8",
                )
                (ctx / "review-comments.json").write_text("[]", encoding="utf-8")
                (ctx / "sensitive-paths.json").write_text(
                    json.dumps([".github/workflows/ci.yml"]),
                    encoding="utf-8",
                )
                (ctx / "issue-comments.json").write_text(json.dumps(issue_comments), encoding="utf-8")
                gh_output = root / "gh_output"
                gh_output.write_text("", encoding="utf-8")
                env = {
                    **os.environ,
                    "ROTATE": "false",
                    "GH_TOKEN": "dummy",
                    "REVIEW_REPOSITORY": "mv2sa/agent-toolkit",
                    "REVIEW_BOT_LOGIN": "mv2sa-pr-reviewer[bot]",
                    "BLIND_CONTEXT": "false",
                    "REVIEW_CONTEXT_CODE": str(CONTEXT_HELPER),
                    "BASE_SHA": BASE_SHA,
                    "BASE_REF": "main",
                    "REVIEW_HEAD_SHA": HEAD_2,
                    "COMMENT_BODY": "/review",
                    "CONVERGENCE_CAP": "4",
                    "CONFIGURED_MODELS": "openai/gpt-6.3-astra#medium",
                    "CONFIGURED_DELTA_MODELS": "openai/gpt-6.3-astra#medium",
                    "RESOLVED_MODELS": "openai/gpt-6.3-astra#medium",
                    "RESOLVED_DELTA_MODELS": "openai/gpt-6.3-astra#medium",
                    "GITHUB_OUTPUT": str(gh_output),
                }
                subprocess.run(
                    ["bash", "-e", "-c", STATE_STEP["run"]],
                    cwd=root,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                return (
                    json.loads((ctx / "review-state.json").read_text(encoding="utf-8")),
                    json.loads((ctx / "prior-reviews.json").read_text(encoding="utf-8")),
                )

        # Case 1: Single prior INCOMPLETE review forces full pass and stays visible in prior-reviews.json.
        state1, prior1 = run_state([
            {
                "id": 10,
                "created_at": "2026-12-31T00:01:00Z",
                "user": {"login": "mv2sa-pr-reviewer[bot]", "type": "Bot"},
                "body": (
                    "<h3>Code Review Summary</h3>\n"
                    f'<!-- pr-review-meta {{"head":"{HEAD_1}","base":"main","baseSha":"{BASE_SHA}","verdict":"incomplete","coverage":"INCOMPLETE","mode":"full"}} -->'
                ),
            }
        ])
        self.assertEqual(state1["round"], 1)
        self.assertEqual(state1["mode"], "full")
        self.assertEqual(state1["deltaBasis"], "prior-review-incomplete-full-fallback")
        self.assertTrue(state1["sensitiveHit"])
        self.assertEqual(state1["sensitivePaths"], [".github/workflows/ci.yml"])
        self.assertEqual(prior1["completedRounds"], 0)
        self.assertEqual(len(prior1["priorReviews"]), 1)
        self.assertEqual(prior1["priorReviews"][0]["coverage"], "INCOMPLETE")

        # Case 2: Older complete approval followed by partial needs-changes reporting a P0 blocker
        # MUST preserve the confirmed P0 blocker in prior-reviews.json AND force a full pass
        # (never reusing the older approval as a delta or base-sync baseline).
        state2, prior2 = run_state([
            {
                "id": 10,
                "created_at": "2026-12-31T00:01:00Z",
                "user": {"login": "mv2sa-pr-reviewer[bot]", "type": "Bot"},
                "body": (
                    "<h3>Code Review Summary</h3>\nAll clear.\n"
                    f'<!-- pr-review-meta {{"head":"{HEAD_1}","base":"main","baseSha":"{BASE_SHA}","verdict":"approved","coverage":"COMPLETE","mode":"full"}} -->'
                ),
            },
            {
                "id": 20,
                "created_at": "2026-12-31T00:05:00Z",
                "user": {"login": "mv2sa-pr-reviewer[bot]", "type": "Bot"},
                "body": (
                    "<h3>Code Review Summary</h3>\n1. BLOCKER P0: Workflow token escalation in .github/workflows/ci.yml:12\n"
                    f'<!-- pr-review-meta {{"head":"{HEAD_1}","base":"main","baseSha":"{BASE_SHA}","verdict":"needs-changes","coverage":"INCOMPLETE","mode":"delta"}} -->'
                ),
            },
        ])
        self.assertEqual(state2["round"], 2)
        self.assertEqual(state2["mode"], "full")
        self.assertEqual(state2["deltaBasis"], "prior-review-incomplete-full-fallback")
        self.assertEqual(state2["priorVerdict"], "needs-changes")
        self.assertEqual(prior2["completedRounds"], 1)
        self.assertEqual(len(prior2["priorReviews"]), 2)
        self.assertEqual(prior2["priorReviews"][1]["verdict"], "needs-changes")
        self.assertEqual(prior2["priorReviews"][1]["coverage"], "INCOMPLETE")
        self.assertIn("Workflow token escalation", prior2["priorReviews"][1]["body"])

    def test_rotation_first_round_retry_after_incomplete_strips_peer_bots_and_keeps_own_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx = root / ".review-context"
            (ctx / "linked").mkdir(parents=True)
            (ctx / "pr.json").write_text(
                json.dumps({
                    "title": "PR",
                    "body": "Fixes #56",
                    "author": {"login": "mv2sa"},
                    "reviews": [{"author": {"login": "copilot-pull-request-reviewer"}, "body": "Peer review"}],
                    "comments": [{"author": {"login": "coderabbitai"}, "body": "Peer summary"}],
                }),
                encoding="utf-8",
            )
            (ctx / "sensitive-paths.json").write_text(json.dumps([".github/workflows/ci.yml"]), encoding="utf-8")
            (ctx / "review-comments.json").write_text(
                json.dumps([
                    {"id": 1, "user": {"login": "copilot-pull-request-reviewer[bot]", "type": "Bot"}, "body": "Copilot inline"},
                    {"id": 2, "user": {"login": "mv2sa-pr-reviewer[bot]", "type": "Bot"}, "body": "Own prior inline"},
                    {"id": 3, "user": {"login": "mv2sa", "type": "User"}, "body": "Maintainer note"},
                ]),
                encoding="utf-8",
            )
            (ctx / "linked/56.json").write_text(
                json.dumps({
                    "number": 56,
                    "comments": [
                        {"author": {"login": "mv2sa", "__typename": "User"}, "authorAssociation": "OWNER", "body": "Owner spec"},
                        {"author": {"login": "coderabbitai[bot]", "__typename": "Bot"}, "authorAssociation": "NONE", "body": "Bot noise"},
                    ],
                }),
                encoding="utf-8",
            )
            (ctx / "issue-comments.json").write_text(
                json.dumps([
                    {
                        "id": 10,
                        "created_at": "2026-12-31T00:01:00Z",
                        "user": {"login": "mv2sa-pr-reviewer[bot]", "type": "Bot"},
                        "body": (
                            "<h3>Code Review Summary</h3>\n1. BLOCKER P0: Own partial finding\n"
                            f'<!-- pr-review-meta {{"head":"{HEAD_1}","base":"main","baseSha":"{BASE_SHA}","verdict":"needs-changes","coverage":"INCOMPLETE","mode":"full"}} -->'
                        ),
                    },
                    {
                        "id": 11,
                        "created_at": "2026-12-31T00:02:00Z",
                        "user": {"login": "coderabbitai[bot]", "type": "Bot"},
                        "body": "CodeRabbit peer assessment",
                    },
                    {
                        "id": 12,
                        "created_at": "2026-12-31T00:03:00Z",
                        "user": {"login": "mv2sa", "type": "User"},
                        "author_association": "OWNER",
                        "body": "Clarification from owner",
                    },
                ]),
                encoding="utf-8",
            )
            gh_output = root / "gh_output"
            gh_output.write_text("", encoding="utf-8")
            env = {
                **os.environ,
                "ROTATE": "true",
                "GH_TOKEN": "dummy",
                "REVIEW_REPOSITORY": "mv2sa/agent-toolkit",
                "REVIEW_BOT_LOGIN": "mv2sa-pr-reviewer[bot]",
                "BLIND_CONTEXT": "false",
                "REVIEW_CONTEXT_CODE": str(CONTEXT_HELPER),
                "BASE_SHA": BASE_SHA,
                "BASE_REF": "main",
                "REVIEW_HEAD_SHA": HEAD_2,
                "COMMENT_BODY": "/review retry",
                "CONVERGENCE_CAP": "4",
                "CONFIGURED_MODELS": "openai/gpt-6.3-astra#medium",
                "CONFIGURED_DELTA_MODELS": "openai/gpt-6.3-astra#medium",
                "RESOLVED_MODELS": "openai/gpt-6.3-astra#medium",
                "RESOLVED_DELTA_MODELS": "openai/gpt-6.3-astra#medium",
                "GITHUB_OUTPUT": str(gh_output),
            }
            subprocess.run(
                ["bash", "-e", "-c", STATE_STEP["run"]],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            state = json.loads((ctx / "review-state.json").read_text(encoding="utf-8"))
            self.assertEqual(state["round"], 1)
            self.assertEqual(state["mode"], "full")
            self.assertEqual(state["deltaBasis"], "prior-review-incomplete-full-fallback")

            pr_json = json.loads((ctx / "pr.json").read_text(encoding="utf-8"))
            self.assertEqual(pr_json["reviews"], [])
            self.assertEqual(pr_json["comments"], [])

            filtered_issue = json.loads((ctx / "issue-comments.json").read_text(encoding="utf-8"))
            self.assertEqual([c["user"]["login"] for c in filtered_issue], ["mv2sa-pr-reviewer[bot]", "mv2sa"])

            filtered_inline = json.loads((ctx / "review-comments.json").read_text(encoding="utf-8"))
            self.assertEqual([c["user"]["login"] for c in filtered_inline], ["mv2sa-pr-reviewer[bot]", "mv2sa"])

            pr_md = (ctx / "pr.md").read_text(encoding="utf-8")
            self.assertNotIn("CodeRabbit peer assessment", pr_md)
            self.assertIn("Own partial finding", pr_md)

            linked = json.loads((ctx / "linked/56.json").read_text(encoding="utf-8"))
            self.assertEqual([c["author"]["login"] for c in linked["comments"]], ["mv2sa"])

            prior = json.loads((ctx / "prior-reviews.json").read_text(encoding="utf-8"))
            self.assertEqual(len(prior["priorReviews"]), 1)
            self.assertIn("Own partial finding", prior["priorReviews"][0]["body"])

    def test_label_only_mode_preserves_same_head_owner_signoff_and_invalidates_on_head_change(self):
        files = [{"filename": ".github/workflows/ci.yml"}]
        intake = IntakeHarness(files=files, enable_review_gate=False)
        intake.run(event_name="pull_request_target", action="opened")
        self.assertEqual(intake.statuses, [])
        self.assertIn("review:needed", intake.labels)
        self.assertIn("human:tradeoff-review", intake.labels)
        # Routine unapproved open does not create a witness comment unnecessarily.
        self.assertEqual(intake.comments, [])

        # Untrusted user cannot forge a witness comment.
        intake.add_comment(
            "external",
            f'<!-- pr-intake:approval-witness -->\n<!-- pr-intake-witness {{"pr":74,"base":"main","head":"{HEAD_1}","state":"success","description":"#74@main | Approved (trade-off approved)"}} -->',
            user_type="User",
        )
        intake.run(event_name="pull_request_target", action="edited")
        self.assertIn("human:tradeoff-review", intake.labels)
        self.assertNotIn("human:tradeoff-approved", intake.labels)

        # Owner applies human:tradeoff-approved on H1 in label-only mode -> persists trusted bot witness.
        intake.apply_label_event("mv2sa", "human:tradeoff-approved")
        self.assertEqual(intake.statuses, [])
        self.assertIn("human:tradeoff-approved", intake.labels)
        self.assertNotIn("human:tradeoff-review", intake.labels)
        bot_witnesses = [
            c for c in intake.comments
            if c["user"]["login"] == "github-actions[bot]" and c["body"].startswith("<!-- pr-intake:approval-witness -->")
        ]
        self.assertEqual(len(bot_witnesses), 1)

        # Subsequent refresh on unchanged H1 (e.g., edited PR body) preserves valid owner approval!
        intake.run(event_name="pull_request_target", action="edited")
        self.assertIn("human:tradeoff-approved", intake.labels)
        self.assertNotIn("human:tradeoff-review", intake.labels)
        self.assertIn("review:needed", intake.labels)

        # Manual review:approved on unchanged H1 also persists across subsequent refreshes on H1.
        intake.apply_label_event("mv2sa", "review:approved")
        self.assertIn("review:approved", intake.labels)
        self.assertIn("human:tradeoff-approved", intake.labels)
        intake.run(event_name="pull_request_target", action="edited")
        self.assertIn("review:approved", intake.labels)
        self.assertIn("human:tradeoff-approved", intake.labels)
        self.assertNotIn("human:tradeoff-review", intake.labels)

        # Pushing H2 invalidates BOTH stale review:approved AND stale human:tradeoff-approved in label-only mode!
        intake.push_head(HEAD_2, files=files)
        self.assertEqual(intake.statuses, [])
        self.assertIn("review:needed", intake.labels)
        self.assertNotIn("review:approved", intake.labels)
        self.assertIn("human:tradeoff-review", intake.labels)
        self.assertNotIn("human:tradeoff-approved", intake.labels)

        # Witness comment updated in place (still 1 comment, now bound to H2 with no approval tags).
        bot_witnesses_after = [
            c for c in intake.comments
            if c["user"]["login"] == "github-actions[bot]" and c["body"].startswith("<!-- pr-intake:approval-witness -->")
        ]
        self.assertEqual(len(bot_witnesses_after), 1)
        self.assertIn(HEAD_2, bot_witnesses_after[0]["body"])
        self.assertNotIn("(trade-off approved)", bot_witnesses_after[0]["body"])

    def test_queued_owner_tradeoff_approval_after_bot_review_survives_dispatched_intake_race(self):
        files = [{"filename": ".github/workflows/ci.yml"}]
        clean_post = run_post_step(
            make_review_body(head=HEAD_1, verdict="approved", coverage="COMPLETE", tradeoff=False),
            changed_paths=[".github/workflows/ci.yml"],
            sensitive_paths=[".github/workflows/ci.yml"],
        )
        self.assertIsNone(clean_post["error"])
        clean_body = clean_post["comments"][0]["body"]

        for enable_gate in (True, False):
            for had_review_label in (True, False):
                with self.subTest(enable_review_gate=enable_gate, had_review_label=had_review_label):
                    intake = IntakeHarness(files=files, enable_review_gate=enable_gate)
                    intake.run(event_name="pull_request_target", action="opened")
                    self.assertIn("human:tradeoff-review", intake.labels)

                    # Bot posts clean review comment and dispatches workflow_dispatch.
                    intake.add_comment("mv2sa-pr-reviewer[bot]", clean_body)

                    # Owner clicks human:tradeoff-approved BEFORE the dispatched intake runs;
                    # its labeled webhook event is queued behind workflow_dispatch.
                    if not had_review_label:
                        intake.labels = [l for l in intake.labels if l != "human:tradeoff-review"]
                    intake.labels.append("human:tradeoff-approved")
                    eid = intake._tick_id()
                    intake.timeline.append({
                        "event": "labeled",
                        "id": eid,
                        "created_at": intake._ts(eid),
                        "label": {"name": "human:tradeoff-approved"},
                        "actor": {"login": "mv2sa", "type": "User"},
                    })

                    # 1. Dispatched intake runs first: preserves human:tradeoff-approved while staying fail-closed!
                    intake.run(event_name="workflow_dispatch")
                    self.assertIn("review:approved", intake.labels)
                    self.assertIn("human:tradeoff-approved", intake.labels)
                    expected_mid = (
                        "conflicting trade-off labels (human:tradeoff-review, human:tradeoff-approved)"
                        if had_review_label
                        else "unverified human:tradeoff-approved"
                    )
                    if enable_gate:
                        gate_mid = intake.latest_gate_status()
                        self.assertEqual(gate_mid["state"], "failure")
                        self.assertIn("Code approved; blocked by:", gate_mid["description"])
                        self.assertIn(expected_mid, gate_mid["description"])
                        self.assertNotIn("(trade-off approved)", gate_mid["description"])
                    else:
                        witness = [
                            c for c in intake.comments
                            if c["user"]["login"] == "github-actions[bot]"
                            and c["body"].startswith("<!-- pr-intake:approval-witness -->")
                        ][-1]["body"]
                        self.assertIn("Code approved; blocked by:", witness)
                        self.assertIn(expected_mid, witness)
                        self.assertNotIn("(trade-off approved)", witness)

                    # 2. Queued labeled: human:tradeoff-approved event runs on exact HEAD -> clears gate!
                    intake.run(
                        event_name="pull_request_target",
                        action="labeled",
                        changed_label="human:tradeoff-approved",
                        event_head=HEAD_1,
                    )
                    self.assertIn("review:approved", intake.labels)
                    self.assertIn("human:tradeoff-approved", intake.labels)
                    self.assertNotIn("human:tradeoff-review", intake.labels)
                    if enable_gate:
                        gate_done = intake.latest_gate_status()
                        self.assertEqual(gate_done["state"], "success")
                        self.assertIn("(trade-off approved)", gate_done["description"])
                    else:
                        witness_done = [
                            c for c in intake.comments
                            if c["user"]["login"] == "github-actions[bot]"
                            and c["body"].startswith("<!-- pr-intake:approval-witness -->")
                        ][-1]["body"]
                        self.assertIn("(trade-off approved)", witness_done)
                        # Follow-up refresh on unchanged H1 preserves both approvals.
                        intake.run(event_name="pull_request_target", action="edited")
                        self.assertIn("review:approved", intake.labels)
                        self.assertIn("human:tradeoff-approved", intake.labels)
                        self.assertNotIn("human:tradeoff-review", intake.labels)

    def test_long_base_ref_preserves_invalidation_and_never_resurrects_approval_after_failed_rereview(self):
        long_base = (
            "release/2026-q4-platform-hardening-and-sensitive-review-gate-"
            "rollout-validation-branch-with-long-name-0001"
        )
        sibling_long_base = long_base[:-4] + "0002"
        self.assertGreater(len(long_base), 100)

        files = [{"filename": ".github/workflows/ci.yml"}]
        clean_post = run_post_step(
            make_review_body(head=HEAD_1, base=long_base, verdict="approved", coverage="COMPLETE", tradeoff=False),
            changed_paths=[".github/workflows/ci.yml"],
            sensitive_paths=[".github/workflows/ci.yml"],
            base_ref=long_base,
        )
        self.assertIsNone(clean_post["error"])
        clean_body = clean_post["comments"][0]["body"]

        for enable_gate in (True, False):
            with self.subTest(enable_review_gate=enable_gate):
                intake = IntakeHarness(files=files, base_ref=long_base, enable_review_gate=enable_gate)
                intake.run(event_name="pull_request_target", action="opened")
                intake.add_comment("mv2sa-pr-reviewer[bot]", clean_body)
                intake.run(event_name="workflow_dispatch")
                intake.apply_label_event("mv2sa", "human:tradeoff-approved")

                self.assertIn("review:approved", intake.labels)
                self.assertIn("human:tradeoff-approved", intake.labels)
                if enable_gate:
                    gate_ok = intake.latest_gate_status()
                    self.assertEqual(gate_ok["state"], "success")
                    self.assertLessEqual(len(gate_ok["description"]), 140)
                    self.assertIn("(trade-off approved)", gate_ok["description"])

                # Pre-re-review invalidation on long base ref with existing owner sign-off.
                intake.run(event_name="workflow_dispatch", invalidate_approval=True)
                self.assertIn("review:needed", intake.labels)
                self.assertNotIn("review:approved", intake.labels)
                self.assertIn("human:tradeoff-approved", intake.labels)
                if enable_gate:
                    gate_inv = intake.latest_gate_status()
                    self.assertEqual(gate_inv["state"], "failure")
                    self.assertLessEqual(len(gate_inv["description"]), 140)
                    self.assertIn("Re-review in progress", gate_inv["description"])
                    self.assertIn("(trade-off approved)", gate_inv["description"])

                # Re-review fails (no new review comment posted); subsequent refresh must NOT
                # resurrect the earlier technical approval from before invalidation!
                intake.run(event_name="pull_request_target", action="edited")
                self.assertIn("review:needed", intake.labels)
                self.assertNotIn("review:approved", intake.labels)
                self.assertIn("human:tradeoff-approved", intake.labels)
                if enable_gate:
                    gate_after = intake.latest_gate_status()
                    self.assertEqual(gate_after["state"], "failure")
                    self.assertLessEqual(len(gate_after["description"]), 140)
                    self.assertIn("(trade-off approved)", gate_after["description"])

                # Retargeting to a sibling long base branch with identical leading prefix must
                # NOT match the old witness (collision-resistant hash suffix).
                intake.base_ref = sibling_long_base
                intake.run(event_name="pull_request_target", action="edited")
                self.assertIn("human:tradeoff-review", intake.labels)
                self.assertNotIn("human:tradeoff-approved", intake.labels)

    def test_same_second_millisecond_invalidation_never_resurrects_earlier_approval(self):
        files = [{"filename": ".github/workflows/ci.yml"}]
        clean_post = run_post_step(
            make_review_body(head=HEAD_1, verdict="approved", coverage="COMPLETE", tradeoff=False),
            changed_paths=[".github/workflows/ci.yml"],
            sensitive_paths=[".github/workflows/ci.yml"],
        )
        self.assertIsNone(clean_post["error"])
        clean_body = clean_post["comments"][0]["body"]

        for inv_ts in ("2026-12-31T00:05:00.500Z", "2026-12-31T00:05:00Z"):
            with self.subTest(invalidated_at=inv_ts):
                # 1. Ready PR label-only path: approval at 00:05:00Z must NOT beat invalidation at 00:05:00.500Z or 00:05:00Z.
                intake = IntakeHarness(files=files, enable_review_gate=False)
                intake.labels = ["review:needed", "human:tradeoff-approved"]
                intake.timeline.append({
                    "event": "labeled",
                    "id": 90,
                    "created_at": "2026-12-31T00:04:00Z",
                    "label": {"name": "human:tradeoff-approved"},
                    "actor": {"login": "mv2sa", "type": "User"},
                })
                intake.comments.append({
                    "id": 101,
                    "created_at": "2026-12-31T00:05:00Z",
                    "user": {"login": "mv2sa-pr-reviewer[bot]", "type": "Bot"},
                    "body": clean_body,
                })
                intake.timeline.append({
                    "event": "commented",
                    "id": 101,
                    "created_at": "2026-12-31T00:05:00Z",
                    "actor": {"login": "mv2sa-pr-reviewer[bot]", "type": "Bot"},
                })
                witness_payload = {
                    "pr": 74,
                    "base": "main",
                    "head": HEAD_1,
                    "state": "failure",
                    "description": "#74@main | Re-review in progress; review:needed (trade-off approved)",
                    "updatedAt": inv_ts,
                    "invalidated": True,
                    "invalidatedAt": inv_ts,
                }
                intake.comments.append({
                    "id": 102,
                    "created_at": "2026-12-31T00:05:00Z",
                    "user": {"login": "github-actions[bot]", "type": "Bot"},
                    "body": (
                        "<!-- pr-intake:approval-witness -->\n"
                        "SHA-bound label approval witness\n"
                        f"<!-- pr-intake-witness {json.dumps(witness_payload)} -->"
                    ),
                })

                intake.run(event_name="pull_request_target", action="edited")
                self.assertIn("review:needed", intake.labels)
                self.assertNotIn("review:approved", intake.labels)
                self.assertIn("human:tradeoff-approved", intake.labels)

                # 2. Draft synchronize path: same-second / tied approval must also be treated as invalidated.
                draft_intake = IntakeHarness(files=files, draft=True, enable_review_gate=False)
                draft_intake.labels = ["review:approved", "human:tradeoff-approved"]
                draft_intake.comments = list(intake.comments)
                draft_intake.run(event_name="pull_request_target", action="synchronize", event_head=HEAD_1)
                self.assertNotIn("review:approved", draft_intake.labels)
                self.assertIn("human:tradeoff-approved", draft_intake.labels)

                # 3. A genuinely newer review at 00:05:01Z DOES clear technical review.
                intake.comments.append({
                    "id": 103,
                    "created_at": "2026-12-31T00:05:01Z",
                    "user": {"login": "mv2sa-pr-reviewer[bot]", "type": "Bot"},
                    "body": clean_body,
                })
                intake.timeline.append({
                    "event": "commented",
                    "id": 103,
                    "created_at": "2026-12-31T00:05:01Z",
                    "actor": {"login": "mv2sa-pr-reviewer[bot]", "type": "Bot"},
                })
                intake.run(event_name="workflow_dispatch")
                self.assertIn("review:approved", intake.labels)
                self.assertIn("human:tradeoff-approved", intake.labels)

    def test_carried_over_approval_cannot_authorize_new_head_when_only_reviewer_matches_sensitive_path(self):
        # scripts/check-local-ci-parity.js is in central-pr-review.yml's regex but NOT pr-intake.yml's default regex.
        files = [{"filename": "scripts/check-local-ci-parity.js"}]
        clean_h1 = run_post_step(
            make_review_body(head=HEAD_1, verdict="approved", coverage="COMPLETE", tradeoff=False),
            changed_paths=["scripts/check-local-ci-parity.js"],
            sensitive_paths=["scripts/check-local-ci-parity.js"],
            head=HEAD_1,
        )
        clean_h2 = run_post_step(
            make_review_body(head=HEAD_2, verdict="approved", coverage="COMPLETE", tradeoff=False),
            changed_paths=["scripts/check-local-ci-parity.js"],
            sensitive_paths=["scripts/check-local-ci-parity.js"],
            head=HEAD_2,
        )
        self.assertIsNone(clean_h1["error"])
        self.assertIsNone(clean_h2["error"])

        for enable_gate in (True, False):
            with self.subTest(enable_review_gate=enable_gate):
                intake = IntakeHarness(files=files, enable_review_gate=enable_gate)
                intake.run(event_name="pull_request_target", action="opened")
                intake.add_comment("mv2sa-pr-reviewer[bot]", clean_h1["comments"][0]["body"])
                intake.run(event_name="workflow_dispatch")
                self.assertIn("human:tradeoff-review", intake.labels)
                intake.apply_label_event("mv2sa", "human:tradeoff-approved")
                if enable_gate:
                    self.assertEqual(intake.latest_gate_status(HEAD_1)["state"], "success")

                # Push H2: intake's default regex does not match this file, so intake MUST NOT
                # stamp "(trade-off approved)" onto H2 without exact-HEAD authorization!
                intake.push_head(HEAD_2, files=files)
                if enable_gate:
                    gate_sync = intake.latest_gate_status(HEAD_2)
                    self.assertEqual(gate_sync["state"], "failure")
                    self.assertNotIn("(trade-off approved)", gate_sync["description"])
                else:
                    witness_sync = [
                        c for c in intake.comments
                        if c["user"]["login"] == "github-actions[bot]"
                        and c["body"].startswith("<!-- pr-intake:approval-witness -->")
                    ][-1]["body"]
                    self.assertNotIn("(trade-off approved)", witness_sync)

                # Central review runs on H2 with sensitive=true: carried-over H1 approval MUST NOT pass H2!
                intake.add_comment("mv2sa-pr-reviewer[bot]", clean_h2["comments"][0]["body"])
                intake.run(event_name="workflow_dispatch")
                if enable_gate:
                    gate_h2 = intake.latest_gate_status(HEAD_2)
                    self.assertEqual(gate_h2["state"], "failure")
                    self.assertNotIn("(trade-off approved)", gate_h2["description"])
                else:
                    witness_h2 = [
                        c for c in intake.comments
                        if c["user"]["login"] == "github-actions[bot]"
                        and c["body"].startswith("<!-- pr-intake:approval-witness -->")
                    ][-1]["body"]
                    self.assertNotIn("(trade-off approved)", witness_h2)

                # Draft push on the same file also strips carried-over human:tradeoff-approved.
                draft = IntakeHarness(files=files, draft=True, enable_review_gate=enable_gate)
                draft.labels = ["human:tradeoff-approved"]
                draft.push_head(HEAD_2, files=files)
                self.assertNotIn("human:tradeoff-approved", draft.labels)

    def test_pending_owner_approval_applied_before_bot_comment_survives_delayed_webhook(self):
        files = [{"filename": ".github/workflows/ci.yml"}]
        clean_post = run_post_step(
            make_review_body(head=HEAD_1, verdict="approved", coverage="COMPLETE", tradeoff=False),
            changed_paths=[".github/workflows/ci.yml"],
            sensitive_paths=[".github/workflows/ci.yml"],
        )
        design_post = run_post_step(
            make_review_body(head=HEAD_1, verdict="approved", coverage="COMPLETE", tradeoff=True),
            changed_paths=[".github/workflows/ci.yml"],
            sensitive_paths=[".github/workflows/ci.yml"],
        )
        self.assertIsNone(clean_post["error"])
        self.assertIsNone(design_post["error"])

        for enable_gate in (True, False):
            with self.subTest(enable_review_gate=enable_gate):
                intake = IntakeHarness(files=files, enable_review_gate=enable_gate)
                intake.run(event_name="pull_request_target", action="opened")

                # Owner clicks human:tradeoff-approved BEFORE bot comment, but its webhook is delayed.
                intake.labels = [l for l in intake.labels if l != "human:tradeoff-review"]
                intake.labels.append("human:tradeoff-approved")
                eid = intake._tick_id()
                intake.timeline.append({
                    "event": "labeled",
                    "id": eid,
                    "created_at": intake._ts(eid),
                    "label": {"name": "human:tradeoff-approved"},
                    "actor": {"login": "mv2sa", "type": "User"},
                })

                # Bot posts clean sensitive-only review comment AFTER the owner click and dispatches intake.
                intake.add_comment("mv2sa-pr-reviewer[bot]", clean_post["comments"][0]["body"])
                intake.run(event_name="workflow_dispatch")

                # Preserves label, stays fail-closed (no witness minted yet).
                self.assertIn("human:tradeoff-approved", intake.labels)
                self.assertIn("review:approved", intake.labels)
                if enable_gate:
                    gate_mid = intake.latest_gate_status()
                    self.assertEqual(gate_mid["state"], "failure")
                    self.assertIn("unverified human:tradeoff-approved", gate_mid["description"])
                    self.assertNotIn("(trade-off approved)", gate_mid["description"])
                else:
                    witness_mid = [
                        c for c in intake.comments
                        if c["user"]["login"] == "github-actions[bot]"
                        and c["body"].startswith("<!-- pr-intake:approval-witness -->")
                    ][-1]["body"]
                    self.assertIn("unverified human:tradeoff-approved", witness_mid)
                    self.assertNotIn("(trade-off approved)", witness_mid)

                # Delayed labeled webhook now arrives for H1 -> clears the gate!
                intake.run(
                    event_name="pull_request_target",
                    action="labeled",
                    changed_label="human:tradeoff-approved",
                    event_head=HEAD_1,
                )
                self.assertIn("human:tradeoff-approved", intake.labels)
                self.assertNotIn("human:tradeoff-review", intake.labels)
                if enable_gate:
                    self.assertEqual(intake.latest_gate_status()["state"], "success")

                # Contrast: if bot flags a NEW designTradeoff=true AFTER owner click, label IS stripped.
                design_intake = IntakeHarness(files=files, enable_review_gate=enable_gate)
                design_intake.run(event_name="pull_request_target", action="opened")
                design_intake.labels = [l for l in design_intake.labels if l != "human:tradeoff-review"]
                design_intake.labels.append("human:tradeoff-approved")
                eid2 = design_intake._tick_id()
                design_intake.timeline.append({
                    "event": "labeled",
                    "id": eid2,
                    "created_at": design_intake._ts(eid2),
                    "label": {"name": "human:tradeoff-approved"},
                    "actor": {"login": "mv2sa", "type": "User"},
                })
                design_intake.add_comment("mv2sa-pr-reviewer[bot]", design_post["comments"][0]["body"])
                design_intake.run(event_name="workflow_dispatch")
                self.assertNotIn("human:tradeoff-approved", design_intake.labels)
                self.assertIn("human:tradeoff-review", design_intake.labels)

    def test_review_evidence_supports_shortened_gate_prefix_and_excludes_incomplete_coverage(self):
        import runpy
        from unittest.mock import patch

        rev = runpy.run_path(str(ROOT / "scripts/review-evidence.py"))
        long_base = (
            "release/2026-q4-platform-hardening-and-sensitive-review-gate-"
            "rollout-validation-branch-with-long-name-0001"
        )
        sibling_long_base = long_base[:-4] + "0002"

        # Produce an actual shortened gate status description via pr-intake.yml.
        intake = IntakeHarness(files=[{"filename": ".github/workflows/ci.yml"}], base_ref=long_base)
        intake.run(event_name="pull_request_target", action="opened")
        intake.apply_label_event("mv2sa", "human:tradeoff-approved")
        intake.run(event_name="workflow_dispatch", invalidate_approval=True)
        shortened_status = intake.latest_gate_status()
        self.assertIn("…~", shortened_status["description"])
        self.assertLessEqual(len(shortened_status["description"]), 140)

        self.assertTrue(rev["_gate_prefix_ok"](shortened_status["description"], 74, long_base))
        self.assertFalse(rev["_gate_prefix_ok"](shortened_status["description"], 74, sibling_long_base))
        self.assertEqual(
            rev["_strip_gate_prefix"](shortened_status["description"], 74, long_base),
            "Re-review in progress; review:needed (trade-off approved)",
        )

        # Collect + reconstruct + summarize with an INCOMPLETE custom review:
        # coverage must be preserved and incomplete rows must NOT count as completed coverage.
        inc_post = run_post_step(
            make_review_body(head=HEAD_1, verdict="incomplete", coverage="INCOMPLETE", tradeoff=False),
            changed_paths=[".github/workflows/ci.yml"],
            sensitive_paths=[".github/workflows/ci.yml"],
        )
        self.assertIsNone(inc_post["error"])
        pr_payload = {
            "head": {"sha": HEAD_1},
            "base": {"sha": BASE_SHA, "ref": "main"},
            "labels": [],
            "state": "closed",
            "merged_at": "2026-12-31T01:00:00Z",
            "merge_commit_sha": "c" * 40,
            "user": {"type": "User"},
            "body": "",
        }
        inc_comment = {
            "id": 500,
            "created_at": "2026-12-31T00:30:00Z",
            "updated_at": "2026-12-31T00:30:00Z",
            "node_id": "IC_kw_500",
            "user": {"login": "mv2sa-pr-reviewer[bot]", "type": "Bot"},
            "body": inc_post["comments"][0]["body"],
        }
        inc_edit_statuses = json.dumps([{
            "data": {
                "repository": {
                    "pullRequest": {
                        "comments": {
                            "nodes": [{"id": "IC_kw_500", "lastEditedAt": None}],
                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                        },
                    },
                },
            },
        }])
        with patch(
            "subprocess.check_output",
            side_effect=[
                json.dumps(pr_payload), "[]", "[]", json.dumps([[inc_comment]]), inc_edit_statuses,
            ],
        ):
            ev = rev["collect"]("mv2sa/agent-toolkit", 74, review_bot="mv2sa-pr-reviewer[bot]")
        self.assertEqual(len(ev["evidence"]), 1)
        self.assertEqual(ev["evidence"][0]["state"], "incomplete")
        self.assertEqual(ev["evidence"][0]["coverage"], "INCOMPLETE")

        ev["mergeBaseSha"] = BASE_SHA
        rec = rev["reconstruct"](ev, [], [])
        self.assertFalse(rec["atMerge"]["approvedOnFinal"])
        self.assertIn("no_review_on_final_revision", rec["missing"])
        self.assertEqual(rec["atMerge"]["finalRevision"][0]["coverage"], "INCOMPLETE")

        summary = rev["report"]([(ev, rec)])
        self.assertEqual(summary["finalCoverage"]["covered"], 0)
        self.assertEqual(summary["finalCoverage"]["uncovered"], [f"mv2sa/agent-toolkit#74@{HEAD_1[:7]}"])
        self.assertEqual(summary["pairs"]["customOnly"], [])
        self.assertEqual(summary["pairs"]["matched"], [])
        self.assertTrue(summary["incomplete"])

        # An earlier complete approval followed by a partial needs-changes review on the SAME head
        # MUST override approvedOnFinal to False AND prevent merge-ready time in delivery-baseline.py!
        approved_post = run_post_step(
            make_review_body(head=HEAD_1, verdict="approved", coverage="COMPLETE", tradeoff=False),
            changed_paths=[".github/workflows/ci.yml"],
            sensitive_paths=[".github/workflows/ci.yml"],
        )
        partial_blocker_post = run_post_step(
            make_review_body(head=HEAD_1, verdict="needs-changes", coverage="INCOMPLETE", tradeoff=False),
            changed_paths=[".github/workflows/ci.yml"],
            sensitive_paths=[".github/workflows/ci.yml"],
        )
        self.assertIsNone(approved_post["error"])
        self.assertIsNone(partial_blocker_post["error"])
        comments_override = [
            {
                "id": 601,
                "created_at": "2026-12-31T00:10:00Z",
                "updated_at": "2026-12-31T00:10:00Z",
                "node_id": "IC_kw_601",
                "user": {"login": "mv2sa-pr-reviewer[bot]", "type": "Bot"},
                "body": approved_post["comments"][0]["body"],
            },
            {
                "id": 602,
                "created_at": "2026-12-31T00:20:00Z",
                "updated_at": "2026-12-31T00:20:00Z",
                "node_id": "IC_kw_602",
                "user": {"login": "mv2sa-pr-reviewer[bot]", "type": "Bot"},
                "body": partial_blocker_post["comments"][0]["body"],
            },
        ]
        override_edit_statuses = json.dumps([{
            "data": {
                "repository": {
                    "pullRequest": {
                        "comments": {
                            "nodes": [
                                {"id": "IC_kw_601", "lastEditedAt": None},
                                {"id": "IC_kw_602", "lastEditedAt": None},
                            ],
                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                        },
                    },
                },
            },
        }])
        with patch(
            "subprocess.check_output",
            side_effect=[
                json.dumps(pr_payload), "[]", "[]", json.dumps([comments_override]), override_edit_statuses,
            ],
        ):
            ev2 = rev["collect"]("mv2sa/agent-toolkit", 74, review_bot="mv2sa-pr-reviewer[bot]")
        ev2["mergeBaseSha"] = BASE_SHA
        rec2 = rev["reconstruct"](
            ev2,
            statuses=[{
                "id": 700,
                "context": "mv2sa/review-gate",
                "state": "success",
                "description": "#74@main | Approved — Review gate passed",
                "created_at": "2026-12-31T00:15:00Z",
                "creator": {"login": "github-actions[bot]"},
            }],
            label_events=[],
        )
        self.assertFalse(rec2["atMerge"]["approvedOnFinal"])

        import importlib.util
        spec = importlib.util.spec_from_file_location("delivery_baseline_mod", ROOT / "scripts/delivery-baseline.py")
        db_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(db_mod)
        from datetime import datetime, timezone
        merge_wait = db_mod._extract_merge_wait_with_reviews(
            pr_payload,
            ev2,
            rec2,
            verification={"final_head_summary": {"failed": 0}},
            verif_state={
                "effective_check_runs_by_head": {},
                "effective_final_by_name_app": {},
                "effective_statuses": {},
            },
            owner_wait_intervals=[],
            draft_intervals=[],
            window_start=datetime(2026, 12, 31, 0, 0, 0, tzinfo=timezone.utc),
            window_end=datetime(2026, 12, 31, 1, 0, 0, tzinfo=timezone.utc),
        )
        self.assertEqual(merge_wait, [])


if __name__ == "__main__":
    unittest.main()
