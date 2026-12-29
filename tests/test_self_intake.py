"""Protect the same-commit exception and the boundary around privileged intake."""

from pathlib import Path
import unittest

import yaml

import test_pr_provenance as provenance


WORKFLOWS = Path(__file__).resolve().parents[1] / ".github/workflows"


def workflow(name):
    return yaml.safe_load((WORKFLOWS / name).read_text())


class SelfIntakeTests(unittest.TestCase):
    def test_only_provenance_status_is_published(self):
        inputs = workflow("self-intake.yml")["jobs"]["provenance"]["with"]
        # The mock API exposes no label, comment or review operations.
        run = provenance.PrProvenanceValidatorTests()._run_gate_orchestrator
        for login, draft, state, warns in [
            ("mv2sa", True, "pending", False),
            ("mv2sa", False, "success", True),
            ("outsider", False, "success", False),
        ]:
            with self.subTest(login=login, draft=draft):
                pr = {"number": 1, "draft": draft, "user": {"login": login, "type": "User"},
                      "base": {"ref": "main", "sha": provenance.OBS_BASE_SHA},
                      "head": {"sha": provenance.HEAD_SHA}, "body": "missing record"}
                out = run(prs=[pr], perm_map={}, scope=inputs["provenance-scope"],
                          enforcement=inputs["provenance-enforcement"])
                self.assertEqual(bool(out["warnings"]), warns)
                self.assertEqual(out["published"][-1]["state"], state)
                for status in out["published"]:
                    self.assertEqual(status["context"], "mv2sa/pr-provenance")
                    self.assertEqual(status["sha"], provenance.HEAD_SHA)

    def test_trusted_metadata_only_caller(self):
        wf = workflow("self-intake.yml")
        # PyYAML's YAML 1.1 loader represents `on` as True.
        self.assertEqual(wf[True], {"pull_request_target": {
            "branches": ["main"],
            "types": ["opened", "reopened", "synchronize", "ready_for_review",
                      "converted_to_draft", "edited", "closed"],
        }})
        self.assertEqual(wf["permissions"], {})
        self.assertEqual(list(wf["jobs"]), ["provenance"])
        caller = wf["jobs"]["provenance"]
        self.assertEqual(set(caller), {"uses", "with", "permissions"})
        self.assertEqual(caller["uses"], "./.github/workflows/pr-intake.yml")
        self.assertEqual(caller["permissions"], workflow("pr-intake.yml")["permissions"])
        self.assertEqual(caller["with"], {
            "pr-number": "${{ github.event.pull_request.number }}",
            "provenance-only": True, "enable-provenance-gate": True,
            "provenance-enforcement": "advisory", "provenance-scope": "maintainers",
            "enable-review-gate": False, "require-issue": False, "block-on-missing-issue": False,
        })

    def test_default_preserves_open_and_lookup_failure_paths(self):
        wf = workflow("pr-intake.yml")
        option = wf[True]["workflow_call"]["inputs"]["provenance-only"]
        self.assertIs(option["default"], False)
        self.assertFalse(option["required"])
        self.assertEqual(option["type"], "boolean")
        jobs = wf["jobs"]
        self.assertEqual(set(jobs), {"prepare", "intake", "provenance"})
        self.assertEqual(jobs["intake"]["if"],
                         "${{ !inputs.provenance-only && !cancelled() && "
                         "(needs.prepare.outputs.pr-open == 'true' || needs.prepare.outputs.lookup-failed == 'true') }}")
        read = {"contents": "read", "pull-requests": "read"}
        self.assertEqual(jobs["prepare"]["permissions"], read)
        self.assertEqual(jobs["provenance"]["permissions"], {**read, "statuses": "write"})
        self.assertEqual(jobs["provenance"]["needs"], "prepare")
        for name in ("prepare", "provenance"):
            for step in jobs[name]["steps"]:
                self.assertTrue(step["uses"].startswith("actions/github-script@"))
                script = step["with"]["script"]
                self.assertNotIn("github.rest.issues", script)
                self.assertNotIn("mv2sa/review-gate", script)
