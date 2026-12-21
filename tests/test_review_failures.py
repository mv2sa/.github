"""Run the reusable workflow's actual fallback step with a synthetic CLI and no credentials."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


WORKFLOW = Path(__file__).resolve().parents[1] / '.github/workflows/pr-review.yml'
STEPS = yaml.safe_load(WORKFLOW.read_text())['jobs']['review']['steps']
SCRIPT, = (step['run'] for step in STEPS if step.get('name', '').startswith('Run read-only PR review agent'))
MARKER = 'SYNTHETIC-PRIVATE-DATA'
REVIEW = '<h3>Code Review Summary</h3>\n<!-- pr-review-meta {} -->'


def error(kind, status=None, code=None):
    detail = {'type': kind, 'message': f'{MARKER}\n::notice::ignored', 'status': status,
              'response': {'body': json.dumps({'error': {'code': code, 'message': MARKER}})}}
    return json.dumps({'type': 'error', 'error': detail})


class ReviewFailures(unittest.TestCase):
    def run_step(self, *attempts):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / '.review-context').mkdir()
            (root / '.review-context/focus.txt').write_text('')
            cli = root / 'opencode'
            cli.write_text('''#!/bin/bash
set -eu
case "$*" in
  *"-m azure/example "*)
    n=1
    [[ -n "$AZURE_API_KEY" && -n "$AZURE_RESOURCE_NAME" && -z "${OPENAI_API_KEY+x}" ]] || exit 97 ;;
  *"-m openai/example "*)
    n=2
    [[ -n "$OPENAI_API_KEY" && -z "${AZURE_API_KEY+x}" && -z "${AZURE_RESOURCE_NAME+x}" ]] || exit 97 ;;
  *) exit 98 ;;
esac
[[ -z "${OPENCODE_API_KEY+x}" && -z "${GH_TOKEN+x}" && -z "${GITHUB_TOKEN+x}" ]] || exit 97
echo "$n" >> attempts
echo SYNTHETIC-PRIVATE-DATA >&2
cat "$n.out"
exit "$(cat "$n.exit")"
''')
            cli.chmod(0o700)
            for index, (status, body) in enumerate(attempts, 1):
                (root / f'{index}.out').write_text(body + '\n')
                (root / f'{index}.exit').write_text(str(status))
            env = {'PATH': f'{root}:/usr/bin:/bin', 'RUNNER_TEMP': directory,
                   'ACTIVE_MODELS': ','.join(['azure/example', 'openai/example'][:len(attempts)]),
                   'PR_NUMBER': '1', 'REVIEW_HEAD_SHA': 'a' * 40, 'BASE_REF': 'main',
                   'REVIEW_ROUND': '2', 'REVIEW_MODE': 'delta', 'OPENAI_API_KEY': MARKER,
                   'AZURE_API_KEY': 'synthetic-azure', 'AZURE_RESOURCE_NAME': 'example',
                   'OPENCODE_API_KEY': 'synthetic-other'}
            result = subprocess.run(['bash', '-e', '-c', SCRIPT], cwd=root, env=env,
                                    text=True, capture_output=True, timeout=10)
            self.assertEqual((root / 'attempts').read_text().splitlines(), [str(i + 1) for i in range(len(attempts))])
            log = result.stdout + result.stderr
            self.assertNotIn(MARKER, log)
            self.assertNotIn('::notice::', log)
            self.assertFalse((root / 'review.jsonl').exists())
            comment = root / 'review-comment.md'
            return result.returncode, log, comment.read_text() if comment.exists() else None

    def test_distinguishes_failure_types_without_releasing_payloads(self):
        for kind, status, code, category in [
            ('provider.quota', 429, None, 'quota'),
            ('provider.rate-limit', 429, None, 'rate-limit'),
            ('provider.auth', 401, None, 'auth'),
            ('provider.no-route', None, None, 'model-route'),
            ('provider.invalid-request', 404, 'DeploymentNotFound', 'model-not-found'),
            ('provider.invalid-request', 400, 'context_length_exceeded', 'context-limit'),
            ('provider.invalid-request', 400, MARKER, 'invalid-request'),
            ('provider.transport', None, None, 'transport'),
            ('provider.internal', 503, None, 'provider-internal'),
            ('provider.timeout', 408, None, 'provider-timeout'),
            ('unknown', 429, None, 'http-429'),
            ('unknown', 429, 'insufficient_quota', 'quota'),
            ('unknown', 402, None, 'quota'),
            ('unknown', 403, None, 'auth'),
            (['provider.quota'], 600, {}, 'unknown'),
            (MARKER, MARKER, MARKER, 'unknown'),
        ]:
            with self.subTest(category=category):
                rc, log, comment = self.run_step((1, error(kind, status, code)))
                self.assertEqual(rc, 1)
                self.assertIn(f'category={category} ', log)
                expected_status = status if status in range(400, 600) else 'none'
                self.assertIn(f'http={expected_status} exit=1', log)
                self.assertIsNone(comment)

    def test_real_timeout_and_unstructured_exits(self):
        for rc, category in [(124, 'runner-timeout'), (137, 'killed'), (127, 'launch'), (1, 'unknown')]:
            with self.subTest(rc=rc):
                status, log, comment = self.run_step((rc, MARKER + '\n{}\n[]\n{"type":"error","error":null}'))
                self.assertEqual(status, 1)
                self.assertIn(f'category={category} http=none exit={rc}', log)
                self.assertIsNone(comment)

    def test_untrusted_text_retry_and_tool_output_cannot_diagnose_a_terminal_failure(self):
        body = '\n'.join([MARKER * 64_000, '{"type":"retry","error":{"type":"provider.quota"}}',
                          '{"type":"text","part":{"text":"provider.quota"}}',
                          '{"type":"tool_result","error":{"type":"provider.quota"}}'])
        status, log, comment = self.run_step((1, body))
        self.assertEqual(status, 1)
        self.assertIn('category=unknown http=none exit=1', log)
        self.assertIsNone(comment)

    def test_fallback_can_still_publish_only_the_successful_response(self):
        output = json.dumps({'type': 'text', 'part': {'messageID': 'ok', 'text': REVIEW}})
        status, log, comment = self.run_step((1, error('provider.quota', 429)), (0, output))
        self.assertIn('category=quota http=429 exit=1', log)
        self.assertEqual(status, 0)
        self.assertEqual(comment, REVIEW + '\n')

    def test_last_terminal_event_is_scoped_to_each_invocation(self):
        data = '\n'.join([MARKER * 64_000, error('provider.auth', 401), error('provider.quota', 429)])
        status, log, comment = self.run_step((1, data), (1, error('provider.no-route')))
        self.assertEqual(status, 1)
        self.assertIn('category=quota http=429 exit=1', log)
        self.assertIn('category=model-route http=none exit=1', log)
        self.assertNotIn('category=auth', log)
        self.assertIsNone(comment)

    def test_malformed_response_does_not_inherit_the_previous_diagnosis(self):
        status, log, comment = self.run_step((1, error('provider.auth', 401)), (0, '{"type":"text"}'))
        self.assertEqual(status, 1)
        self.assertEqual(log.count('category=auth '), 1)
        self.assertIn('did not emit the required review summary', log)
        self.assertIsNone(comment)

    def test_secret_check_still_blocks_a_complete_looking_response(self):
        output = json.dumps({'type': 'text', 'part': {'messageID': 'test', 'text': REVIEW + MARKER}})
        status, log, _ = self.run_step((0, output))
        self.assertEqual(status, 1)
        self.assertIn('Refusing to post review', log)
