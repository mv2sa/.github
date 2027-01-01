"""Emit revision-bound review evidence, without PR text or crediting check conclusions.

Modes: `REPO NUMBER` collects evidence; `--at-merge` also reconstructs the state at merge
separately from the latest state; `--report` builds a completeness report over recently merged
PRs. Unknown metadata stays `"unknown"`; nothing is inferred from defaults or warnings.
"""
import argparse
import base64
import hashlib
import json
import re
import subprocess

UNKNOWN = "unknown"
GATE_CONTEXT = "mv2sa/review-gate"
PROVENANCE_CONTEXT = "mv2sa/pr-provenance"
STATUS_PUBLISHER = "github-actions[bot]"
SHARED_WORKFLOW_BOT = STATUS_PUBLISHER
STATE_LABEL = re.compile(r"^(review|human):")
UNABLE = re.compile(r"^Copilot was unable to review this pull request\b", re.I)
INLINE_WRAPPER = re.compile(
    r"^Spell Decomposer attached \d+ inline blocker annotation\(s\) for HEAD `[0-9a-f]{7,40}`\.?$"
)
FINDINGS_MARKER_PREFIX = "pr-review-findings:v1"
ASSIGNMENT_RECEIPT_RE = re.compile(
    r"^<!-- mv2sa-assignment:\d+:\d+:v1:[a-z0-9-]+ -->"
)
DISPATCH_RECEIPT_RE = re.compile(
    r"^<!-- mv2sa-dispatch:\d+:\d+:v1:[a-z0-9-]+:[0-9a-f]{64} -->"
)
FINDING_CATEGORIES = {
    "correctness",
    "security",
    "reliability",
    "data_integrity",
    "compatibility",
    "performance",
    "test_coverage",
    "other",
    "unknown",
}
FINDING_RELATIONSHIPS = {
    "incomplete_fix",
    "missed_original",
    "sibling_instance",
    "regression",
    "contradictory_advice",
    "scope_change",
    "unknown",
}
DECISION_STATES = {"approved", "changes_requested", "needs-changes"}
BLOCKING_STATES = {"changes_requested", "needs-changes"}
FINDING_MARKER_VERDICTS = {"approved", "needs-changes"}
FENCED_CODE_OPEN = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
FENCED_CODE_CLOSE = re.compile(r"^ {0,3}(`+|~+)[ \t]*$")


def _normalized_coverage(meta, bound=None):
    raw = meta.get("coverage")
    if raw is None and isinstance(bound, dict):
        raw = bound.get("coverage")
    if raw is None:
        return "INCOMPLETE" if str(meta.get("verdict") or "").lower() == "incomplete" else None
    if isinstance(raw, str) and raw.upper() in ("COMPLETE", "INCOMPLETE"):
        return raw.upper()
    return "INCOMPLETE"


def _is_incomplete_row(row):
    if str(row.get("state") or "").lower() == "incomplete":
        return True
    cov = row.get("coverage")
    return cov is not None and str(cov).upper() != "COMPLETE"


def _trusted_review_bot(value):
    """Return a dedicated GitHub App login, never the shared Actions identity."""
    if not isinstance(value, str):
        return None
    login = value.strip()
    if (
        not login
        or login.lower() == SHARED_WORKFLOW_BOT
        or not re.fullmatch(r"[A-Za-z0-9_.-]+\[bot\]", login)
    ):
        return None
    return login


def _configured_review_bot(value, source):
    login = _trusted_review_bot(value)
    if login is None:
        return dict(
            status="unverified",
            login=None,
            source=source,
            reason="shared_or_invalid_publisher_identity",
        )
    return dict(status="configured", login=login, source=source)


def approved(row):
    return (
        str(row["state"]).lower() == "approved"
        and not _is_incomplete_row(row)
        and row.get("kind") != "trust-boundary"
        and _positive_decision_route_valid(row)
    )


def _positive_decision_route_valid(row):
    """Allow absent legacy routes, but never credit disputed custom provenance."""
    if row.get("source") != "comment" and row.get("actor") != "custom":
        return True
    if "provenance" not in row and "route" not in row:
        return True
    route_data = row.get("route")
    route_status = route_data.get("status") if isinstance(route_data, dict) else None
    provenance = row.get("provenance")
    if route_status == "absent" and provenance in (None, "absent"):
        return True
    if route_status != "present" or provenance not in (None, "present"):
        return False
    binding = route_data.get("revisionBinding")
    return (
        isinstance(binding, dict)
        and all(
            isinstance(row.get(key), str) and bool(row[key])
            for key in ("head", "baseSha", "base")
        )
        and binding.get("headSha") == row.get("head")
        and binding.get("baseSha") == row.get("baseSha")
        and binding.get("baseRef") == row.get("base")
    )


def _custom_route_disputed(row):
    """Exclude contradictory provenance while preserving incomplete bindings as unverified."""
    if row.get("source") != "comment" and row.get("actor") != "custom":
        return False
    if "provenance" not in row and "route" not in row:
        return False
    route_data = row.get("route")
    route_status = route_data.get("status") if isinstance(route_data, dict) else None
    provenance = row.get("provenance")
    if route_status == "absent" and provenance in (None, "absent"):
        return False
    if route_status != "present" or provenance not in (None, "present"):
        return True
    binding = route_data.get("revisionBinding")
    if not isinstance(binding, dict):
        return False
    return any(
        isinstance(row.get(row_key), str)
        and bool(row[row_key])
        and isinstance(binding.get(binding_key), str)
        and bool(binding[binding_key])
        and row[row_key] != binding[binding_key]
        for row_key, binding_key in (
            ("head", "headSha"),
            ("baseSha", "baseSha"),
            ("base", "baseRef"),
        )
    )


def approved_on(final, unresolved_dismissals=False):
    """Approved only when each actor's latest verified decision is non-blocking, one approved,
    and no unresolved final-head dismissal could have been a blocker.
    Blocking decisions (needs-changes / changes_requested) remain effective when same-head
    revision binding is unknown or coverage is INCOMPLETE."""
    if unresolved_dismissals:
        return False
    latest = {}
    for row in sorted(
        (
            r for r in final
            if not r.get("advisory")
            and not r.get("benchmark")
            and str(r["state"]).lower() in DECISION_STATES
            and (
                r.get("current") is True
                or r.get("current") is None
                and str(r["state"]).lower() in BLOCKING_STATES
            )
            and (
                str(r["state"]).lower() in BLOCKING_STATES
                or r.get("kind") != "trust-boundary"
            )
            and (not _is_incomplete_row(r) or str(r["state"]).lower() in BLOCKING_STATES)
            and (
                str(r["state"]).lower() in BLOCKING_STATES
                or _positive_decision_route_valid(r)
            )
        ),
        key=lambda r: (r["submitted"], r["id"]),
    ):
        latest[row["actor"]] = row
    states = [str(r["state"]).lower() for r in latest.values()]
    return "approved" in states and not (BLOCKING_STATES & set(states))


def pages(path):
    result = subprocess.check_output(["gh", "api", "--paginate", "--slurp", path])
    return [item for page in json.loads(result) for item in page]


def _opt_str(value):
    return value is None or isinstance(value, str)


def _opt_int(value):
    return value is None or (isinstance(value, int) and not isinstance(value, bool))


def _valid_model_dict(value):
    return isinstance(value, dict) and all(_opt_str(value.get(k)) for k in ("provider", "model", "effort"))


def _valid_attempt_dict(value):
    return (
        _valid_model_dict(value)
        and _opt_str(value.get("outcome"))
        and _opt_str(value.get("failure_category"))
        and _opt_int(value.get("http_status"))
        and _opt_int(value.get("exit_code"))
    )


def _text(value):
    return value if isinstance(value, str) and value else UNKNOWN


def _model(value):
    if not isinstance(value, dict):
        return None
    return {key: _text(value.get(key)) for key in ("provider", "model", "effort")}


def _attempt(value, index):
    out = {"index": index, **(_model(value) or {})}
    out["outcome"] = _text(value.get("outcome"))
    for key in ("failure_category", "http_status", "exit_code"):
        out[key] = value.get(key)
    return out


def route(prov, meta):
    """Normalize and validate hosted route evidence; never infer or credit disputed identity."""
    declared = meta.get("succeededModel")
    declared = declared if isinstance(declared, str) and declared else None
    conflicts = []
    status = "present"
    if prov is None:
        status = "absent"
    elif not isinstance(prov, dict):
        status = "malformed"
    elif not isinstance(prov.get("head_sha"), str) or not prov["head_sha"]:
        status = "unbound"
    elif prov["head_sha"] != meta.get("head"):
        status = "head_mismatch"
    else:
        cfg = prov.get("configured")
        att = prov.get("attempts")
        suc = prov.get("succeeded")
        if cfg is not None and (not isinstance(cfg, list) or any(not _valid_model_dict(x) for x in cfg)):
            status = "malformed"
        elif att is not None and (not isinstance(att, list) or any(not _valid_attempt_dict(x) for x in att)):
            status = "malformed"
        elif suc is not None and not _valid_model_dict(suc):
            status = "malformed"
        elif prov.get("coverage") is not None and (
            not isinstance(prov.get("coverage"), str)
            or prov["coverage"].upper() not in ("COMPLETE", "INCOMPLETE")
        ):
            status = "malformed"

    configured, attempts, succeeded = [], [], None
    if status == "present":
        configured = [_model(m) for m in (prov.get("configured") or [])]
        attempts = [_attempt(a, i) for i, a in enumerate(prov.get("attempts") or [])]
        succeeded = _model(prov.get("succeeded"))
        if succeeded and declared and succeeded["provider"] != UNKNOWN and succeeded["model"] != UNKNOWN:
            if declared != f"{succeeded['provider']}/{succeeded['model']}":
                conflicts.append("succeeded_model_differs_from_meta")
        for prov_key, meta_key in (
            ("base_ref", "base"),
            ("base_sha", "baseSha"),
            ("round", "round"),
            ("mode", "mode"),
            ("verdict", "verdict"),
        ):
            if prov.get(prov_key) is not None and meta.get(meta_key) is not None and prov[prov_key] != meta[meta_key]:
                conflicts.append(f"{prov_key}_differs_from_meta")
        prov_coverage = prov.get("coverage")
        meta_coverage = meta.get("coverage")
        if (
            isinstance(prov_coverage, str)
            and isinstance(meta_coverage, str)
            and prov_coverage.upper() != meta_coverage.upper()
        ):
            conflicts.append("coverage_differs_from_meta")
        if conflicts:
            status = "conflict"
            configured, attempts, succeeded = [], [], None

    fallback = None
    if status == "present" and attempts:
        first_ok = next((a["index"] for a in attempts if a["outcome"] == "succeeded"), None)
        if first_ok is not None:
            before = attempts[:first_ok]
            if any(a["outcome"] not in ("succeeded", UNKNOWN) for a in before):
                fallback = True
            elif all(a["outcome"] == "succeeded" for a in before):
                fallback = False

    revision_binding = None
    if isinstance(prov, dict):
        def binding_value(key, limit):
            value = prov.get(key)
            return value if isinstance(value, str) and 0 < len(value) <= limit else None

        revision_binding = dict(
            headSha=binding_value("head_sha", 64),
            baseSha=binding_value("base_sha", 64),
            baseRef=binding_value("base_ref", 255),
        )

    return dict(
        status=status,
        source="provenance" if (status == "present" and succeeded) else None,
        declaredModel=declared,
        revisionBinding=revision_binding,
        configured=configured,
        attempts=attempts,
        succeeded=succeeded,
        fallback=fallback,
        conflicts=conflicts,
    )


def _without_findings_footer(body):
    """Drop the publisher's findings footer, whose JSON strings may quote marker text."""
    match = re.search(
        r"\n<!-- " + re.escape(FINDINGS_MARKER_PREFIX) + r" (\{[^\n]*\}) -->"
        r"(?=\n<!-- pr-review-provenance:v1 )",
        body,
    )
    if not match or "-->" in match[1]:
        return body
    try:
        json.loads(match[1])
    except (json.JSONDecodeError, RecursionError):
        return body
    return body[:match.start()] + body[match.end():]


def _comment_provenance(body):
    """Parse one workflow provenance footer; distinguish absence from malformed evidence."""
    if not isinstance(body, str):
        return None
    marker_count = len(re.findall(
        r"<!--\s*pr-review-provenance:v1\b", _without_findings_footer(body),
    ))
    if not marker_count:
        return None
    match = re.search(
        r'\n<!-- pr-review-provenance:v1 (\{[^\n]*\}) -->\n'
        r'<!-- pr-review-(?:meta|advisory) \{[^\n]*\} -->\s*$',
        body,
    )
    if marker_count != 1 or not match:
        return ""
    try:
        return json.loads(match[1])
    except (json.JSONDecodeError, RecursionError):
        return ""


def _canon(value):
    if isinstance(value, dict):
        return {k: _canon(value[k]) for k in sorted(value, key=lambda s: s.encode("utf-16-be"))}
    if isinstance(value, list):
        return [_canon(v) for v in value]
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return value


def digest12(payload):
    text = json.dumps(_canon(payload), ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def _strip_fences(text):
    """Port of pr-intake.yml provStripFencedCodeBlocks (fences and blockquotes are not visible)."""
    kept, fence_char, fence_len = [], "", 0
    for line in text.replace("\r\n", "\n").split("\n"):
        if not fence_char:
            opener = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
            if opener:
                fence_char, fence_len = opener[1][0], len(opener[1])
            elif not re.match(r"^ {0,3}>", line):
                kept.append(line)
        elif re.match(rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}[ \t]*$", line):
            fence_char, fence_len = "", 0
    return "\n".join(kept)


def _blocks(text):
    """Port of provExtractBlocksAndVisible: skips inline code spans; returns (blocks, unterminated)."""
    blocks, idx, unterminated = [], 0, False
    while idx < len(text):
        opened, tick = text.find("<!--", idx), text.find("`", idx)
        if tick >= 0 and (opened < 0 or tick < opened):
            end = tick
            while end < len(text) and text[end] == "`":
                end += 1
            close = text.find(text[tick:end], end)
            idx = close + (end - tick) if close >= 0 else end
            continue
        if opened < 0:
            break
        close = text.find("-->", opened + 4)
        if close < 0:
            unterminated = bool(re.match(r"^\s*pr-provenance:v1(?:\s|$)", text[opened + 4:]))
            break
        found = re.match(r"^\s*pr-provenance:v1\s+([\s\S]*)$", text[opened + 4:close])
        if found:
            blocks.append(found[1])
        idx = close + 3
    return blocks, unterminated


def body_provenance(body):
    """Locate the unfenced pr-provenance:v1 block and return only its digest, never its text."""
    blocks, unterminated = _blocks(_strip_fences(body or ""))
    if unterminated:
        return dict(status="invalid", digest=None)
    if not blocks:
        return dict(status="absent", digest=None)
    if len(blocks) > 1:
        return dict(status="multiple", digest=None)
    try:
        return dict(status="present", digest=digest12(json.loads(blocks[0])))
    except (ValueError, TypeError, RecursionError):  # includes JSON and UTF-8 encoding errors
        return dict(status="invalid", digest=None)


def _finding_digest(item):
    payload = {key: item.get(key) for key in ("title", "evidence", "suggestion", "category", "severity")}
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _backtick_is_escaped(text, index):
    backslashes = 0
    index -= 1
    while index >= 0 and text[index] == "\\":
        backslashes += 1
        index -= 1
    return backslashes % 2 == 1


def _mask_inline_code(text):
    runs, cursor = [], 0
    while cursor < len(text):
        if text[cursor] != "`":
            cursor += 1
            continue
        run_end = cursor + 1
        while run_end < len(text) and text[run_end] == "`":
            run_end += 1
        runs.append((cursor, run_end, run_end - cursor))
        cursor = run_end
    run_by_start = {start: (end, length) for start, end, length in runs}
    next_run, last_by_length = {}, {}
    for start, _end, length in reversed(runs):
        if _backtick_is_escaped(text, start):
            if length > 1:
                next_run[start + 1] = last_by_length.get(length - 1)
        else:
            next_run[start] = last_by_length.get(length)
        last_by_length[length] = start

    masked = list(text)
    cursor = 0
    while cursor < len(text):
        if text.startswith("<!--", cursor):
            comment_end = text.find("-->", cursor + 4)
            if comment_end < 0:
                break
            cursor = comment_end + 3
            continue
        if text[cursor] != "`":
            cursor += 1
            continue
        run_end, _run_length = run_by_start[cursor]
        if _backtick_is_escaped(text, cursor):
            if _run_length > 1:
                cursor += 1
                _run_length -= 1
            else:
                cursor = run_end
                continue
        closing = next_run.get(cursor)
        if closing is None:
            cursor = run_end
            continue
        close_end = run_by_start[closing][0]
        for index in range(cursor, close_end):
            if masked[index] not in "\r\n":
                masked[index] = " "
        cursor = close_end
    return "".join(masked)


def _mask_markdown_code(body):
    masked, fence_char, fence_length = [], None, 0
    for line in body.splitlines(keepends=True):
        if line.endswith("\r\n"):
            content = line[:-2]
        elif line.endswith(("\r", "\n")):
            content = line[:-1]
        else:
            content = line
        if fence_char is not None:
            closing = FENCED_CODE_CLOSE.fullmatch(content)
            if closing and closing[1][0] == fence_char and len(closing[1]) >= fence_length:
                fence_char, fence_length = None, 0
            masked.append("".join(ch if ch in "\r\n" else " " for ch in line))
            continue
        if re.match(r"^ {0,3}>", content) or re.match(r"^ {0,3}(?: {4}|\t)", content):
            masked.append("".join(ch if ch in "\r\n" else " " for ch in line))
            continue
        opening = FENCED_CODE_OPEN.fullmatch(content)
        if opening and not (opening[1][0] == "`" and "`" in opening[2]):
            fence_char, fence_length = opening[1][0], len(opening[1])
            masked.append("".join(ch if ch in "\r\n" else " " for ch in line))
            continue
        masked.append(line)
    return _mask_inline_code("".join(masked))


def _finding_marker_payloads(body):
    if body is None:
        return []
    if not isinstance(body, str):
        return [None]
    visible = _mask_markdown_code(body)
    payloads, cursor = [], 0
    while True:
        start = visible.find("<!--", cursor)
        if start < 0:
            break
        end = visible.find("-->", start + 4)
        content_end = len(visible) if end < 0 else end
        content = visible[start + 4:content_end]
        declaration = content.lstrip()
        if declaration.startswith(FINDINGS_MARKER_PREFIX):
            payload_start = start + 4 + len(content) - len(declaration) + len(FINDINGS_MARKER_PREFIX)
            payloads.append(body[payload_start:content_end].strip() if end >= 0 else None)
        if end < 0:
            break
        cursor = end + 3
    return payloads


def _unicode_scalar_text(value):
    return isinstance(value, str) and not any(0xD800 <= ord(ch) <= 0xDFFF for ch in value)


def _finding_path(value):
    if not _unicode_scalar_text(value) or not value or len(value) > 512 or any(ord(ch) < 32 for ch in value):
        return False
    normalized = value.replace("\\", "/")
    return not normalized.startswith("/") and not re.match(r"^[A-Za-z]:", normalized) and ".." not in normalized.split("/")


def _finding_integer(value):
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 2_147_483_647


def _finding_marker(body, comment_id, meta):
    """Extract structured finding fields without retaining review text."""
    matches = _finding_marker_payloads(body)
    if not matches:
        return dict(status="missing", findings=[], invalid_count=0)
    if len(matches) != 1:
        return dict(status="invalid", findings=[], invalid_count=len(matches))
    if not isinstance(matches[0], str):
        return dict(status="invalid", findings=[], invalid_count=1)
    try:
        payload = json.loads(matches[0])
    except (json.JSONDecodeError, TypeError, RecursionError):
        return dict(status="invalid", findings=[], invalid_count=1)
    if (
        not isinstance(payload, dict)
        or not isinstance(payload.get("schema_version"), int)
        or isinstance(payload.get("schema_version"), bool)
        or payload.get("schema_version") != 1
    ):
        return dict(status="invalid", findings=[], invalid_count=1)
    marker_status = payload.get("status")
    if marker_status in ("missing", "invalid"):
        return dict(status=marker_status, findings=[], invalid_count=1 if marker_status == "invalid" else 0)
    items = payload.get("findings")
    if marker_status != "present" or not isinstance(items, list) or len(items) > 200:
        return dict(status="invalid", findings=[], invalid_count=1)

    findings, invalid_count = [], 0
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            invalid_count += 1
            continue
        path = item.get("path")
        line = item.get("line")
        start_line = item.get("start_line")
        severity = item.get("severity")
        category = item.get("category")
        title = item.get("title")
        evidence = item.get("evidence")
        suggestion = item.get("suggestion")
        relationship = item.get("relationship")
        related_finding = item.get("related_finding")
        valid = (
            _finding_path(path)
            and _finding_integer(line)
            and (start_line is None or (_finding_integer(start_line) and start_line <= line))
            and isinstance(severity, str) and severity in ("P0", "P1", "P2")
            and isinstance(category, str) and category in FINDING_CATEGORIES
            and _unicode_scalar_text(title) and bool(title.strip()) and len(title) <= 240
            and _unicode_scalar_text(evidence) and bool(evidence.strip()) and len(evidence) <= 2000
            and (suggestion is None or (_unicode_scalar_text(suggestion) and len(suggestion) <= 1000))
            and (
                relationship is None
                or (isinstance(relationship, str) and relationship in FINDING_RELATIONSHIPS)
            )
            and (
                related_finding is None
                or (
                    isinstance(related_finding, str)
                    and re.fullmatch(
                        r"(?:comment:[1-9][0-9]*:[0-9]{1,3}|review-comment:[1-9][0-9]*)",
                        related_finding,
                    ) is not None
                )
            )
        )
        if not valid:
            invalid_count += 1
            continue
        if relationship not in (None, "missed_original", "unknown") and related_finding is None:
            invalid_count += 1
            continue
        if relationship == "missed_original" and (
            related_finding is not None
            or severity not in ("P0", "P1")
            or not title.startswith("[Missed in earlier round — High/Critical]")
        ):
            invalid_count += 1
            continue
        if related_finding is not None and relationship is None:
            invalid_count += 1
            continue
        raw_head = meta.get("head")
        findings.append(
            dict(
                finding_id=f"comment:{comment_id}:{index}",
                source="comment",
                source_id=comment_id,
                index=index,
                reviewer="custom",
                head=raw_head.lower() if isinstance(raw_head, str) and raw_head else None,
                submitted=meta.get("submitted"),
                round=meta.get("round"),
                mode=meta.get("mode"),
                base_ref=meta.get("base"),
                base_sha=meta.get("baseSha"),
                path=path,
                start_line=start_line,
                line=line,
                severity=severity,
                category=category,
                evidence_digest=_finding_digest(item),
                related_finding=related_finding,
                relationship=relationship,
            )
        )
    if invalid_count == 0:
        verdict = meta.get("verdict") if isinstance(meta, dict) else None
        has_blocking_finding = any(row["severity"] in ("P0", "P1") for row in findings)
        if (
            verdict not in FINDING_MARKER_VERDICTS
            or (verdict == "approved" and has_blocking_finding)
            or (verdict == "needs-changes" and not has_blocking_finding)
        ):
            invalid_count = 1
    return dict(status="invalid" if invalid_count else "present", findings=findings, invalid_count=invalid_count)


def _native_inline_finding(comment, review_rows):
    if not isinstance(comment, dict):
        return None
    user = comment.get("user")
    if not isinstance(user, dict):
        return None
    if user.get("type") != "Bot":
        return None
    login = user.get("login")
    if not isinstance(login, str) or not login:
        return None
    body = comment.get("body")
    if not _unicode_scalar_text(body) or not body.strip():
        return None
    comment_id = comment.get("id")
    if not isinstance(comment_id, int) or isinstance(comment_id, bool) or comment_id < 1:
        return None
    review_id = comment.get("pull_request_review_id")
    if not isinstance(review_id, int) or isinstance(review_id, bool) or review_id < 1:
        return None
    parent = next((row for row in review_rows if isinstance(row, dict)
                   and row.get("id") == review_id and row.get("actor") == login), None)
    if parent is None:
        return None
    parent_head = parent.get("head")
    if not isinstance(parent_head, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", parent_head):
        return None
    parent_head = parent_head.lower()
    path = comment.get("path")
    if not _finding_path(path):
        return None

    coordinates = []
    for prefix in ("", "original_"):
        line = comment.get(f"{prefix}line")
        head = comment.get(f"{prefix}commit_id")
        start_line = comment.get(f"{prefix}start_line")
        side = comment.get("side")
        start_side = comment.get("start_side")
        if (
            not _finding_integer(line)
            or side != "RIGHT"
            or not isinstance(head, str)
            or not re.fullmatch(r"[0-9a-fA-F]{40}", head)
            or head.lower() != parent_head
            or (start_line is not None and (not _finding_integer(start_line) or start_line > line))
            or (start_line is not None and start_side != "RIGHT")
        ):
            continue
        coordinates.append((start_line, line))
    if not coordinates or len(set(coordinates)) != 1:
        return None
    start_line, line = coordinates[0]
    match = re.search(r"\bBLOCKER\s*[·|]\s*(P[012])\b", body, re.IGNORECASE)
    severity = match[1].upper() if match else "unknown"
    evidence = hashlib.sha256(body.encode("utf-8")).hexdigest()
    return dict(
        finding_id=f"review-comment:{comment_id}",
        source="review_comment",
        source_id=comment_id,
        index=0,
        parent_review_id=review_id,
        reviewer=login,
        head=parent_head,
        submitted=comment.get("created_at"),
        round=parent.get("round") if parent else None,
        mode=parent.get("mode") if parent else None,
        base_ref=parent.get("base") if parent else None,
        base_sha=parent.get("baseSha") if parent else None,
        verdict=parent.get("state") if parent else None,
        path=path,
        start_line=start_line,
        line=line,
        severity=severity,
        category="unknown",
        evidence_digest=evidence,
        related_finding=None,
        relationship=None,
    )


def _ref(row):
    return dict(source=row["source"], id=row["id"])


def revisions(rows, head):
    seen = {}
    for row in sorted(rows, key=lambda r: (r["submitted"] or "", r["id"])):
        seen.setdefault(row["head"], []).append(_ref(row))
    return [dict(head=h, final=h == head, reviews=ids) for h, ids in seen.items()]


def _matches_inline_wrapper(review):
    return (
        review.get("state") in ("COMMENTED", "DISMISSED")
        and bool(INLINE_WRAPPER.match((review.get("body") or "").strip()))
    )


def _valid_review_meta(meta):
    if not isinstance(meta, dict):
        return False
    optional_text = (
        "base", "baseSha", "succeededModel", "kind", "reviewedPathsStatus",
        "reviewedPathsSource",
    )
    optional_fields_valid = all(
        meta.get(key) is None
        or isinstance(meta.get(key), str) and bool(meta.get(key))
        for key in optional_text
    )
    schema_version = meta.get("schemaVersion")
    round_number = meta.get("round")
    mode = meta.get("mode")
    benchmark = meta.get("benchmark")
    coverage = meta.get("coverage")
    reviewed_paths = meta.get("reviewedPaths")
    reviewed_paths_status = meta.get("reviewedPathsStatus")
    reviewed_paths_source = meta.get("reviewedPathsSource")
    return (
        isinstance(meta.get("head"), str) and bool(meta["head"])
        and meta.get("verdict") in ("approved", "needs-changes", "incomplete")
        and optional_fields_valid
        and (
            schema_version is None
            or isinstance(schema_version, int) and not isinstance(schema_version, bool)
            and schema_version > 0
        )
        and (
            round_number is None
            or isinstance(round_number, int)
            and not isinstance(round_number, bool)
            and round_number > 0
        )
        and (mode is None or mode in ("full", "delta", "base-sync"))
        and (benchmark is None or isinstance(benchmark, bool))
        and (
            coverage is None
            or isinstance(coverage, str) and coverage.upper() in ("COMPLETE", "INCOMPLETE")
        )
        and (
            reviewed_paths_status is None
            or reviewed_paths_status in (
                "unknown_size_limit",
                "unknown_inspection_attestation",
            )
            and reviewed_paths is None
        )
        and (
            reviewed_paths_source is None
            or reviewed_paths_source == "reviewer_inspection_attestation_v1"
            and isinstance(reviewed_paths, list)
        )
        and (
            reviewed_paths is None
            or isinstance(reviewed_paths, list)
            and all(isinstance(path, str) and bool(path) for path in reviewed_paths)
            and len(reviewed_paths) == len(set(reviewed_paths))
        )
    )


def _comment_is_unedited(comment):
    created = comment.get("created_at") if isinstance(comment, dict) else None
    updated = comment.get("updated_at") if isinstance(comment, dict) else None
    status_known = (
        comment.get("_commentEditStatusKnown") is True
        if isinstance(comment, dict) else False
    )
    last_edited_at = (
        comment.get("_commentLastEditedAt")
        if isinstance(comment, dict) else None
    )
    return (
        status_known
        and last_edited_at is None
        and isinstance(created, str) and bool(created)
        and isinstance(updated, str) and updated == created
    )


def _recognizable_review_report(body):
    if not isinstance(body, str):
        return False
    body = body.replace("\r\n", "\n")
    return (
        body.startswith("<h3>Code Review Summary</h3>")
        or re.search(r"<!--\s*pr-review-(?:meta|advisory)\b", body) is not None
    )


def _independently_identified_receipt(body):
    if not isinstance(body, str):
        return False
    body = body.replace("\r\n", "\n")
    return bool(
        ASSIGNMENT_RECEIPT_RE.match(body)
        or DISPATCH_RECEIPT_RE.match(body)
    )


def _comment_has_edit_signal(comment):
    if not isinstance(comment, dict):
        return False
    if comment.get("_commentEditStatusKnown") is True:
        if isinstance(comment.get("_commentLastEditedAt"), str) and comment[
            "_commentLastEditedAt"
        ]:
            return True
    created = comment.get("created_at")
    updated = comment.get("updated_at")
    return (
        isinstance(created, str)
        and isinstance(updated, str)
        and created != updated
    )


def _comment_edit_time(comment, edit_statuses, comment_key):
    if (
        edit_statuses is not None
        and comment_key in edit_statuses
        and isinstance(edit_statuses[comment_key], str)
        and edit_statuses[comment_key]
    ):
        return edit_statuses[comment_key]
    if _comment_has_edit_signal(comment):
        updated = comment.get("updated_at")
        if isinstance(updated, str) and updated:
            return updated
    return None


def _comment_edit_statuses(repo, number):
    """Return authoritative GraphQL edit timestamps keyed by opaque REST node ID."""
    owner, name = repo.split("/", 1)
    query = """
      query($owner: String!, $name: String!, $number: Int!, $endCursor: String) {
        repository(owner: $owner, name: $name) {
          pullRequest(number: $number) {
            comments(first: 100, after: $endCursor) {
              nodes { id lastEditedAt }
              pageInfo { hasNextPage endCursor }
            }
          }
        }
      }
    """
    raw = subprocess.check_output(
        [
            "gh", "api", "graphql", "--paginate", "--slurp",
            "-f", f"query={query}",
            "-F", f"owner={owner}",
            "-F", f"name={name}",
            "-F", f"number={number}",
        ],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    try:
        pages = json.loads(raw)
    except (TypeError, ValueError, RecursionError) as error:
        raise ValueError("GitHub comment edit response is invalid") from error
    if not isinstance(pages, list) or not pages:
        raise ValueError("GitHub comment edit response has no pages")
    statuses = {}
    for index, page in enumerate(pages):
        if not isinstance(page, dict) or page.get("errors") not in (None, []):
            raise ValueError("GitHub comment edit response contains GraphQL errors")
        try:
            connection = page["data"]["repository"]["pullRequest"]["comments"]
            nodes = connection["nodes"]
            page_info = connection["pageInfo"]
        except (KeyError, TypeError) as error:
            raise ValueError("GitHub comment edit response is incomplete") from error
        if (
            not isinstance(nodes, list)
            or not isinstance(page_info, dict)
            or not isinstance(page_info.get("hasNextPage"), bool)
        ):
            raise ValueError("GitHub comment edit response is malformed")
        has_next = page_info["hasNextPage"]
        if has_next and (
            index == len(pages) - 1
            or not isinstance(page_info.get("endCursor"), str)
            or not page_info["endCursor"]
        ):
            raise ValueError("GitHub comment edit pagination is incomplete")
        if not has_next and index != len(pages) - 1:
            raise ValueError("GitHub comment edit pagination is inconsistent")
        for node in nodes:
            if not isinstance(node, dict):
                raise ValueError("GitHub comment edit node is malformed")
            node_id = node.get("id")
            edited_at = node.get("lastEditedAt")
            if (
                not isinstance(node_id, str)
                or not node_id
                or "lastEditedAt" not in node
                or edited_at is not None and not isinstance(edited_at, str)
            ):
                raise ValueError("GitHub comment edit identity is malformed")
            key = node_id
            if key in statuses and statuses[key] != edited_at:
                raise ValueError("GitHub comment edit identity conflicts")
            statuses[key] = edited_at
    return statuses


def collect(repo, number, review_bot=None):
    """Collect review evidence from dedicated, unedited App-authored comments."""
    url = f"repos/{repo}"
    pr = json.loads(subprocess.check_output(["gh", "api", f"{url}/pulls/{number}"]))
    trusted_bot = _trusted_review_bot(review_bot)
    trusted_bots = {trusted_bot.lower()} if trusted_bot else set()
    rows, dismissed, failures, invalid, wrappers, unresolved_wrappers = [], [], [], [], [], []
    native_reviews = pages(f"{url}/pulls/{number}/reviews?per_page=100")
    inline_comments = pages(f"{url}/pulls/{number}/comments?per_page=100")
    issue_comments = pages(f"{url}/issues/{number}/comments?per_page=100")
    report_revision_tuples = set()
    for review in native_reviews:
        user = review.get("user") or {}
        if user.get("type") != "Bot" or review["state"] == "PENDING":
            continue
        login = user.get("login")
        if _matches_inline_wrapper(review):
            entry = dict(actor=login, head=review["commit_id"], id=review["id"], submitted=review["submitted_at"])
            (wrappers if isinstance(login, str) and login.lower() in trusted_bots
             else unresolved_wrappers).append(entry)
            continue
        if review["state"] == "DISMISSED":
            dismissed.append(dict(source="review", actor=login, head=review["commit_id"], id=review["id"],
                                  submitted=review["submitted_at"], state="DISMISSED"))
            continue
        if (
            login == "copilot-pull-request-reviewer[bot]"
            and review["state"] == "COMMENTED"
            and UNABLE.match((review.get("body") or "").strip())
        ):
            failures.append(dict(actor=login, head=review["commit_id"], id=review["id"],
                                 submitted=review["submitted_at"], kind="unable_to_review"))
            continue
        rows.append(dict(source="review", actor=login, head=review["commit_id"], id=review["id"],
                         submitted=review["submitted_at"], state=review["state"]))
    findings, finding_coverage = [], []
    try:
        comment_edit_statuses = _comment_edit_statuses(repo, number)
    except (subprocess.CalledProcessError, ValueError, TypeError):
        comment_edit_statuses = None
    for comment in issue_comments:
        publisher = (comment.get("user") or {}).get("login")
        if not isinstance(publisher, str) or publisher.lower() not in trusted_bots:
            continue
        raw_body = comment.get("body")
        body = raw_body.replace("\r\n", "\n") if isinstance(raw_body, str) else ""
        recognizable_report = _recognizable_review_report(body)
        comment_key = comment.get("node_id")
        if not isinstance(comment_key, str) or not comment_key:
            comment_key = None
        edit_status_known = (
            comment_edit_statuses is not None and comment_key in comment_edit_statuses
        )
        annotated_comment = dict(
            comment,
            _commentEditStatusKnown=edit_status_known,
            _commentLastEditedAt=(
                comment_edit_statuses.get(comment_key)
                if edit_status_known else None
            ),
        )
        if not _comment_is_unedited(annotated_comment):
            if recognizable_report or (
                not _independently_identified_receipt(body)
                and _comment_has_edit_signal(annotated_comment)
            ):
                invalid.append(dict(
                    id=comment.get("id"),
                    actor="custom",
                    submitted=comment.get("created_at"),
                    **(
                        {"editedAt": edited_at}
                        if (
                            edited_at := _comment_edit_time(
                                comment, comment_edit_statuses, comment_key
                            )
                        )
                        else {}
                    ),
                    reason=(
                        "comment_edit_status_unavailable"
                        if not edit_status_known
                        else "edited_publisher_comment"
                    ),
                ))
            continue
        match = re.search(r'<!-- pr-review-(meta|advisory) (\{[^\n]*\}) -->\s*$', body)
        if not match or not body.startswith("<h3>Code Review Summary</h3>"):
            if recognizable_report:
                invalid.append(dict(
                    id=comment.get("id"),
                    actor="custom",
                    submitted=comment.get("created_at"),
                    reason="malformed_review_meta",
                ))
            continue
        try:
            meta = json.loads(match[2])
        except (json.JSONDecodeError, RecursionError):
            invalid.append(dict(
                id=comment["id"], actor="custom", submitted=comment.get("created_at"),
                reason="malformed_review_meta",
            ))
            continue
        if not isinstance(meta, dict):
            invalid.append(dict(
                id=comment["id"], actor="custom", submitted=comment.get("created_at"),
                reason="malformed_review_meta",
            ))
            continue
        prov = _comment_provenance(body)
        path = route(prov, meta)
        metadata_revision = (
            meta.get("head"), meta.get("baseSha"), meta.get("base")
        )
        if all(isinstance(value, str) and value for value in metadata_revision):
            report_revision_tuples.add(metadata_revision)
        binding = path.get("revisionBinding")
        if isinstance(binding, dict):
            route_revision = (
                binding.get("headSha"), binding.get("baseSha"), binding.get("baseRef")
            )
            if all(isinstance(value, str) and value for value in route_revision):
                report_revision_tuples.add(route_revision)
        if not _valid_review_meta(meta):
            invalid.append(dict(
                id=comment["id"], actor="custom", submitted=comment.get("created_at"),
                reason="malformed_review_meta",
            ))
            continue
        head, verdict = meta["head"], meta["verdict"]
        bound = prov if path["status"] == "present" else {}
        trigger = bound.get("trigger")
        schema = meta.get("schemaVersion")
        cov = _normalized_coverage(meta, bound)
        row = dict(source="comment", actor="custom", head=head, id=comment["id"],
                    advisory=match[1] == "advisory", base=meta.get("base"), baseSha=meta.get("baseSha"),
                    submitted=comment["created_at"], model=meta.get("succeededModel"),
                    state=verdict, round=meta.get("round"), mode=meta.get("mode"),
                    reviewedPaths=meta.get("reviewedPaths"),
                    reviewedPathsSource=meta.get("reviewedPathsSource"),
                    reviewedPathsStatus=meta.get("reviewedPathsStatus"),
                    kind=meta.get("kind"),
                    benchmark=True if meta.get("benchmark") or trigger == "benchmark"
                   else False if isinstance(schema, int) and schema >= 2 else None,
                    provenance=path["status"], route=path)
        invalid_route = path["status"] not in ("absent", "present")
        unbound_route = (
            path["status"] == "present"
            and not _positive_decision_route_valid(row)
        )
        if invalid_route or unbound_route:
            invalid.append(dict(
                id=comment["id"],
                actor="custom",
                submitted=comment.get("created_at"),
                reason=(
                    f"invalid_review_provenance_{path['status']}"
                    if invalid_route else "unbound_review_provenance"
                ),
            ))
        if cov is not None:
            row["coverage"] = cov
        if bound.get("handled_comment_id"):
            row["handledCommentId"] = bound["handled_comment_id"]
        if trigger:
            row["trigger"] = trigger
        rows.append(row)
        marker = _finding_marker(body, comment["id"], dict(meta, submitted=comment.get("created_at")))
        excluded = row["advisory"] or row["benchmark"] is True
        scope_unknown = not excluded and row["benchmark"] is None
        finding_coverage.append(
            dict(
                finding_id=f"comment:{comment['id']}",
                reviewer="custom",
                head=head,
                submitted=comment.get("created_at"),
                round=meta.get("round"),
                mode=meta.get("mode"),
                status="excluded" if excluded else "unknown" if scope_unknown else marker["status"],
                exclusion="advisory" if row["advisory"] else "benchmark" if row["benchmark"] is True else None,
                finding_count=0 if excluded or scope_unknown else len(marker["findings"]),
                invalid_count=marker["invalid_count"],
                verdict=verdict,
            )
        )
        if not excluded and not scope_unknown:
            findings.extend(marker["findings"])

    native_inline_counts = {}
    for comment in inline_comments:
        login = (comment.get("user") or {}).get("login")
        # These inline comments mirror the structured central-review marker above.
        if login in trusted_bots:
            continue
        finding = _native_inline_finding(comment, rows)
        if finding is None:
            continue
        findings.append(finding)
        review_id = comment.get("pull_request_review_id")
        native_inline_counts[review_id] = native_inline_counts.get(review_id, 0) + 1
        finding_coverage.append(
            dict(
                finding_id=f"review-comment:{comment.get('id')}",
                reviewer=finding["reviewer"],
                head=finding["head"],
                submitted=finding["submitted"],
                round=finding["round"],
                mode=finding["mode"],
                status="inline_only",
                exclusion=None,
                finding_count=1,
                invalid_count=0,
                verdict=finding["verdict"],
            )
        )
    for review in rows:
        if review.get("source") != "review" or review.get("actor") == "custom":
            continue
        finding_coverage.append(
            dict(
                finding_id=f"review:{review.get('id')}",
                reviewer=review.get("actor"),
                head=review.get("head"),
                submitted=review.get("submitted"),
                round=review.get("round"),
                mode=review.get("mode"),
                status="inline_only",
                exclusion=None,
                finding_count=native_inline_counts.get(review.get("id"), 0),
                invalid_count=0,
                verdict=review.get("state"),
            )
        )
    base_ref = (pr.get("base") or {}).get("ref")
    base_sha = (pr.get("base") or {}).get("sha")
    for row in rows:
        row["current"] = row["head"] == pr["head"]["sha"]
        if row["current"] and row["actor"] == "custom":
            row["current"] = (row["base"] == base_ref and row["baseSha"] == base_sha
                              if row["base"] and row["baseSha"] and base_ref and base_sha else None)
    return dict(repo=repo, number=number, head=pr["head"]["sha"], baseRef=base_ref, baseSha=base_sha,
                commits=pr.get("commits"),
                labels=[l["name"] for l in pr["labels"] if l["name"].startswith("reviewer:")],
                state=pr.get("state"), merged=bool(pr.get("merged_at")), mergedAt=pr.get("merged_at"),
                mergeCommit=pr.get("merge_commit_sha"), authorType=(pr.get("user") or {}).get("type"),
                body=body_provenance(pr.get("body")), revisions=revisions(rows, pr["head"]["sha"]),
                reportRevisionTuples=[
                    dict(head=item[0], baseSha=item[1], baseRef=item[2])
                    for item in sorted(report_revision_tuples)
                ],
                commentEditStatuses=comment_edit_statuses,
                dismissedReviews=dismissed, hostedWrappers=wrappers, unresolvedWrappers=unresolved_wrappers,
                failures=failures, invalid=invalid, evidence=rows, findings=findings,
                findingCoverage=finding_coverage)


def _is_trusted_status(status):
    return (status.get("creator") or {}).get("login") == STATUS_PUBLISHER


def _strip_gate_prefix(description, number, base_ref):
    if not base_ref or not isinstance(description, str):
        return None
    full_prefix = f"#{number}@{base_ref} | "
    if description.startswith(full_prefix):
        return description[len(full_prefix):]
    base_hash = hashlib.sha256(base_ref.encode("utf-8")).hexdigest()[:12]
    head = f"#{number}@"
    tail = f"…~{base_hash} | "
    if not description.startswith(head):
        return None
    tail_idx = description.find(tail, len(head))
    if tail_idx < 0:
        return None
    prefix_base = description[len(head):tail_idx]
    if not base_ref.startswith(prefix_base):
        return None
    return description[tail_idx + len(tail):]


def _gate_prefix_ok(description, number, base_ref):
    return _strip_gate_prefix(description, number, base_ref) is not None


def _prov_prefix_ok(description, number, base_ref):
    text = description or ""
    if text.startswith(f"#{number} | "):
        return True
    if not base_ref:
        return False
    if text.startswith(f"#{number}@{base_ref} | "):
        return True
    # formatProvenanceStatusDescription truncates long base names with an ellipsis
    m = re.match(rf"^#{number}@([^|]+) \| ", text)
    return bool(m and m[1].endswith("…") and base_ref.startswith(m[1][:-1]))


def _latest(items, key):
    return max(items, key=key) if items else None


def _status_view(status):
    if not status:
        return None
    found = re.search(r"sha256:([0-9a-f]{12})", status.get("description") or "")
    return dict(state=status["state"], description=status.get("description"), at=status["created_at"],
                digest=found[1] if found else None)


def _gate_status_at(statuses, number, base_ref, until=None):
    items = [
        s for s in statuses
        if s.get("context") == GATE_CONTEXT
        and _is_trusted_status(s)
        and _gate_prefix_ok(s.get("description"), number, base_ref)
        and (until is None or s["created_at"] <= until)
    ]
    return _status_view(_latest(items, lambda s: (s["created_at"], s.get("id") or 0)))


def _prov_status_at(statuses, number, base_ref, until=None):
    """Distinguish effective SHA-wide provenance status from this PR's bound witness."""
    trusted = sorted(
        (
            s for s in statuses
            if s.get("context") == PROVENANCE_CONTEXT
            and _is_trusted_status(s)
            and (until is None or s["created_at"] <= until)
        ),
        key=lambda s: (s["created_at"], s.get("id") or 0),
    )
    if not trusted:
        return None
    effective = trusted[-1]
    witness_idx = None
    for idx, s in enumerate(trusted):
        if _prov_prefix_ok(s.get("description"), number, base_ref):
            witness_idx = idx
    witness = trusted[witness_idx] if witness_idx is not None else None
    eff_view = _status_view(effective)
    wit_view = _status_view(witness)
    digest, finalized = None, False
    if witness is not None and eff_view["state"] == "success":
        if witness_idx == len(trusted) - 1:
            digest, finalized = wit_view["digest"], True
        elif witness["state"] == "pending" and wit_view["digest"]:
            # Bind a pending peer witness strictly to the evaluation that finalized `effective`:
            # matching target_url when present, and no intervening invalidation/failure/error/success.
            eff_url, wit_url = effective.get("target_url"), witness.get("target_url")
            same_run = (eff_url == wit_url) if (eff_url or wit_url) else True
            between = trusted[witness_idx + 1:-1]
            clean_chain = all(
                s["state"] == "pending" and "OK v1 sha256:" in (s.get("description") or "")
                for s in between
            )
            if same_run and clean_chain:
                digest, finalized = wit_view["digest"], True
    return dict(
        state=eff_view["state"],
        description=eff_view["description"],
        at=eff_view["at"],
        digest=digest,
        witness=wit_view,
        witnessFinalized=finalized,
        supersededByOtherPr=bool(witness and effective["id"] != witness["id"]
                                 and not _prov_prefix_ok(effective.get("description"), number, base_ref)),
    )


def _labels_at(events, until=None):
    labels = set()
    for event in sorted(events, key=lambda e: (e["created_at"], e.get("id") or 0)):
        if until is not None and event["created_at"] > until:
            break
        name = (event.get("label") or {}).get("name") or ""
        if event.get("event") in ("labeled", "unlabeled") and STATE_LABEL.match(name):
            (labels.add if event["event"] == "labeled" else labels.discard)(name)
    return sorted(labels)


def _exemption(status, label):
    if not status or status["state"] != "success":
        return None
    witness = status.get("witness")
    text = (witness.get("description") or "") if witness else ""
    payload = text.split(" | ", 1)[1] if " | " in text else ""
    if payload.startswith("Exempt: automated bot"):
        return dict(context=label, reason="bot")
    if payload.startswith("Exempt") or payload == "optional (external)" or " | optional (external)" in payload:
        return dict(context=label, reason="external")
    return None


def _dismissal_map(events):
    out = {}
    for event in sorted(events, key=lambda e: (e["created_at"], e.get("id") or 0)):
        if event.get("event") == "review_dismissed":
            info = event.get("dismissed_review") or {}
            rid = info.get("review_id")
            if rid is not None:
                out[rid] = dict(at=event["created_at"], state=(info.get("state") or "").upper() or UNKNOWN)
    return out


def _historical_current(row, head, merge_base_ref, merge_base_sha, base_changes, until):
    if row["head"] != head:
        return False
    if row["actor"] != "custom":
        return True
    # If base ref changed after `until`, present-day pr.base cannot attest the historical base.
    if until is not None and any(at > until for at in base_changes):
        return None
    # If base ref changed after the review was submitted (and up to `until`), the review is stale.
    if any(row["submitted"] < at and (until is None or at <= until) for at in base_changes):
        return False
    if merge_base_ref and row.get("base") and row["base"] != merge_base_ref:
        return False
    # Only certify merge-time base SHA from historical merge-commit evidence, never latest pr.base.sha.
    if merge_base_ref and merge_base_sha and row.get("base") and row.get("baseSha"):
        return row["base"] == merge_base_ref and row["baseSha"] == merge_base_sha
    return None


def reconstruct(evidence, statuses, label_events):
    """Rebuild the state as of merge, separately from the latest state, for the final head."""
    number, head, merged_at = evidence["number"], evidence["head"], evidence.get("mergedAt")
    base_ref = evidence.get("baseRef")
    merge_base_sha = evidence.get("mergeBaseSha")
    rows = evidence["evidence"]
    dismissed = evidence.get("dismissedReviews") or []
    dismissals = _dismissal_map(label_events)
    base_changes = sorted(e["created_at"] for e in label_events if e.get("event") == "base_ref_changed")
    post_merge_base_changed = bool(merged_at and any(at > merged_at for at in base_changes))
    merge_base_ref = None if post_merge_base_changed else base_ref

    def invalid_observation_time(item, until=None):
        edited = item.get("editedAt")
        if isinstance(edited, str) and edited:
            if until is None or edited <= until:
                return edited
        submitted = item.get("submitted")
        return submitted if isinstance(submitted, str) and submitted else None

    def invalid_visible_at(item, until):
        observed_at = invalid_observation_time(item, until)
        return until is None or observed_at is None or observed_at <= until

    def invalid_may_supersede_approval(item, final, until):
        observed_at = invalid_observation_time(item, until)
        actor = item.get("actor")
        if observed_at is None or not isinstance(actor, str) or not actor:
            return True
        actor = actor.lower()
        return not any(
            isinstance(row.get("actor"), str)
            and row["actor"].lower() == actor
            and row.get("current") is True
            and not row.get("advisory")
            and not row.get("benchmark")
            and row.get("kind") != "trust-boundary"
            and approved(row)
            and isinstance(row.get("submitted"), str)
            and row["submitted"] > observed_at
            for row in final
        )

    def active_rows(until):
        out, unresolved_final = [], False
        for r in rows:
            if until is not None and r["submitted"] > until:
                continue
            cur = (_historical_current(r, head, merge_base_ref, merge_base_sha, base_changes, until)
                   if until is not None else r["current"])
            out.append(dict(r, current=cur))
        if until is not None:
            for r in dismissed:
                if r["submitted"] > until:
                    continue
                ev = dismissals.get(r["id"])
                if not ev:
                    if r["head"] == head:
                        unresolved_final = True
                elif ev["at"] > until:
                    known = ev["state"] != UNKNOWN
                    if r["head"] == head and not known:
                        unresolved_final = True
                    out.append(dict(r, state=ev["state"], current=(r["head"] == head) if known else None))
        return sorted(out, key=lambda r: (r["submitted"], r["id"])), unresolved_final

    def view(until, effective_base_ref):
        gate = _gate_status_at(statuses, number, effective_base_ref, until)
        prov = _prov_status_at(statuses, number, effective_base_ref, until)
        scoped, unresolved_final = active_rows(until)
        final = [r for r in scoped if r["head"] == head]
        visible_invalid = [
            item for item in evidence.get("invalid") or []
            if invalid_visible_at(item, until)
        ]
        invalid_publisher_comments = [
            dict(
                id=item.get("id"),
                reason=item.get("reason"),
                submitted=item.get("submitted"),
                **({"editedAt": item["editedAt"]} if item.get("editedAt") else {}),
            )
            for item in visible_invalid
        ]
        unresolved_invalid = any(
            invalid_may_supersede_approval(item, final, until)
            for item in visible_invalid
        )
        return dict(
            labels=_labels_at(label_events, until), gate=gate, provenance=prov,
            finalRevision=[
                dict(
                    _ref(r),
                    actor=r["actor"],
                    head=r.get("head"),
                    state=r["state"],
                    current=r["current"],
                    advisory=bool(r.get("advisory")),
                    benchmark=bool(r.get("benchmark")),
                    kind=r.get("kind"),
                    provenance=r.get("provenance"),
                    route=(
                        dict(
                            status=r["route"].get("status"),
                            revisionBinding=r["route"].get("revisionBinding"),
                        )
                        if isinstance(r.get("route"), dict) else None
                    ),
                    base=r.get("base"),
                    baseSha=r.get("baseSha"),
                    **({"coverage": r["coverage"]} if r.get("coverage") is not None else {}),
                )
                for r in final
            ],
            approvedOnFinal=approved_on(
                final,
                unresolved_dismissals=unresolved_final or unresolved_invalid,
            ),
            invalidPublisherComments=invalid_publisher_comments,
            priorRevisions=[dict(head=h, reviews=[dict(_ref(r), actor=r["actor"], state=r["state"])
                                                   for r in scoped if r["head"] == h])
                            for h in dict.fromkeys(r["head"] for r in scoped if r["head"] != head)],
            staleApprovals=[_ref(r) for r in scoped
                            if str(r["state"]).lower() == "approved"
                            and (r["head"] != head or r["current"] is False)])

    latest = view(None, base_ref)
    if not merged_at:
        return dict(merged=False, finalHead=head, latest=latest)
    merge_view = view(merged_at, merge_base_ref)

    post = sorted(
        [dict(kind="status", context=s["context"], state=s["state"], at=s["created_at"])
         for s in statuses
         if s["created_at"] > merged_at and _is_trusted_status(s) and (
             (s.get("context") == GATE_CONTEXT and _gate_prefix_ok(s.get("description"), number, base_ref))
             or s.get("context") == PROVENANCE_CONTEXT
         )]
        + [dict(kind="label", label=e["label"]["name"], event=e["event"], at=e["created_at"])
           for e in label_events if e["created_at"] > merged_at and e.get("event") in ("labeled", "unlabeled")
           and STATE_LABEL.match((e.get("label") or {}).get("name") or "")]
        + [dict(kind="review", source=r["source"], id=r["id"], actor=r["actor"], state=r["state"], at=r["submitted"])
           for r in rows if r["submitted"] > merged_at]
        + [dict(kind="review_dismissed", source="review", id=rid, previousState=info["state"], at=info["at"])
           for rid, info in dismissals.items() if info["at"] > merged_at]
        + [dict(kind="base_ref_changed", at=at) for at in base_changes if at > merged_at],
        key=lambda e: (e["at"], e["kind"]))

    any_trusted_gate = any(
        s.get("context") == GATE_CONTEXT and _is_trusted_status(s)
        and (s.get("description") or "").startswith(f"#{number}@")
        for s in statuses
    )
    any_trusted_prov = any(
        s.get("context") == PROVENANCE_CONTEXT and _is_trusted_status(s)
        for s in statuses
    )
    missing, absent_gates = [], []
    if not merge_view["gate"]:
        (missing if any_trusted_gate else absent_gates).append("review_gate_status_at_merge")
    if not merge_view["provenance"]:
        (missing if any_trusted_prov else absent_gates).append("provenance_status_at_merge")
    elif not merge_view["provenance"].get("witnessFinalized"):
        missing.append("provenance_witness_unfinalized")
    if not [r for r in merge_view["finalRevision"] if not _is_incomplete_row(r)]:
        missing.append("no_review_on_final_revision")
    if post_merge_base_changed or (
        not merge_base_sha and any(r["actor"] == "custom" for r in merge_view["finalRevision"])
    ):
        missing.append("merge_base_unverified")
    if any(r["actor"] == "custom" and r["current"] is None for r in merge_view["finalRevision"]):
        missing.append("custom_review_base_unverified")
    for r in dismissed:
        if r["submitted"] <= merged_at:
            ev = dismissals.get(r["id"])
            if not ev:
                missing.append(f"undated_dismissed_review_{r['id']}")
            elif ev["at"] > merged_at and ev["state"] == UNKNOWN:
                missing.append(f"dismissed_review_state_unknown_{r['id']}")
    missing += [f"unparsed_review_{i['id']}" for i in evidence.get("invalid") or []]
    missing += [
        f"unverified_publisher_comment_{item.get('id', 'unknown')}"
        for item in evidence.get("invalid") or []
        if item.get("reason") in (
            "edited_publisher_comment", "comment_edit_status_unavailable"
        )
    ]

    exemptions = [e for e in (_exemption(merge_view["provenance"], PROVENANCE_CONTEXT),) if e]
    if evidence.get("authorType") == "Bot" and not exemptions:
        exemptions.append(dict(context="author", reason="bot"))
    return dict(merged=True, mergedAt=merged_at, finalHead=head, mergeCommit=evidence.get("mergeCommit"),
                atMerge=merge_view, latest=latest, postMerge=post, exemptions=exemptions,
                missing=missing, absentGates=absent_gates,
                changedSinceMerge=[k for k in ("labels", "gate", "provenance", "approvedOnFinal")
                                   if merge_view[k] != latest[k]])


def _merge_base_sha(repo, merge_commit, head, pr_commits=None, pr_base_sha=None):
    """Verify historical merge-time base SHA from the merge commit without guessing on multi-commit rebases."""
    if not merge_commit:
        return None
    try:
        commit = json.loads(subprocess.check_output(["gh", "api", f"repos/{repo}/commits/{merge_commit}"]))
    except (subprocess.CalledProcessError, ValueError):
        return None
    parents = commit.get("parents")
    if not isinstance(parents, list) or not parents or not isinstance(parents[0], dict):
        return None
    parent0 = parents[0].get("sha")
    if not isinstance(parent0, str) or not parent0:
        return None
    if len(parents) >= 2 and isinstance(parents[1], dict) and parents[1].get("sha") == head:
        return parent0
    if len(parents) == 1:
        if pr_commits == 1:
            return parent0
        if isinstance(pr_commits, int) and pr_commits > 1 and pr_base_sha and parent0 == pr_base_sha:
            return parent0
    return None


def at_merge(repo, number, review_bot=None):
    evidence = collect(repo, number, review_bot)
    if evidence.get("merged"):
        evidence["mergeBaseSha"] = _merge_base_sha(
            repo,
            evidence.get("mergeCommit"),
            evidence["head"],
            pr_commits=evidence.get("commits"),
            pr_base_sha=evidence.get("baseSha"),
        )
    url = f"repos/{repo}"
    statuses = pages(f"{url}/commits/{evidence['head']}/statuses?per_page=100")
    events = pages(f"{url}/issues/{number}/events?per_page=100")
    return dict(evidence, reconstruction=reconstruct(evidence, statuses, events))


def _review_config_output(args):
    return subprocess.check_output(["gh", *args], text=True, timeout=30, stderr=subprocess.PIPE)


def _review_config_failure(error, source):
    detail = getattr(error, "stderr", None) or ""
    if isinstance(detail, bytes):
        detail = detail.decode("utf-8", errors="replace")
    detail = detail.lower()
    permission_gap = re.search(r"\bhttp (401|403)\b", detail) and any(
        phrase in detail for phrase in ("resource not accessible", "requires admin", "insufficient permission")
    )
    reason = "central_config_permission_unavailable" if permission_gap else "central_config_unavailable"
    return dict(status="unverified", login=None, source=source, reason=reason)


def _resolve_central_bot_from_runs(client_id):
    """Read REVIEW_BOT_LOGIN from a successful main-branch central-pr-review run bound to `client_id`."""
    try:
        runs = json.loads(_review_config_output([
            "api",
            "repos/mv2sa/.github/actions/workflows/central-pr-review.yml/runs?branch=main&status=completed&per_page=5",
        ]))
        for run in runs.get("workflow_runs") or []:
            if run.get("conclusion") != "success":
                continue
            jobs = json.loads(_review_config_output([
                "api", f"repos/mv2sa/.github/actions/runs/{run['id']}/jobs",
            ]))
            discover = next((j for j in jobs.get("jobs") or []
                             if j.get("name") == "Discover PRs needing custom review"), None)
            if not discover:
                continue
            log = _review_config_output(["run", "view", str(run["id"]), "--repo", "mv2sa/.github",
                                         "--job", str(discover["id"]), "--log"])
            cid = re.search(r"Mint read-only GitHub App token[^\n]*?\bclient-id:\s*(\S+)", log)
            if not cid or cid[1] != client_id:
                continue
            m = re.search(r"Scan installed repositories[^\n]*?\bREVIEW_BOT_LOGIN:\s*([a-zA-Z0-9_.-]+\[bot\])(?:\s|$)", log)
            if m:
                resolved = _configured_review_bot(
                    m[1], f"central_workflow_run:{run['id']}"
                )
                if resolved["status"] == "configured":
                    return resolved
    except (subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        return _review_config_failure(error, "central_workflow_run")
    return None


def resolve_review_bot(repo, review_bot=None):
    """Resolve the central review bot login from trusted configuration, never from PR comments."""
    if review_bot:
        return _configured_review_bot(review_bot, "cli")
    # 1. Check trusted default-branch workflows in the target repo for a literal review-bot-login.
    try:
        wf_list = json.loads(_review_config_output(["api", f"repos/{repo}/contents/.github/workflows"]))
        if isinstance(wf_list, list):
            for entry in wf_list:
                name = entry.get("name") or ""
                if not name.endswith((".yml", ".yaml")):
                    continue
                blob = json.loads(_review_config_output(["api", f"repos/{repo}/contents/.github/workflows/{name}"]))
                raw = base64.b64decode(blob.get("content") or "").decode("utf-8", errors="replace")
                if "pr-intake.yml" not in raw:
                    continue
                m = re.search(r"^\s*review-bot-login:\s*['\"]?([a-zA-Z0-9_.-]+\[bot\])['\"]?\s*$", raw, re.M)
                if m:
                    return _configured_review_bot(m[1], f"repo_workflow:{name}")
    except (subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    # 2. Check trusted account-level variables in mv2sa/.github.
    try:
        data = json.loads(_review_config_output(["api", "repos/mv2sa/.github/actions/variables"]))
        vars_map = {v["name"]: (v.get("value") or "").strip() for v in data.get("variables") or [] if "name" in v}
    except (subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        return _review_config_failure(error, "central_variable")
    if vars_map.get("CENTRAL_REVIEW_BOT_LOGIN"):
        return _configured_review_bot(
            vars_map["CENTRAL_REVIEW_BOT_LOGIN"], "central_variable"
        )
    if vars_map.get("CENTRAL_REVIEW_APP_CLIENT_ID"):
        resolved = _resolve_central_bot_from_runs(vars_map["CENTRAL_REVIEW_APP_CLIENT_ID"])
        if resolved:
            return resolved
        return dict(status="unverified", login=None, source="central_variable",
                    reason="central_app_client_id_without_verified_login")
    return dict(status="inactive", login=None, source="central_variable")


def _client(row):
    return row["actor"]


def report(entries, central_reviewer=None):
    """Completeness over (evidence, reconstruction) pairs.

    Unavailable telemetry (unknown model or effort, legacy/malformed/conflicting provenance) is
    counted apart from failed execution (failed attempts, Copilot stubs); skipped attempts are
    neither. Native reviewers expose no model identity by design (`identityNotExposed`) and do not
    make a report incomplete. Known evidence gaps (unparsed markers, undated dismissals, unverified
    bases, missing statuses for configured gates, unverified central reviewer identity) always mark
    the report incomplete.
    """
    clients = {}
    pairs = dict(matched=[], nativeOnly=[], customOnly=[], unverified=[])
    uncovered, unverified, digests, invalid_rows, recon_gaps = [], [], [], [], []

    def bucket(name):
        return clients.setdefault(name, dict(rows=0, modelKnown=0, effortKnown=0, provenanceMissing=0,
                                             telemetryUnavailable=0, identityNotExposed=0, failedExecution=0,
                                             skippedAttempts=0, failureCategories={}))

    for evidence, rec in entries:
        number, head = evidence["number"], evidence["head"]
        key = f"{evidence['repo']}#{number}@{head[:7]}"
        for row in evidence["evidence"]:
            c = bucket(_client(row))
            c["rows"] += 1
            path = row.get("route")
            if not path:
                c["identityNotExposed"] += 1
                continue
            present = path["status"] == "present"
            succeeded = path["succeeded"] if present else None
            model_ok = bool(succeeded and succeeded["provider"] != UNKNOWN and succeeded["model"] != UNKNOWN)
            effort_ok = bool(succeeded and succeeded["effort"] != UNKNOWN)
            c["modelKnown"] += model_ok
            c["effortKnown"] += effort_ok
            c["provenanceMissing"] += not present
            c["telemetryUnavailable"] += (not present) or (not model_ok) or (not effort_ok)
            if present:
                for attempt in path["attempts"]:
                    if attempt["outcome"] == "skipped":
                        c["skippedAttempts"] += 1
                    elif attempt["outcome"] == "failed":
                        raw_cat = attempt["failure_category"]
                        cat = raw_cat if isinstance(raw_cat, str) and raw_cat else UNKNOWN
                        c["failedExecution"] += 1
                        c["failureCategories"][cat] = c["failureCategories"].get(cat, 0) + 1
        for failure in evidence.get("failures") or []:
            c = bucket(failure["actor"])
            c["failedExecution"] += 1
            c["failureCategories"][failure["kind"]] = c["failureCategories"].get(failure["kind"], 0) + 1
        for bad in evidence.get("invalid") or []:
            invalid_rows.append(dict(pr=key, id=bad["id"], reason=bad["reason"]))

        view = (rec.get("atMerge") if rec.get("merged") else None) or rec["latest"]
        final = view.get("finalRevision") or []
        for gap in rec.get("missing") or []:
            if gap in ("review_gate_status_at_merge", "provenance_status_at_merge", "provenance_witness_unfinalized") or gap.startswith(
                ("undated_dismissed_review_", "dismissed_review_state_unknown_", "merge_base_unverified")
            ):
                recon_gaps.append(dict(pr=key, gap=gap))

        verified_native = [
            r for r in final
            if r["actor"] != "custom" and r.get("current") is True and str(r.get("state") or "").upper() != "UNKNOWN"
        ]
        verified_custom = [
            r for r in final
            if r["actor"] == "custom" and r.get("current") is True and not _is_incomplete_row(r)
            and not r.get("advisory") and not r.get("benchmark")
            and r.get("kind") != "trust-boundary"
            and _positive_decision_route_valid(r)
        ]
        unverified_custom = [
            r for r in final
            if r["actor"] == "custom"
            and (
                r.get("current") is None
                or (r.get("current") is True and not _positive_decision_route_valid(r))
            )
            and not _is_incomplete_row(r)
            and not r.get("advisory") and not r.get("benchmark")
            and r.get("kind") != "trust-boundary"
            and not _custom_route_disputed(r)
        ]

        if verified_native and verified_custom:
            pairs["matched"].append(key)
        elif unverified_custom:
            pairs["unverified"].append(key)
        elif verified_native:
            pairs["nativeOnly"].append(key)
        elif verified_custom:
            pairs["customOnly"].append(key)

        if unverified_custom:
            unverified.append(key)
        if not (verified_native or verified_custom):
            uncovered.append(key)

        status_digest = (view.get("provenance") or {}).get("digest")
        body = evidence["body"]
        if status_digest and body["digest"] != status_digest:
            digests.append(dict(pr=key, kind="body_digest_mismatch" if body["digest"] else f"body_block_{body['status']}",
                                statusDigest=status_digest, bodyDigest=body["digest"]))

    gaps = sorted(k for k, c in clients.items() if c["telemetryUnavailable"] or c["provenanceMissing"])
    unknowns = sum(c["telemetryUnavailable"] for c in clients.values())
    central_unverified = bool(central_reviewer and central_reviewer.get("status") == "unverified")
    out = dict(
        prs=len(entries),
        pairs=pairs,
        finalCoverage=dict(covered=len(entries) - len(uncovered), uncovered=uncovered, baseUnverified=unverified),
        clients=clients,
        digestDiscrepancies=digests,
        invalidEvidence=invalid_rows,
        reconstructionGaps=recon_gaps,
        unknowns=unknowns,
        clientsWithMissingData=gaps,
        incomplete=bool(uncovered or unverified or digests or unknowns or invalid_rows or recon_gaps or central_unverified),
    )
    if central_reviewer is not None:
        out["centralReviewer"] = central_reviewer
    return out


def merged_numbers(repo, limit):
    listing = pages(f"repos/{repo}/pulls?state=closed&per_page=100")
    merged = sorted((p for p in listing if p.get("merged_at")), key=lambda p: (p["merged_at"], p["number"]), reverse=True)
    return [p["number"] for p in merged[:limit]]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo")
    parser.add_argument("number", type=int, nargs="?")
    parser.add_argument("--review-bot", default=None, help="Optional central GitHub App bot login (e.g. mv2sa-pr-reviewer[bot])")
    parser.add_argument("--at-merge", action="store_true", help="Reconstruct status at merge separately from the latest status")
    parser.add_argument("--report", action="store_true", help="Completeness report over recently merged PRs (no PR number)")
    parser.add_argument("--limit", type=int, default=30, help="Merged PRs to include in --report")
    args = parser.parse_args()
    if not re.fullmatch(r"mv2sa/[a-zA-Z0-9_.-]+", args.repo) or args.repo.endswith(("/.", "/..")):
        parser.error("Expected mv2sa/repository")
    if args.report == (args.number is not None) or (args.number is not None and args.number < 1) or args.limit < 1:
        parser.error("Provide a positive PR number, or --report without one, and a positive --limit")
    if args.report:
        central = resolve_review_bot(args.repo, args.review_bot)
        entries = []
        for number in merged_numbers(args.repo, args.limit):
            result = at_merge(args.repo, number, central["login"])
            entries.append((result, result["reconstruction"]))
        print(json.dumps(report(entries, central_reviewer=central), indent=2))
    else:
        central = resolve_review_bot(args.repo, args.review_bot)
        result = (at_merge if args.at_merge else collect)(
            args.repo, args.number, central.get("login")
        )
        result["centralReviewer"] = central
        if central.get("status") != "configured":
            result["evidenceGaps"] = [
                "central_reviewer_identity_unverified"
                if central.get("status") == "unverified"
                else "central_reviewer_not_configured"
            ]
            result["incomplete"] = True
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
