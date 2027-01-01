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
DECISION_STATES = {"approved", "changes_requested", "needs-changes"}
BLOCKING_STATES = {"changes_requested", "needs-changes"}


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
    return str(row["state"]).lower() == "approved"


def approved_on(final, unresolved_dismissals=False):
    """Approved only when each actor's latest verified decision is non-blocking, one approved,
    and no unresolved final-head dismissal could have been a blocker."""
    if unresolved_dismissals:
        return False
    latest = {}
    for row in sorted(
        (
            r for r in final
            if not r.get("advisory")
            and r.get("current") is True
            and str(r["state"]).lower() in DECISION_STATES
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

    configured, attempts, succeeded = [], [], None
    if status == "present":
        configured = [_model(m) for m in (prov.get("configured") or [])]
        attempts = [_attempt(a, i) for i, a in enumerate(prov.get("attempts") or [])]
        succeeded = _model(prov.get("succeeded"))
        if succeeded and declared and succeeded["provider"] != UNKNOWN and succeeded["model"] != UNKNOWN:
            if declared != f"{succeeded['provider']}/{succeeded['model']}":
                conflicts.append("succeeded_model_differs_from_meta")
        for prov_key, meta_key in (("round", "round"), ("mode", "mode"), ("verdict", "verdict")):
            if prov.get(prov_key) is not None and meta.get(meta_key) is not None and prov[prov_key] != meta[meta_key]:
                conflicts.append(f"{prov_key}_differs_from_meta")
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
    optional_text = ("base", "baseSha", "succeededModel", "kind")
    optional_fields_valid = all(
        meta.get(key) is None
        or isinstance(meta.get(key), str) and bool(meta.get(key))
        for key in optional_text
    )
    schema_version = meta.get("schemaVersion")
    round_number = meta.get("round")
    mode = meta.get("mode")
    benchmark = meta.get("benchmark")
    reviewed_paths = meta.get("reviewedPaths")
    return (
        isinstance(meta.get("head"), str) and bool(meta["head"])
        and meta.get("verdict") in ("approved", "needs-changes")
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


def _comment_edit_statuses(repo, number):
    """Return authoritative GraphQL edit timestamps keyed by REST comment database ID."""
    owner, name = repo.split("/", 1)
    query = """
      query($owner: String!, $name: String!, $number: Int!, $endCursor: String) {
        repository(owner: $owner, name: $name) {
          pullRequest(number: $number) {
            comments(first: 100, after: $endCursor) {
              nodes { databaseId lastEditedAt }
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
            database_id = node.get("databaseId")
            edited_at = node.get("lastEditedAt")
            if (
                not isinstance(database_id, int)
                or isinstance(database_id, bool)
                or database_id < 1
                or edited_at is not None and not isinstance(edited_at, str)
            ):
                raise ValueError("GitHub comment edit identity is malformed")
            key = str(database_id)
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
    report_revision_tuples = set()
    for review in pages(f"{url}/pulls/{number}/reviews?per_page=100"):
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
    comments = pages(f"{url}/issues/{number}/comments?per_page=100")
    try:
        comment_edit_statuses = _comment_edit_statuses(repo, number)
    except (subprocess.CalledProcessError, ValueError, TypeError):
        comment_edit_statuses = None
    for comment in comments:
        publisher = (comment.get("user") or {}).get("login")
        if not isinstance(publisher, str) or publisher.lower() not in trusted_bots:
            continue
        comment_key = str(comment.get("id")) if comment.get("id") is not None else None
        if not _comment_is_unedited(
            dict(
                comment,
                _commentEditStatusKnown=(
                    comment_edit_statuses is not None and comment_key in comment_edit_statuses
                ),
                _commentLastEditedAt=(
                    comment_edit_statuses.get(comment_key)
                    if comment_edit_statuses is not None and comment_key in comment_edit_statuses
                    else None
                ),
            )
        ):
            invalid.append(dict(
                id=comment.get("id"),
                submitted=comment.get("created_at"),
                editedAt=(
                    comment_edit_statuses.get(comment_key)
                    if comment_edit_statuses is not None and comment_key in comment_edit_statuses
                    else None
                ),
                reason=(
                    "comment_edit_status_unavailable"
                    if comment_edit_statuses is None or comment_key not in comment_edit_statuses
                    else "edited_publisher_comment"
                ),
            ))
            continue
        body = (comment.get("body") or "").replace("\r\n", "\n")
        match = re.search(r'<!-- pr-review-(meta|advisory) (\{[^\n]*\}) -->\s*$', body)
        if not match or not body.startswith("<h3>Code Review Summary</h3>"):
            continue
        try:
            meta = json.loads(match[2])
        except (json.JSONDecodeError, RecursionError):
            invalid.append(dict(
                id=comment["id"], submitted=comment.get("created_at"),
                reason="malformed_review_meta",
            ))
            continue
        if not isinstance(meta, dict):
            invalid.append(dict(
                id=comment["id"], submitted=comment.get("created_at"),
                reason="malformed_review_meta",
            ))
            continue
        provenance_marker_count = len(re.findall(
            r"<!--\s*pr-review-provenance:v1\b", body
        ))
        prov_match = re.search(
            r'\n<!-- pr-review-provenance:v1 (\{[^\n]*\}) -->\n<!-- pr-review-(?:meta|advisory) \{[^\n]*\} -->\s*$',
            body,
        )
        prov = None
        if provenance_marker_count:
            if provenance_marker_count != 1 or not prov_match:
                prov = ""
            else:
                try:
                    prov = json.loads(prov_match[1])
                except (json.JSONDecodeError, RecursionError):
                    prov = ""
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
                id=comment["id"], submitted=comment.get("created_at"),
                reason="malformed_review_meta",
            ))
            continue
        head, verdict = meta["head"], meta["verdict"]
        bound = prov if path["status"] == "present" else {}
        trigger = bound.get("trigger")
        schema = meta.get("schemaVersion")
        row = dict(source="comment", actor="custom", head=head, id=comment["id"],
                    advisory=match[1] == "advisory", base=meta.get("base"), baseSha=meta.get("baseSha"),
                    submitted=comment["created_at"], model=meta.get("succeededModel"),
                    state=verdict, round=meta.get("round"), mode=meta.get("mode"),
                    reviewedPaths=meta.get("reviewedPaths"),
                    kind=meta.get("kind"),
                    benchmark=True if meta.get("benchmark") or trigger == "benchmark"
                   else False if isinstance(schema, int) and schema >= 2 else None,
                   provenance=path["status"], route=path)
        if bound.get("handled_comment_id"):
            row["handledCommentId"] = bound["handled_comment_id"]
        if trigger:
            row["trigger"] = trigger
        rows.append(row)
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
                failures=failures, invalid=invalid, evidence=rows)


def _is_trusted_status(status):
    return (status.get("creator") or {}).get("login") == STATUS_PUBLISHER


def _gate_prefix_ok(description, number, base_ref):
    if not base_ref:
        return False
    return (description or "").startswith(f"#{number}@{base_ref} | ")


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

    def active_rows(until):
        out, unresolved_final = [], False
        for invalid in evidence.get("invalid") or []:
            submitted = invalid.get("submitted")
            if until is None or not isinstance(submitted, str) or submitted <= until:
                unresolved_final = True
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
        invalid_publisher_comments = [
            dict(id=item.get("id"), reason=item.get("reason"), submitted=item.get("submitted"))
            for item in evidence.get("invalid") or []
            and (
                until is None
                or not isinstance(item.get("submitted"), str)
                or item["submitted"] <= until
            )
        ]
        return dict(
            labels=_labels_at(label_events, until), gate=gate, provenance=prov,
            finalRevision=[dict(_ref(r), actor=r["actor"], state=r["state"], current=r["current"],
                                advisory=bool(r.get("advisory"))) for r in final],
            approvedOnFinal=approved_on(final, unresolved_dismissals=unresolved_final),
            invalidPublisherComments=invalid_publisher_comments,
            priorRevisions=[dict(head=h, reviews=[dict(_ref(r), actor=r["actor"], state=r["state"])
                                                  for r in scoped if r["head"] == h])
                            for h in dict.fromkeys(r["head"] for r in scoped if r["head"] != head)],
            staleApprovals=[_ref(r) for r in scoped
                            if approved(r) and (r["head"] != head or r["current"] is False)])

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
    if not merge_view["finalRevision"]:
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
        verified_custom = [r for r in final if r["actor"] == "custom" and r.get("current") is True]
        unverified_custom = [r for r in final if r["actor"] == "custom" and r.get("current") is None]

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
        print(json.dumps((at_merge if args.at_merge else collect)(args.repo, args.number, args.review_bot), indent=2))


if __name__ == "__main__":
    main()
