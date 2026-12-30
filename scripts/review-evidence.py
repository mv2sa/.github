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
STATE_LABEL = re.compile(r"^(review|human):")
UNABLE = re.compile(r"^Copilot was unable to review this pull request\b", re.I)
INLINE_WRAPPER = re.compile(
    r"^Spell Decomposer attached \d+ inline blocker annotation\(s\) for HEAD `[0-9a-f]{7,40}`\.?$"
)
DECISION_STATES = {"approved", "changes_requested", "needs-changes"}
BLOCKING_STATES = {"changes_requested", "needs-changes"}


def approved(row):
    return str(row["state"]).lower() == "approved"


def approved_on(final):
    """Approved only when each actor's latest verified decision is non-blocking and one approved."""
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
        for list_key in ("configured", "attempts"):
            val = prov.get(list_key)
            if val is not None and (not isinstance(val, list) or any(not isinstance(x, dict) for x in val)):
                status = "malformed"
                break
        if status == "present" and prov.get("succeeded") is not None and not isinstance(prov.get("succeeded"), dict):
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

    return dict(
        status=status,
        source="provenance" if (status == "present" and succeeded) else None,
        declaredModel=declared,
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


def _is_hosted_inline_wrapper(review, trusted_bots):
    login = (review.get("user") or {}).get("login")
    return (
        login in trusted_bots
        and review.get("state") == "COMMENTED"
        and bool(INLINE_WRAPPER.match((review.get("body") or "").strip()))
    )


def collect(repo, number, review_bot=None):
    url = f"repos/{repo}"
    pr = json.loads(subprocess.check_output(["gh", "api", f"{url}/pulls/{number}"]))
    trusted_bots = {"github-actions[bot]"} | ({review_bot} if review_bot else set())
    rows, dismissed, failures, invalid, wrappers = [], [], [], [], []
    for review in pages(f"{url}/pulls/{number}/reviews?per_page=100"):
        user = review.get("user") or {}
        if user.get("type") != "Bot" or review["state"] == "PENDING":
            continue
        if review["state"] == "DISMISSED":
            if _is_hosted_inline_wrapper(review, trusted_bots):
                continue
            dismissed.append(dict(source="review", actor=user["login"], head=review["commit_id"], id=review["id"],
                                  submitted=review["submitted_at"], state="DISMISSED"))
            continue
        if (
            user.get("login") == "copilot-pull-request-reviewer[bot]"
            and review["state"] == "COMMENTED"
            and UNABLE.match((review.get("body") or "").strip())
        ):
            failures.append(dict(actor=user["login"], head=review["commit_id"], id=review["id"],
                                 submitted=review["submitted_at"], kind="unable_to_review"))
            continue
        if _is_hosted_inline_wrapper(review, trusted_bots):
            wrappers.append(dict(actor=user["login"], head=review["commit_id"], id=review["id"],
                                 submitted=review["submitted_at"]))
            continue
        rows.append(dict(source="review", actor=user["login"], head=review["commit_id"], id=review["id"],
                         submitted=review["submitted_at"], state=review["state"]))
    for comment in pages(f"{url}/issues/{number}/comments?per_page=100"):
        if (comment.get("user") or {}).get("login") not in trusted_bots:
            continue
        body = (comment.get("body") or "").replace("\r\n", "\n")
        match = re.search(r'<!-- pr-review-(meta|advisory) (\{[^\n]*\}) -->\s*$', body)
        if not match or not body.startswith("<h3>Code Review Summary</h3>"):
            continue
        try:
            meta = json.loads(match[2])
            head, verdict = meta["head"], meta["verdict"]
        except (json.JSONDecodeError, KeyError, TypeError):
            invalid.append(dict(id=comment["id"], reason="malformed_review_meta"))
            continue
        prov_match = re.search(
            r'\n<!-- pr-review-provenance:v1 (\{[^\n]*\}) -->\n<!-- pr-review-(?:meta|advisory) \{[^\n]*\} -->\s*$',
            body,
        )
        prov = None
        if prov_match:
            try:
                prov = json.loads(prov_match[1])
            except json.JSONDecodeError:
                prov = ""
        path = route(prov, meta)
        bound = prov if path["status"] == "present" else {}
        trigger = bound.get("trigger")
        schema = meta.get("schemaVersion")
        row = dict(source="comment", actor="custom", head=head, id=comment["id"],
                   advisory=match[1] == "advisory", base=meta.get("base"), baseSha=meta.get("baseSha"),
                   submitted=comment["created_at"], model=meta.get("succeededModel"),
                   state=verdict, round=meta.get("round"), mode=meta.get("mode"),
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
                labels=[l["name"] for l in pr["labels"] if l["name"].startswith("reviewer:")],
                state=pr.get("state"), merged=bool(pr.get("merged_at")), mergedAt=pr.get("merged_at"),
                mergeCommit=pr.get("merge_commit_sha"), authorType=(pr.get("user") or {}).get("type"),
                body=body_provenance(pr.get("body")), revisions=revisions(rows, pr["head"]["sha"]),
                dismissedReviews=dismissed, hostedWrappers=wrappers,
                failures=failures, invalid=invalid, evidence=rows)


def _is_trusted_status(status):
    return (status.get("creator") or {}).get("login") == STATUS_PUBLISHER


def _gate_prefix_ok(description, number, base_ref):
    text = description or ""
    if base_ref:
        return text.startswith(f"#{number}@{base_ref} | ")
    return bool(re.match(rf"^#{number}@[^|\s]+ \| ", text))


def _prov_prefix_ok(description, number, base_ref):
    text = description or ""
    if text.startswith(f"#{number} | "):
        return True
    if base_ref:
        if text.startswith(f"#{number}@{base_ref} | "):
            return True
        # formatProvenanceStatusDescription truncates long base names with an ellipsis
        m = re.match(rf"^#{number}@([^|]+) \| ", text)
        if m and m[1].endswith("…") and base_ref.startswith(m[1][:-1]):
            return True
        return False
    return bool(re.match(rf"^#{number}@[^|]+ \| ", text))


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
    trusted = [
        s for s in statuses
        if s.get("context") == PROVENANCE_CONTEXT
        and _is_trusted_status(s)
        and (until is None or s["created_at"] <= until)
    ]
    if not trusted:
        return None
    effective = _latest(trusted, lambda s: (s["created_at"], s.get("id") or 0))
    witness_items = [s for s in trusted if _prov_prefix_ok(s.get("description"), number, base_ref)]
    witness = _latest(witness_items, lambda s: (s["created_at"], s.get("id") or 0))
    eff_view = _status_view(effective)
    wit_view = _status_view(witness)
    # Only expose this PR's witness digest as active if the effective SHA status is success
    # (including when a peer PR holds a pending witness while the primary PR finalized success).
    digest = wit_view["digest"] if (wit_view and eff_view["state"] == "success") else None
    return dict(
        state=eff_view["state"],
        description=eff_view["description"],
        at=eff_view["at"],
        digest=digest,
        witness=wit_view,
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
    if re.search(r"\bExempt\b|\boptional \(external\)", text):
        return dict(context=label, reason="bot" if "Exempt: automated bot" in text else "external")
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


def _historical_current(row, head, base_ref, base_sha, base_changes, until):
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
    if row.get("base") and row.get("baseSha") and base_ref and base_sha:
        return row["base"] == base_ref and row["baseSha"] == base_sha
    return None


def reconstruct(evidence, statuses, label_events):
    """Rebuild the state as of merge, separately from the latest state, for the final head."""
    number, head, merged_at = evidence["number"], evidence["head"], evidence.get("mergedAt")
    base_ref, base_sha = evidence.get("baseRef"), evidence.get("baseSha")
    rows = evidence["evidence"]
    dismissed = evidence.get("dismissedReviews") or []
    dismissals = _dismissal_map(label_events)
    base_changes = sorted(e["created_at"] for e in label_events if e.get("event") == "base_ref_changed")
    post_merge_base_changed = bool(merged_at and any(at > merged_at for at in base_changes))
    merge_base_ref = None if post_merge_base_changed else base_ref

    def active_rows(until):
        out = []
        for r in rows:
            if until is not None and r["submitted"] > until:
                continue
            cur = _historical_current(r, head, base_ref, base_sha, base_changes, until) if until is not None else r["current"]
            out.append(dict(r, current=cur))
        if until is not None:
            for r in dismissed:
                if r["submitted"] > until:
                    continue
                ev = dismissals.get(r["id"])
                if ev and ev["at"] > until:
                    out.append(dict(r, state=ev["state"], current=(r["head"] == head)))
        return sorted(out, key=lambda r: (r["submitted"], r["id"]))

    def view(until, effective_base_ref):
        gate = _gate_status_at(statuses, number, effective_base_ref, until)
        prov = _prov_status_at(statuses, number, effective_base_ref, until)
        scoped = active_rows(until)
        final = [r for r in scoped if r["head"] == head]
        return dict(
            labels=_labels_at(label_events, until), gate=gate, provenance=prov,
            finalRevision=[dict(_ref(r), actor=r["actor"], state=r["state"], current=r["current"],
                                advisory=bool(r.get("advisory"))) for r in final],
            approvedOnFinal=approved_on(final),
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
        and _gate_prefix_ok(s.get("description"), number, base_ref)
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
    if not merge_view["finalRevision"]:
        missing.append("no_review_on_final_revision")
    if post_merge_base_changed:
        missing.append("merge_base_unverified")
    if any(r["current"] is None for r in merge_view["finalRevision"]):
        missing.append("custom_review_base_unverified")
    for r in dismissed:
        if r["submitted"] <= merged_at:
            ev = dismissals.get(r["id"])
            if not ev:
                missing.append(f"undated_dismissed_review_{r['id']}")
            elif ev["at"] > merged_at and ev["state"] == UNKNOWN:
                missing.append(f"dismissed_review_state_unknown_{r['id']}")
    missing += [f"unparsed_review_{i['id']}" for i in evidence.get("invalid") or []]

    exemptions = [e for e in (_exemption(merge_view["provenance"], PROVENANCE_CONTEXT),) if e]
    if evidence.get("authorType") == "Bot" and not exemptions:
        exemptions.append(dict(context="author", reason="bot"))
    return dict(merged=True, mergedAt=merged_at, finalHead=head, mergeCommit=evidence.get("mergeCommit"),
                atMerge=merge_view, latest=latest, postMerge=post, exemptions=exemptions,
                missing=missing, absentGates=absent_gates,
                changedSinceMerge=[k for k in ("labels", "gate", "provenance", "approvedOnFinal")
                                   if merge_view[k] != latest[k]])


def at_merge(repo, number, review_bot=None):
    evidence = collect(repo, number, review_bot)
    url = f"repos/{repo}"
    statuses = pages(f"{url}/commits/{evidence['head']}/statuses?per_page=100")
    events = pages(f"{url}/issues/{number}/events?per_page=100")
    return dict(evidence, reconstruction=reconstruct(evidence, statuses, events))


def resolve_review_bot(repo, review_bot=None):
    """Resolve the central review bot login from trusted configuration, never from PR comments."""
    if review_bot:
        return dict(status="configured", login=review_bot, source="cli")
    # 1. Check trusted default-branch workflows in the target repo for a literal review-bot-login.
    try:
        wf_list = json.loads(subprocess.check_output(["gh", "api", f"repos/{repo}/contents/.github/workflows"]))
        if isinstance(wf_list, list):
            for entry in wf_list:
                name = entry.get("name") or ""
                if not name.endswith((".yml", ".yaml")):
                    continue
                blob = json.loads(subprocess.check_output(["gh", "api", f"repos/{repo}/contents/.github/workflows/{name}"]))
                raw = base64.b64decode(blob.get("content") or "").decode("utf-8", errors="replace")
                if "pr-intake.yml" not in raw:
                    continue
                m = re.search(r"^\s*review-bot-login:\s*['\"]?([a-zA-Z0-9_.-]+\[bot\])['\"]?\s*$", raw, re.M)
                if m:
                    return dict(status="configured", login=m[1], source=f"repo_workflow:{name}")
    except (subprocess.CalledProcessError, ValueError, KeyError):
        pass
    # 2. Check trusted account-level variables in mv2sa/.github.
    try:
        data = json.loads(subprocess.check_output(["gh", "api", "repos/mv2sa/.github/actions/variables"]))
        vars_map = {v["name"]: (v.get("value") or "").strip() for v in data.get("variables") or [] if "name" in v}
    except (subprocess.CalledProcessError, ValueError, KeyError):
        return dict(status="unverified", login=None, source="central_variable", reason="central_config_unavailable")
    if vars_map.get("CENTRAL_REVIEW_BOT_LOGIN"):
        return dict(status="configured", login=vars_map["CENTRAL_REVIEW_BOT_LOGIN"], source="central_variable")
    if vars_map.get("CENTRAL_REVIEW_APP_CLIENT_ID"):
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
    bases, unverified central reviewer identity) always mark the report incomplete.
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
                        cat = attempt["failure_category"] or UNKNOWN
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
            if gap.startswith(("undated_dismissed_review_", "dismissed_review_state_unknown_", "merge_base_unverified")):
                recon_gaps.append(dict(pr=key, gap=gap))

        verified_native = [r for r in final if r["actor"] != "custom" and r.get("current") is True]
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
