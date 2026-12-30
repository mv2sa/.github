"""Emit revision-bound review evidence, without PR text or crediting check conclusions.

Modes: `REPO NUMBER` collects evidence; `--at-merge` also reconstructs the state at merge
separately from the latest state; `--report` builds a completeness report over recently merged
PRs. Unknown metadata stays `"unknown"`; nothing is inferred from defaults or warnings.
"""
import argparse
import json
import re
import subprocess

UNKNOWN = "unknown"
GATE_CONTEXT = "mv2sa/review-gate"
PROVENANCE_CONTEXT = "mv2sa/pr-provenance"
STATE_LABEL = re.compile(r"^(review|human):")
UNABLE = re.compile(r"^Copilot was unable to review this pull request\b", re.I)


def approved(row):
    return str(row["state"]).lower() == "approved"


def approved_on(final):
    """Approved only if each counting actor's latest review is not blocking and one is an approval."""
    latest = {}
    for row in sorted((r for r in final if not r.get("advisory") and r["current"] is not False),
                      key=lambda r: (r["submitted"], r["id"])):
        latest[row["actor"]] = row
    states = [str(r["state"]).lower() for r in latest.values()]
    return "approved" in states and not {"needs-changes", "changes_requested"} & set(states)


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
    value = value if isinstance(value, dict) else {}
    out = {"index": index, **(_model(value) or {})}
    out["outcome"] = _text(value.get("outcome"))
    for key in ("failure_category", "http_status", "exit_code"):
        out[key] = value.get(key)
    return out


def route(prov, meta):
    """Normalize the provider route; absent or conflicting evidence is never inferred."""
    status = "present"
    if prov is None:
        status = "absent"
    elif not isinstance(prov, dict):
        status = "malformed"
    elif not prov.get("head_sha"):
        status = "unbound"
    elif prov["head_sha"] != meta.get("head"):
        status = "head_mismatch"
    usable = prov if status == "present" else {}
    listed = lambda key: usable.get(key) if isinstance(usable.get(key), list) else []
    configured = [_model(m) or _model({}) for m in listed("configured") if isinstance(m, dict)]
    attempts = [_attempt(a, i) for i, a in enumerate(listed("attempts"))]
    succeeded = _model(usable.get("succeeded"))
    source = "provenance" if succeeded else None
    declared = meta.get("succeededModel")
    if not succeeded and isinstance(declared, str) and "/" in declared:
        provider, _, model = declared.partition("/")
        succeeded, source = _model({"provider": provider, "model": model}), "meta"
    conflicts = []
    if status == "present" and succeeded and isinstance(declared, str) and declared != f"{succeeded['provider']}/{succeeded['model']}":
        conflicts.append("succeeded_model_differs_from_meta")
    first_ok = next((a["index"] for a in attempts if a["outcome"] == "succeeded"), None)
    before = attempts if first_ok is None else attempts[:first_ok]
    return dict(status=status, source=source, configured=configured, attempts=attempts, succeeded=succeeded,
                fallback=any(a["outcome"] != "succeeded" for a in before) and first_ok is not None,
                conflicts=conflicts)


def _canon(value):
    if isinstance(value, dict):
        return {k: _canon(value[k]) for k in sorted(value, key=lambda s: s.encode("utf-16-be"))}
    if isinstance(value, list):
        return [_canon(v) for v in value]
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return value


def digest12(payload):
    import hashlib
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


def collect(repo, number, review_bot=None):
    url = f"repos/{repo}"
    pr = json.loads(subprocess.check_output(["gh", "api", f"{url}/pulls/{number}"]))
    trusted_bots = {"github-actions[bot]"} | ({review_bot} if review_bot else set())
    rows, failures, invalid = [], [], []
    for review in pages(f"{url}/pulls/{number}/reviews?per_page=100"):
        user = review.get("user") or {}
        if user.get("type") != "Bot" or review["state"] in ("PENDING", "DISMISSED"):
            continue
        if (
            user.get("login") == "copilot-pull-request-reviewer[bot]"
            and review["state"] == "COMMENTED"
            and UNABLE.match((review.get("body") or "").strip())
        ):
            failures.append(dict(actor=user["login"], head=review["commit_id"], id=review["id"],
                                 submitted=review["submitted_at"], kind="unable_to_review"))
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
    for row in rows:
        row["current"] = row["head"] == pr["head"]["sha"]
        if row["current"] and row["actor"] == "custom":
            row["current"] = (row["base"] == pr["base"]["ref"] and row["baseSha"] == pr["base"]["sha"]
                              if row["base"] and row["baseSha"] else None)
    return dict(repo=repo, number=number, head=pr["head"]["sha"],
                labels=[l["name"] for l in pr["labels"] if l["name"].startswith("reviewer:")],
                state=pr.get("state"), merged=bool(pr.get("merged_at")), mergedAt=pr.get("merged_at"),
                mergeCommit=pr.get("merge_commit_sha"), authorType=(pr.get("user") or {}).get("type"),
                body=body_provenance(pr.get("body")), revisions=revisions(rows, pr["head"]["sha"]),
                failures=failures, invalid=invalid, evidence=rows)


def _prefix_ok(description, number):
    match = re.match(r"^#(\d+)\b", description or "")
    return not match or int(match[1]) == number


def _latest(items, key):
    return max(items, key=key) if items else None


def _status_view(status):
    if not status:
        return None
    found = re.search(r"sha256:([0-9a-f]{12})", status.get("description") or "")
    return dict(state=status["state"], description=status.get("description"), at=status["created_at"],
                digest=found[1] if found else None)


def _status_at(statuses, context, number, until=None):
    items = [s for s in statuses if s.get("context") == context and _prefix_ok(s.get("description"), number)
             and (until is None or s["created_at"] <= until)]
    return _status_view(_latest(items, lambda s: (s["created_at"], s.get("id") or 0)))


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
    text = (status or {}).get("description") or ""
    if status and status["state"] == "success" and re.search(r"\bExempt\b|\boptional \(external\)", text):
        return dict(context=label, reason="bot" if "Exempt: automated bot" in text else "external")
    return None


def reconstruct(evidence, statuses, label_events):
    """Rebuild the state as of merge, separately from the latest state, for the final head."""
    number, head, merged_at = evidence["number"], evidence["head"], evidence.get("mergedAt")
    rows = evidence["evidence"]
    at_merge_rows = [r for r in rows if merged_at and r["submitted"] <= merged_at]

    def view(until):
        gate = _status_at(statuses, GATE_CONTEXT, number, until)
        prov = _status_at(statuses, PROVENANCE_CONTEXT, number, until)
        scoped = sorted((r for r in rows if until is None or r["submitted"] <= until),
                        key=lambda r: (r["submitted"], r["id"]))
        final = [r for r in scoped if r["head"] == head]
        return dict(
            labels=_labels_at(label_events, until), gate=gate, provenance=prov,
            finalRevision=[dict(_ref(r), actor=r["actor"], state=r["state"], current=r["current"]) for r in final],
            approvedOnFinal=approved_on(final),
            priorRevisions=[dict(head=h, reviews=[dict(_ref(r), actor=r["actor"], state=r["state"])
                                                  for r in scoped if r["head"] == h])
                            for h in dict.fromkeys(r["head"] for r in scoped if r["head"] != head)],
            staleApprovals=[_ref(r) for r in scoped
                            if approved(r) and (r["head"] != head or r["current"] is False)])

    latest = view(None)
    if not merged_at:
        return dict(merged=False, finalHead=head, latest=latest)
    merge_view = view(merged_at)
    post = sorted(
        [dict(kind="status", context=s["context"], state=s["state"], at=s["created_at"])
         for s in statuses if s["created_at"] > merged_at and _prefix_ok(s.get("description"), number)
         and s.get("context") in (GATE_CONTEXT, PROVENANCE_CONTEXT)]
        + [dict(kind="label", label=e["label"]["name"], event=e["event"], at=e["created_at"])
           for e in label_events if e["created_at"] > merged_at and e.get("event") in ("labeled", "unlabeled")
           and STATE_LABEL.match((e.get("label") or {}).get("name") or "")]
        + [dict(kind="review", source=r["source"], id=r["id"], actor=r["actor"], state=r["state"], at=r["submitted"])
           for r in rows if r["submitted"] > merged_at],
        key=lambda e: (e["at"], e["kind"]))
    missing = []
    if not merge_view["gate"]:
        missing.append("review_gate_status_at_merge")
    if not merge_view["provenance"]:
        missing.append("provenance_status_at_merge")
    if not merge_view["finalRevision"]:
        missing.append("no_review_on_final_revision")
    if any(r["current"] is None for r in at_merge_rows if r["head"] == head):
        missing.append("custom_review_base_unverified")
    missing += [f"unparsed_review_{i['id']}" for i in evidence.get("invalid") or []]
    exemptions = [e for e in (_exemption(merge_view["provenance"], PROVENANCE_CONTEXT),) if e]
    if evidence.get("authorType") == "Bot" and not exemptions:
        exemptions.append(dict(context="author", reason="bot"))
    return dict(merged=True, mergedAt=merged_at, finalHead=head, mergeCommit=evidence.get("mergeCommit"),
                atMerge=merge_view, latest=latest, postMerge=post, exemptions=exemptions, missing=missing,
                changedSinceMerge=[k for k in ("labels", "gate", "provenance", "approvedOnFinal")
                                   if merge_view[k] != latest[k]])


def at_merge(repo, number, review_bot=None):
    evidence = collect(repo, number, review_bot)
    url = f"repos/{repo}"
    statuses = pages(f"{url}/commits/{evidence['head']}/statuses?per_page=100")
    events = pages(f"{url}/issues/{number}/events?per_page=100")
    return dict(evidence, reconstruction=reconstruct(evidence, statuses, events))


def _client(row):
    return row["actor"]


def report(entries):
    """Completeness over (evidence, reconstruction) pairs.

    Unavailable telemetry (identity or effort never exposed, legacy or malformed provenance) is
    counted apart from failed execution (failed attempts, Copilot stubs); skipped attempts are
    neither. Native reviewers expose no model identity by design, so that is `identityNotExposed`
    and never makes a report incomplete.
    """
    clients, pairs, uncovered, unverified, digests = {}, dict(matched=[], nativeOnly=[], customOnly=[]), [], [], []

    def bucket(name):
        return clients.setdefault(name, dict(rows=0, modelKnown=0, effortKnown=0, provenanceMissing=0,
                                             telemetryUnavailable=0, identityNotExposed=0, failedExecution=0,
                                             skippedAttempts=0, failureCategories={}))

    for evidence, rec in entries:
        number, head = evidence["number"], evidence["head"]
        merged_at = rec.get("mergedAt") if rec.get("merged") else None
        scoped = [r for r in evidence["evidence"] if not merged_at or r["submitted"] <= merged_at]
        final = [r for r in scoped if r["head"] == head]
        for row in evidence["evidence"]:
            c = bucket(_client(row))
            c["rows"] += 1
            path = row.get("route")
            if not path:
                c["identityNotExposed"] += 1
                continue
            succeeded = path["succeeded"]
            model_ok = bool(succeeded and succeeded["model"] != UNKNOWN)
            effort_ok = bool(succeeded and succeeded["effort"] != UNKNOWN)
            c["modelKnown"] += model_ok
            c["effortKnown"] += effort_ok
            c["provenanceMissing"] += path["status"] != "present"
            c["telemetryUnavailable"] += path["status"] != "present" or not model_ok or not effort_ok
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
        native = [r for r in final if r["actor"] != "custom"]
        custom = [r for r in final if r["actor"] == "custom"]
        key = f"{evidence['repo']}#{number}@{head[:7]}"
        if native and custom:
            pairs["matched"].append(key)
        elif native:
            pairs["nativeOnly"].append(key)
        elif custom:
            pairs["customOnly"].append(key)
        covering = [r for r in final if r["current"] is not False]
        if not covering:
            uncovered.append(key)
        elif all(r["current"] is None for r in covering):
            unverified.append(key)
        view = (rec.get("atMerge") if rec.get("merged") else None) or rec["latest"]
        status_digest = (view.get("provenance") or {}).get("digest")
        body = evidence["body"]
        if status_digest and body["digest"] != status_digest:
            digests.append(dict(pr=key, kind="body_digest_mismatch" if body["digest"] else f"body_block_{body['status']}",
                                statusDigest=status_digest, bodyDigest=body["digest"]))
    gaps = sorted(k for k, c in clients.items() if c["telemetryUnavailable"] or c["provenanceMissing"])
    unknowns = sum(c["telemetryUnavailable"] for c in clients.values())
    return dict(prs=len(entries), pairs=pairs,
                finalCoverage=dict(covered=len(entries) - len(uncovered), uncovered=uncovered, baseUnverified=unverified),
                clients=clients, digestDiscrepancies=digests, unknowns=unknowns, clientsWithMissingData=gaps,
                incomplete=bool(uncovered or unverified or digests or unknowns))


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
        entries = []
        for number in merged_numbers(args.repo, args.limit):
            result = at_merge(args.repo, number, args.review_bot)
            entries.append((result, result["reconstruction"]))
        print(json.dumps(report(entries), indent=2))
    else:
        print(json.dumps((at_merge if args.at_merge else collect)(args.repo, args.number, args.review_bot), indent=2))


if __name__ == "__main__":
    main()
