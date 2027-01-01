"""Deterministic inputs for the review worker's context step."""

import json
import math
import re


SHA_RE = re.compile(r"^[0-9a-f]{40}$")
META_RE = re.compile(r"^\s*<!-- pr-review-(?:meta|advisory) (\{[^{}\n]*\}) -->\s*$")


def parse_convergence_cap(raw):
    raw = raw.strip()
    try:
        parsed = float(raw) if raw else 4.0
        return int(math.floor(parsed)) if math.isfinite(parsed) and parsed > 0 else 0
    except ValueError:
        return 4


def parse_review_focus(comment_body):
    """Return (force_full, focus) from the first line of /review."""
    first_line = comment_body.replace("\r\n", "\n").replace("\r", "\n").split("\n", 1)[0].strip()
    rest = ""
    if first_line.startswith(("/review ", "/review\t")):
        rest = first_line[len("/review"):].strip()
    if rest == "full":
        return True, ""
    if rest.startswith(("full ", "full\t")):
        return True, rest[len("full"):].strip()
    return False, rest


def select_prior_reviews(comments, trusted_review_bots, base_ref):
    """Select workflow-authored reviews of the current base branch in comment order."""
    prior_reviews = []
    for comment in comments:
        if (comment.get("user") or {}).get("login") not in trusted_review_bots:
            continue
        body = comment.get("body")
        if not isinstance(body, str):
            continue
        normalized = body.replace("\r\n", "\n").strip()
        if not normalized.startswith("<h3>Code Review Summary</h3>"):
            continue
        match = META_RE.match(normalized.split("\n")[-1])
        if not match:
            continue
        try:
            meta = json.loads(match.group(1))
        except Exception:
            continue
        if meta.get("kind") == "trust-boundary" or meta.get("base") != base_ref:
            continue
        if not SHA_RE.fullmatch(str(meta.get("head") or "")):
            continue
        prior_reviews.append({
            "id": comment.get("id", 0),
            "created_at": comment.get("created_at", ""),
            "body": normalized,
            "meta": meta,
        })
    prior_reviews.sort(key=lambda item: item["id"])
    return prior_reviews


def is_incomplete_review(item):
    meta = item["meta"]
    if meta.get("verdict") == "incomplete":
        return True
    coverage = meta.get("coverage")
    return coverage is not None and (not isinstance(coverage, str) or coverage.upper() != "COMPLETE")
