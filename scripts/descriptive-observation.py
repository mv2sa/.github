#!/usr/bin/env python3
"""Summarize observed delivery activity offline without scoring review outcomes."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import timedelta
import hashlib
import json
from pathlib import Path
import re
import runpy
import sys
from types import SimpleNamespace


OP = SimpleNamespace(**runpy.run_path(str(Path(__file__).with_name("observation-protocol.py"))))
LEDGER = runpy.run_path(str(Path(__file__).with_name("delivery-ledger.py")))
MISSING_SECTIONS = frozenset({"authorship", "merge", "policy", "pr", "repository", "review_evidence",
                              "revisions", "timing", "verification"})
OBSERVED_REVISION_SOURCES = ("commit", "timeline_commit", "force_push", "review")


def _revision_id_count(raw):
    revision_ids = [raw["pr"].get("head_sha")]
    revisions = raw.get("revisions")
    if isinstance(revisions, list):
        revision_ids.extend(row.get("head_sha") for row in revisions if isinstance(row, dict)
                            and row.get("observed_source") in OBSERVED_REVISION_SOURCES and row.get("observed_at"))
    valid = {sha for sha in revision_ids if isinstance(sha, str) and OP.SHA_RE.fullmatch(sha)}
    return len(valid) or None


def _summarize(records, repositories, cutoff, inclusive, *, snapshots_available):
    lifecycle = Counter(dict.fromkeys(("merged", "closed_unmerged", "abandoned", "open", "unknown"), 0))
    by_repo = Counter(dict.fromkeys(repositories, 0))
    missing, activity = Counter(), Counter()
    elapsed, revision_id_counts = [], []
    without_frozen_start = missingness_unavailable = 0
    for row in records:
        by_repo[row["repo"].lower()] += 1
        data = row["descriptive_evidence"]
        if data["revision_id_count"] is not None:
            revision_id_counts.append(data["revision_id_count"])
        if data["missing_sections"] is None:
            missingness_unavailable += 1
        else:
            missing.update(data["missing_sections"])
        outcome = OP.collection_outcome_at(row, row["collection_evidence"] or {}, data["read_started_at"],
                                           cutoff, inclusive=inclusive)
        lifecycle[outcome["detail"]] += 1
        start = data["frozen_start"]
        without_frozen_start += start is None
        if start is not None and outcome["at"] is not None:
            terminal = OP._parse_utc_ts(outcome["at"], "terminal timestamp")
            if terminal >= start:
                elapsed.append((terminal - start).total_seconds())
        if snapshots_available and "exchange_record" in row:
            observed = OP.EXCHANGE.evaluate(row["exchange_record"], row, outcome, start, cutoff,
                                            inclusive=inclusive, include_undated=False)
            if observed is not None:
                _, reviewers, diagnostics, _ = observed
                activity["records_with_projection"] += 1
                activity["records_with_activity"] += bool(reviewers)
                activity["observed_reviewer_starts"] += len(reviewers)
                activity["observed_failed_attempts"] += diagnostics["failed_attempts"]
    return {
        "starts": len(records), "by_repository": dict(sorted(by_repo.items())),
        "starts_without_frozen_witness": without_frozen_start,
        "lifecycle": dict(lifecycle), "right_censored_at_close": None if inclusive else lifecycle["open"],
        "terminal_elapsed_seconds": {"records": len(elapsed), "median": OP._percentile(sorted(elapsed), 0.5)},
        "revisions": {"records_with_snapshot": len(revision_id_counts),
                      "unknown_records": len(records) - len(revision_id_counts),
                      "records_with_multiple_revision_ids": sum(count > 1 for count in revision_id_counts)},
        "review_activity": {"records_with_projection": activity["records_with_projection"],
                            "records_without_projection": len(records) - activity["records_with_projection"],
                            "records_with_activity": activity["records_with_activity"],
                            "observed_reviewer_starts": activity["observed_reviewer_starts"],
                            "observed_failed_attempts": activity["observed_failed_attempts"]},
        "missing_evidence_by_section": dict(sorted(missing.items())),
        "records_without_cutoff_missingness": missingness_unavailable,
        "verified_non_clean_outcomes": None,  # This report does not assess review dispositions.
    }


def _reconciliation(health, cutoff):
    checkpoints = []
    for row in OP._require_dict(health, "health").values() if health is not None else ():
        if not isinstance(row, dict) or "independent_primary_starts" not in row:
            continue
        at = OP._parse_utc_ts(row.get("reported_cutoff"), "health.reported_cutoff")
        starts = OP._require_int(row["independent_primary_starts"], "independent starts", min_val=0)
        lower_bound = OP._require_bool(row.get("independent_total_is_lower_bound"), "lower bound")
        checkpoints.append((at, starts, lower_bound))
    # This export supplies counts, not a population witness bound to this report's window and roster.
    return {
        "matching_cutoff_reported": any(at == cutoff for at, _, _ in checkpoints),
        "bound_to_report_population": False,
        "checkpoints": [{"reported_cutoff": OP._fmt_utc_ts(at), "independent_primary_starts": starts,
                         "independent_total_is_lower_bound": lower_bound}
                        for at, starts, lower_bound in sorted(checkpoints)],
    }


def build_report(protocol, records, *, window_start, evaluated_at, health=None, records_sha256=None,
                 records_read_completed_at=None, historical_count=0):
    # The receipt binds the export bytes and an operator-supplied upper bound from the producing run.
    checksum_matched = records_sha256 is not None
    if checksum_matched != (records_read_completed_at is not None):
        raise OP.ProtocolError("saved export verification requires both the checksum and read completion bound")
    read_completed = None
    if checksum_matched:
        if not isinstance(records, bytes) or not re.fullmatch(r"[0-9a-f]{64}", records_sha256):
            raise OP.ProtocolError("saved export verification requires export bytes and a SHA-256 checksum")
        if hashlib.sha256(records).hexdigest() != records_sha256:
            raise OP.ProtocolError("records checksum does not match the saved export")
        records, historical_bundle = OP._parse_records_bundle(records.decode("utf-8"), "records")
        historical_count = len(historical_bundle)
        read_completed = OP._parse_utc_ts(records_read_completed_at, "saved export read completion bound")
    start = OP._parse_utc_ts(window_start, "window start")
    evaluated = OP._parse_utc_ts(evaluated_at, "evaluated at")
    if evaluated < start:
        raise OP.ProtocolError("evaluated at precedes the window start")
    end = start + timedelta(days=protocol["window"]["duration_days"])
    cutoff, inclusive = min(end, evaluated), evaluated < end
    snapshot_before_cutoff = read_completed is not None and (
        read_completed < cutoff or (inclusive and read_completed == cutoff)
    )
    digest = OP._canonical_digest(protocol)
    start_utc = OP._fmt_utc_ts(start)
    normalized = []
    for idx, raw in enumerate(records):
        if not isinstance(raw, dict) or raw.get("record_kind") != "delivery_baseline":
            raise OP.ProtocolError("descriptive reports require sanitized delivery baseline records")
        row = OP._normalize_record(raw, protocol, idx, expected_reviewers={})
        if "exchange_record" not in row:
            OP._verify_delivery_record(raw, row["repo"], row["pr_number"], f"records[{idx}]")
        observed_at = LEDGER["observation_time"](raw, OP.BASE.parse_ts)
        projection = (row.get("exchange_record") or {}).get("projection")
        revision_at = projection.get("revision_observed_at") if isinstance(projection, dict) else None
        if observed_at is None or (revision_at is not None and OP.BASE.parse_ts(revision_at) != observed_at):
            raise OP.ProtocolError(f"records[{idx}] has an inconsistent observation timestamp")
        if read_completed is not None and observed_at > read_completed:
            raise OP.ProtocolError(f"records[{idx}] starts after the saved export read completion bound")
        frozen = (row["collection_evidence"] or {}).get("start") or {}
        if frozen.get("protocol_digest") not in (None, digest):
            raise OP.ProtocolError(f"records[{idx}] is bound to a different protocol")
        bound_start = frozen.get("window_start")
        if bound_start is not None:
            if OP._parse_utc_ts(bound_start, "frozen window start") != start:
                raise OP.ProtocolError(f"records[{idx}] is bound to a different window")
            frozen["window_start"] = start_utc
        frozen_at = raw["collection_evidence"]["start"].get("at") if frozen else None
        frozen_start = OP._parse_utc_ts(frozen_at, "frozen start") if frozen_at is not None else None
        usable_start = (frozen_start is not None and OP._fmt_utc_ts(frozen_start) == row["eligible_start_at"]
                        and frozen.get("protocol_digest") == digest and frozen.get("window_start") == start_utc
                        and frozen.get("eligibility") in {"eligible", "observed_non_primary"})
        sections = (item.get("section") if isinstance(item, dict) else None for item in raw.get("missing_data") or [])
        row["descriptive_evidence"] = {
            "frozen_start": frozen_start if usable_start else None,
            "read_started_at": OP._fmt_utc_ts(observed_at) if checksum_matched else None,
            "revision_id_count": _revision_id_count(raw) if snapshot_before_cutoff else None,
            "missing_sections": sorted({section if isinstance(section, str) and section in MISSING_SECTIONS else "other"
                                          for section in sections}) if snapshot_before_cutoff and raw.get("missing_data") is not None else None,
        }
        normalized.append(row)
    normalized, duplicates = OP._dedupe_records(normalized)
    primary, exclusions, historical, observed, observed_exclusions = OP._partition_report_starts(
        normalized, protocol, start, evaluated, end, digest, include_observed=True,
    )
    roster = protocol["enrolled_repositories"]["repositories"]
    primary_repos = [slug.lower() for slug, cfg in roster.items() if cfg["primary_exchange_cohort"]]
    observed_repos = [slug.lower() for slug, cfg in roster.items() if not cfg["primary_exchange_cohort"]]
    return {
        "report_kind": "descriptive_observation_report", "schema_version": 1, "eligibility_protocol_digest": digest,
        "saved_export_checksum_matched": checksum_matched,
        "saved_export_read_completed_by_utc": OP._fmt_utc_ts(read_completed) if read_completed else None,
        "window": {"start_utc": start_utc, "end_utc": OP._fmt_utc_ts(end),
                   "cutoff_utc": OP._fmt_utc_ts(cutoff), "cutoff_inclusive": inclusive},
        "readiness": {"descriptive_operations": "unverified", "strict_h1": "held", "economics": "unverified"},
        "start_reconciliation": _reconciliation(health, cutoff),
        "primary": _summarize(primary, primary_repos, cutoff, inclusive, snapshots_available=snapshot_before_cutoff),
        "observed_only": _summarize(observed, observed_repos, cutoff, inclusive, snapshots_available=snapshot_before_cutoff),
        "primary_exclusions": dict(sorted(exclusions.items())), "observed_only_exclusions": dict(sorted(observed_exclusions.items())),
        "pre_window_records_excluded": len(historical), "input_duplicates_skipped": duplicates,
        "separate_historical_records_excluded": historical_count,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol", default="policy/observation-protocol.json")
    parser.add_argument("--catalog")
    parser.add_argument("--window-start", required=True, help="UTC start of this report, not an activation instruction")
    parser.add_argument("--evaluated-at", required=True)
    parser.add_argument("--records", required=True, help="Private sanitized collector export (JSON or JSONL)")
    parser.add_argument("--records-sha256", help="SHA-256 from the saved receipt for this exact export")
    parser.add_argument("--records-read-completed-at", help="UTC upper bound on read completion from the same saved receipt")
    parser.add_argument("--health", help="Optional private collector health export for cutoff diagnostics")
    args = parser.parse_args(argv)
    try:
        catalog = OP._read_json(args.catalog, "catalog") if args.catalog else None
        protocol = OP.validate_protocol(OP._read_json(args.protocol, "protocol"), catalog=catalog)
        health = OP._require_dict(OP._read_json(args.health, "health"), "health") if args.health else None
        historical_count = 0
        if args.records_sha256 is not None:
            with Path(OP.DR._checked_input_path(args.records)).open("rb") as stream:
                records = stream.read(OP.DR.MAX_INPUT_FILE_BYTES + 1)
            if len(records) > OP.DR.MAX_INPUT_FILE_BYTES:
                raise OP.ProtocolError("records exceed maximum allowed size")
        else:
            records, historical = OP._read_records_bundle(args.records, "records")
            historical_count = len(historical)
        report = build_report(protocol, records, window_start=args.window_start, evaluated_at=args.evaluated_at,
                              health=health, records_sha256=args.records_sha256,
                              records_read_completed_at=args.records_read_completed_at, historical_count=historical_count)
        print(json.dumps(report, indent=2))
    except (OP.DR.PolicyError, OP.RP.CatalogError, ValueError, OSError) as exc:
        detail = OP.INV.sanitize_detail(str(exc)) or "invalid descriptive report input"
        print(f"error: {OP.SESSION_LEAK_RE.sub('<redacted-session>', detail)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
