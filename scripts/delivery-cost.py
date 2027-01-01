#!/usr/bin/env python3
"""Versioned delivery cost accounting with strict private-billing isolation (item 4.3).

Accounts for author, specialist, hosted review, retries, CI, and (Scope B)
amortized benchmark costs while keeping four accounting planes strictly separate:
  1. actual_incremental_spend (marginal billed USD or verified $0)
  2. equivalent_api_estimate  (token/runner rate-card estimate, never an invoice)
  3. subscription_usage       (non-incremental plan/quota usage in native units)
  4. unknown_components       (explicit structured gaps; never coerced to 0)

Privacy contract ("Keep private billing data private"):
  - Private inputs (--billing-config, --local-ledger, --ci-billing) must be
    regular files owned by the current UID with mode 0600 (no group/other bits)
    and no symlinks.
  - Full private records are written ONLY via --private-output (atomic 0600 file
    inside a 0700 directory owned by the current UID).
  - Stdout defaults strictly to --public-safe mode, which redacts private billing
    rates, invoices, exact local USD/tokens, private CI billable minutes,
    subscription plan details, local paths, session IDs, and secrets, and
    verifies fail-closed before output.

Strictly offline and read-only: makes no GitHub API or provider calls and never
reads user home directories implicitly.
"""

from __future__ import annotations

import argparse
from copy import deepcopy
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation, ROUND_CEILING, ROUND_FLOOR, ROUND_HALF_UP
from fractions import Fraction
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from typing import Any


SCHEMA_VERSION = 1
RECORD_KIND = "delivery_cost"
ROLLUP_RECORD_KIND = "delivery_cost_rollup"
DIRECT_CATEGORY_KEYS = ("author", "specialist", "hosted_review", "retries", "ci")
ALL_CATEGORY_KEYS = ("author", "specialist", "hosted_review", "retries", "ci", "amortized_benchmark")
UNKNOWN = "unknown"
MAX_INPUT_BYTES = 16 * 1024 * 1024  # 16 MiB fail-closed read limit
MAX_MONEY_DECIMAL = Decimal("1000000000000")  # 1e12 USD overflow guard
MAX_COUNT_VALUE = 10**12
SIX_DP = Decimal("0.000001")
ONE_MILLION = Decimal("1000000")

REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:/@+#\[\]-]{1,128}$")
PR_REF_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+)#([1-9][0-9]{0,9})$")

# Linear-time privacy leak scanner (no overlapping backtracking quantifiers).
PRIVACY_LEAK_RE = re.compile(
    r"(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"(?:^|[^A-Za-z0-9_-])sk-[A-Za-z0-9_-]{16,}|"
    r"\bAKIA[0-9A-Z]{16}\b|"
    r"(?:^|[^A-Za-z0-9])(?:/home/|/Users/|/var/tmp/|/tmp/|[A-Za-z]:\\)|"
    r"\b(?:ses|msg)_[A-Za-z0-9]{8,}\b|"
    r"(?i:\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{12,})|"
    r"(?i:\b(?:api[_-]?key|secret|password|passwd|auth[_-]?token)\s*[:=]\s*\S+))"
)

ALLOWED_BILLING_MODES = frozenset({"api_payg", "subscription", "zero_cost", "unknown"})
ALLOWED_CI_PLAN_MODES = frozenset({"public_free", "subscription", "api_payg", "self_hosted", "unknown"})
ALLOWED_RUNNER_OS = frozenset({"linux", "windows", "macos", "self_hosted", "unknown"})
ALLOWED_RUNNER_TIERS = frozenset({"standard", "larger", "self_hosted", "unknown"})
ALLOWED_OUTCOMES = frozenset({"succeeded", "failed", "skipped"})
GITHUB_ACTIONS_APPS = frozenset({"github-actions", "github-actions[bot]"})

AUTHOR_ROLES = frozenset({
    "primary_author",
    "fix_round",
    "test_author",
    "docs_author",
    "human_manual",
    "other",
})
SPECIALIST_ROLES = frozenset({
    "architect_escalation",
    "recon_explorer",
    "visual_artist",
    "code_reviewer",
    "security_reviewer",
    "code",
    "security",
    "reviewer",
    "internal_review",
})
TOKEN_FIELDS = ("input", "cache_read", "cache_write", "output", "reasoning")
PRIVATE_ACTUAL_SOURCES = frozenset({
    "local_ledger_exact",
    "invoice_override",
    "private_billing_config",
    "private_ci_billing",
    "hosted_usage_private",
})
PRIVATE_ESTIMATE_SOURCES = frozenset({
    "local_ledger_exact_tokens",
    "private_pricing_config",
    "private_ci_billing",
    "hosted_usage_private",
})


class CostError(RuntimeError):
    """Machine-readable fail-closed error safe to emit without leaking private data."""

    def __init__(self, code: str, message: str | None = None) -> None:
        super().__init__(message or code)
        self.code = code


# ---------------------------------------------------------------------------
# Safe parsing, validation, and Decimal arithmetic
# ---------------------------------------------------------------------------

def _is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _to_nonneg_decimal(val: Any, field: str, *, max_val: Decimal = MAX_MONEY_DECIMAL) -> Decimal:
    if isinstance(val, bool) or not isinstance(val, (int, float, Decimal)):
        raise CostError("invalid_numeric_field", f"{field} must be a non-negative finite number")
    if isinstance(val, float) and not math.isfinite(val):
        raise CostError("invalid_numeric_field", f"{field} must be finite")
    try:
        dec = val if isinstance(val, Decimal) else Decimal(str(val))
    except InvalidOperation as exc:
        raise CostError("invalid_numeric_field", f"{field} could not be parsed as Decimal") from exc
    if not dec.is_finite() or dec < 0 or dec > max_val:
        raise CostError("invalid_numeric_field", f"{field} out of valid non-negative bounds")
    return dec


def _to_nonneg_int(val: Any, field: str, *, max_val: int = MAX_COUNT_VALUE) -> int:
    if not _is_int(val) or val < 0 or val > max_val:
        raise CostError("invalid_integer_field", f"{field} must be a non-negative integer")
    return val


def _dec_to_float(val: Decimal | None, *, rounding: str = ROUND_HALF_UP) -> float | None:
    if val is None:
        return None
    return float(val.quantize(SIX_DP, rounding=rounding))


def _parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            return None
        return dt.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def _fmt_ts(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    dt_utc = dt.astimezone(timezone.utc)
    if dt_utc.microsecond:
        return dt_utc.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def has_privacy_leak(text: Any) -> bool:
    return isinstance(text, str) and bool(PRIVACY_LEAK_RE.search(text))


def validate_repo_slug(repo: Any) -> str:
    if not isinstance(repo, str) or not REPO_SLUG_RE.fullmatch(repo):
        raise CostError("invalid_repo_slug", "Repository slug must match owner/repo")
    return repo


def _safe_token(value: Any, default: str = UNKNOWN) -> str:
    if isinstance(value, str):
        s = value.strip()
        if s and SAFE_TOKEN_RE.fullmatch(s) and not has_privacy_leak(s):
            return s
    return default


def _parse_model_token(token: Any) -> tuple[str, str, str]:
    """Parse 'provider/model#effort' or ModelRef dict into (provider, model, effort)."""
    if isinstance(token, dict):
        prov = _safe_token(token.get("provider"), UNKNOWN)
        model = _safe_token(token.get("model"), UNKNOWN)
        effort = _safe_token(token.get("effort"), UNKNOWN)
        return prov, model, effort
    if not isinstance(token, str) or not token.strip():
        return UNKNOWN, UNKNOWN, UNKNOWN
    s = token.strip()
    if has_privacy_leak(s) or not SAFE_TOKEN_RE.fullmatch(s):
        return UNKNOWN, UNKNOWN, UNKNOWN
    effort = UNKNOWN
    if "#" in s:
        s, eff_raw = s.split("#", 1)
        effort = _safe_token(eff_raw, UNKNOWN)
    if "/" in s:
        prov_raw, model_raw = s.split("/", 1)
        return _safe_token(prov_raw, UNKNOWN), _safe_token(model_raw, UNKNOWN), effort
    return UNKNOWN, _safe_token(s, UNKNOWN), effort


def _model_identity_key(token: Any) -> tuple[str, str] | None:
    """Return canonical (provider, model) pair for billing/rate comparison, or None if unknown."""
    prov, model, _eff = _parse_model_token(token)
    if model == UNKNOWN:
        return None
    return (prov, model)


def _canonical_digest12(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def _normalize_pr_key(repo: str, number: int) -> str:
    return f"{validate_repo_slug(repo).lower()}#{_to_nonneg_int(number, 'pr_number')}"


def _parse_pr_key(key: Any) -> str | None:
    if not isinstance(key, str):
        return None
    m = PR_REF_RE.fullmatch(key.strip())
    if not m:
        return None
    return f"{m.group(1).lower()}#{int(m.group(2))}"


# ---------------------------------------------------------------------------
# Fail-closed file I/O & 0600 private-file enforcement
# ---------------------------------------------------------------------------

def _allowed_roots(*, allow_private_dirs: bool) -> tuple[str, ...]:
    roots = [
        os.path.realpath(os.getcwd()),
        os.path.realpath(tempfile.gettempdir()),
    ]
    if allow_private_dirs:
        home = os.path.expanduser("~")
        for extra in (
            os.environ.get("XDG_DATA_HOME"),
            os.environ.get("XDG_STATE_HOME"),
            os.environ.get("XDG_CONFIG_HOME"),
            os.path.join(home, ".local", "share", "agent-toolkit"),
            os.path.join(home, ".local", "state"),
            os.path.join(home, ".config", "mv2sa"),
        ):
            if extra and os.path.isdir(extra):
                roots.append(os.path.realpath(extra))
    return tuple(dict.fromkeys(roots))


def _resolve_contained_path(path: Path, *, allow_private_dirs: bool) -> tuple[str, str]:
    """Validate path containment under allowed roots and reject symlinks before opening."""
    raw = str(path)
    if not raw or "\x00" in raw or not path.name or path.name in (".", "..") or "/" in path.name or "\\" in path.name:
        raise CostError("invalid_input_path", "Path must name a regular file")
    abs_raw = os.path.abspath(raw)
    abs_parent = os.path.dirname(abs_raw)
    if os.path.islink(abs_parent):
        raise CostError("directory_open_failed", "Parent directory is a symlink")
    if os.path.islink(abs_raw):
        raise CostError("input_file_unavailable", "Refusing symlink file path")
    resolved_parent = os.path.realpath(abs_parent)
    resolved_file = os.path.realpath(abs_raw)
    roots = _allowed_roots(allow_private_dirs=allow_private_dirs)
    if not any(resolved_parent == r or resolved_parent.startswith(r + os.sep) for r in roots):
        raise CostError("path_outside_allowed_roots", "File path outside allowed roots")
    if not any(resolved_file == r or resolved_file.startswith(r + os.sep) for r in roots):
        raise CostError("path_outside_allowed_roots", "File path outside allowed roots")
    return resolved_parent, resolved_file


def _read_regular_text(path: Path, *, require_private: bool, max_bytes: int = MAX_INPUT_BYTES) -> str:
    resolved_parent, resolved_file = _resolve_contained_path(path, allow_private_dirs=require_private)
    safe_name = os.path.basename(resolved_file)
    try:
        dir_fd = os.open(resolved_parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        raise CostError("directory_open_failed", "Parent directory unavailable or symlinked") from exc
    try:
        try:
            fd = os.open(safe_name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
        except OSError as exc:
            raise CostError("input_file_unavailable", "Input file missing, unreadable, or symlinked") from exc
        with os.fdopen(fd, "rb") as fh:
            info = os.fstat(fh.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise CostError("input_not_regular_file", "Input must be a regular file")
            if require_private:
                if info.st_uid != os.getuid() or (info.st_mode & 0o077):
                    raise CostError("private_file_permissions_unsafe", "Private input file must be owned by user with mode 0600")
            if info.st_size > max_bytes:
                raise CostError("input_file_too_large", "Input file exceeds size limit")
            raw = fh.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise CostError("input_file_too_large", "Input file exceeds byte limit")
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise CostError("invalid_utf8", "Input file is not valid UTF-8") from exc
    finally:
        os.close(dir_fd)


def read_json_or_jsonl(path: Path, *, require_private: bool = False) -> Any:
    text = _read_regular_text(path, require_private=require_private)
    stripped = text.strip()
    if not stripped:
        raise CostError("empty_input_file", "Input file is empty")
    try:
        return json.loads(stripped)
    except (json.JSONDecodeError, RecursionError):
        pass
    rows: list[Any] = []
    for idx, line in enumerate(stripped.splitlines(), start=1):
        line_s = line.strip()
        if not line_s:
            continue
        try:
            rows.append(json.loads(line_s))
        except (json.JSONDecodeError, RecursionError) as exc:
            raise CostError("invalid_json", f"Malformed JSONL at line {idx}") from exc
    if not rows:
        raise CostError("empty_input_file", "Input file contains no JSON records")
    return rows


def write_private_json(path: Path, payload: Any) -> None:
    """Atomically write JSON with mode 0600 inside a verified 0700 directory owned by user."""
    try:
        resolved_parent, resolved_dest = _resolve_contained_path(path, allow_private_dirs=True)
    except CostError as err:
        if err.code == "input_file_unavailable":
            raise CostError("unsafe_output_target", "Refusing to overwrite symlink target") from err
        if err.code == "invalid_input_path":
            raise CostError("invalid_output_path", "Private output path must name a file") from err
        raise
    try:
        dir_fd = os.open(resolved_parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        raise CostError("directory_open_failed", "Parent directory unavailable or symlinked") from exc
    safe_dest_name = os.path.basename(resolved_dest)
    tmp_name = f".delivery-cost-{os.getpid()}-{hashlib.sha256(os.urandom(16)).hexdigest()[:12]}.tmp"
    try:
        dinfo = os.fstat(dir_fd)
        if dinfo.st_uid != os.getuid() or (dinfo.st_mode & 0o077):
            raise CostError("directory_not_private", "Private directory must be owned by user with mode 0700")
        try:
            existing = os.stat(safe_dest_name, dir_fd=dir_fd, follow_symlinks=False)
            if stat.S_ISLNK(existing.st_mode) or not stat.S_ISREG(existing.st_mode):
                raise CostError("unsafe_output_target", "Refusing to overwrite symlink or non-regular file")
        except FileNotFoundError:
            pass

        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        try:
            fd = os.open(tmp_name, flags, 0o600, dir_fd=dir_fd)
        except OSError as exc:
            raise CostError("private_output_write_failed", "Unable to create private output file") from exc
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                os.fchmod(fh.fileno(), 0o600)
                json.dump(payload, fh, indent=2, sort_keys=True, ensure_ascii=False)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, safe_dest_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            os.fsync(dir_fd)
        except OSError as exc:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
            raise CostError("private_output_write_failed", "Failed writing private output file") from exc
        except Exception:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
            raise
    finally:
        os.close(dir_fd)


# ---------------------------------------------------------------------------
# Pricing rate card & billing config validation
# ---------------------------------------------------------------------------

def normalize_pricing_table(raw: Any, *, source_kind: str = "public") -> dict[str, Any]:
    """Normalize a benchmark-compatible pricing.json rate card (USD per 1,000,000 tokens)."""
    if raw is None:
        return {"models": {}, "digest": None, "source_kind": source_kind}
    if not isinstance(raw, dict):
        raise CostError("invalid_pricing_config", "Pricing config must be a JSON object")
    unit = raw.get("unit")
    if unit is not None and unit != "USD per 1,000,000 tokens":
        raise CostError("unsupported_pricing_unit", "Pricing unit must be 'USD per 1,000,000 tokens'")
    models_raw = raw.get("models")
    if not isinstance(models_raw, dict):
        raise CostError("invalid_pricing_config", "Pricing config requires a 'models' object")

    models: dict[str, dict[str, Decimal]] = {}
    canonical_for_digest: dict[str, dict[str, str]] = {}
    for model_key, rates in models_raw.items():
        if not isinstance(model_key, str) or not model_key.strip() or not SAFE_TOKEN_RE.fullmatch(model_key.strip()):
            raise CostError("invalid_pricing_config", "Invalid model key in pricing config")
        if not isinstance(rates, dict):
            raise CostError("invalid_pricing_config", f"Rates for {model_key} must be an object")
        mk = model_key.strip()
        parsed_rates: dict[str, Decimal] = {}
        for tf in ("input", "cache_read", "cache_write", "output"):
            if tf not in rates:
                raise CostError("invalid_pricing_config", f"Missing rate {tf} for {mk}")
            parsed_rates[tf] = _to_nonneg_decimal(rates[tf], f"pricing.models.{mk}.{tf}")
        if "reasoning" in rates and rates["reasoning"] is not None:
            parsed_rates["reasoning"] = _to_nonneg_decimal(rates["reasoning"], f"pricing.models.{mk}.reasoning")
        else:
            parsed_rates["reasoning"] = parsed_rates["output"]
        models[mk] = parsed_rates
        canonical_for_digest[mk] = {k: str(v) for k, v in sorted(parsed_rates.items())}

    digest = f"sha256:{_canonical_digest12({'unit': 'USD per 1,000,000 tokens', 'models': canonical_for_digest})}"
    return {"models": models, "digest": digest, "source_kind": source_kind}


def _lookup_model_rates(pricing: dict[str, Any], provider: str, model: str) -> dict[str, Decimal] | None:
    models = pricing.get("models") or {}
    if provider != UNKNOWN and model != UNKNOWN:
        full_key = f"{provider}/{model}"
        if full_key in models:
            return models[full_key]
    if model != UNKNOWN and model in models:
        return models[model]
    return None


def normalize_billing_config(raw: Any) -> dict[str, Any]:
    """Validate private 0600 billing config (provider modes, CI rates, optional private pricing & overrides)."""
    if raw is None:
        return {
            "providers": {},
            "models": {},
            "vendors": {},
            "ci": {
                "default_runner_os": UNKNOWN,
                "default_runner_tier": UNKNOWN,
                "public_standard_runners_free": False,
                "private_repo_plan_mode": UNKNOWN,
                "subscription_included_zero_marginal": False,
                "rates_per_minute": {},
            },
            "hosted_usage": {},
            "invoice_overrides": {},
            "benchmark_upkeep": {},
            "private_pricing": None,
        }
    if not isinstance(raw, dict):
        raise CostError("invalid_billing_config", "Billing config must be a JSON object")

    def _parse_mode_map(section: Any, label: str) -> dict[str, dict[str, Any]]:
        if section is None:
            return {}
        if not isinstance(section, dict):
            raise CostError("invalid_billing_config", f"{label} must be an object")
        out: dict[str, dict[str, Any]] = {}
        for k, v in section.items():
            if not isinstance(k, str) or not SAFE_TOKEN_RE.fullmatch(k.strip()):
                raise CostError("invalid_billing_config", f"Invalid key in {label}")
            if isinstance(v, str):
                mode = v.strip()
                entry: dict[str, Any] = {"billing_mode": mode}
            elif isinstance(v, dict):
                mode = str(v.get("billing_mode") or UNKNOWN).strip()
                entry = dict(v)
                entry["billing_mode"] = mode
            else:
                raise CostError("invalid_billing_config", f"Invalid entry in {label}.{k}")
            if mode not in ALLOWED_BILLING_MODES:
                raise CostError("invalid_billing_config", f"Unsupported billing_mode in {label}.{k}")
            sub_zero = entry.get("subscription_included_zero_marginal", False)
            if not isinstance(sub_zero, bool):
                raise CostError("invalid_billing_config", f"subscription_included_zero_marginal must be bool in {label}.{k}")
            plan_label = entry.get("plan_label")
            if plan_label is not None and not isinstance(plan_label, str):
                raise CostError("invalid_billing_config", f"plan_label must be string in {label}.{k}")
            out[k.strip().lower()] = {
                "billing_mode": mode,
                "subscription_included_zero_marginal": sub_zero,
                "plan_label": plan_label,
            }
        return out

    ci_raw = raw.get("ci") or {}
    if not isinstance(ci_raw, dict):
        raise CostError("invalid_billing_config", "ci section must be an object")
    default_os = str(ci_raw.get("default_runner_os") or UNKNOWN).strip().lower()
    if default_os not in ALLOWED_RUNNER_OS:
        raise CostError("invalid_billing_config", "Invalid ci.default_runner_os")
    default_tier = str(ci_raw.get("default_runner_tier") or UNKNOWN).strip().lower()
    if default_tier not in ALLOWED_RUNNER_TIERS:
        raise CostError("invalid_billing_config", "Invalid ci.default_runner_tier")
    pub_free = ci_raw.get("public_standard_runners_free", False)
    if not isinstance(pub_free, bool):
        raise CostError("invalid_billing_config", "ci.public_standard_runners_free must be boolean")
    ci_sub_zero = ci_raw.get("subscription_included_zero_marginal", False)
    if not isinstance(ci_sub_zero, bool):
        raise CostError("invalid_billing_config", "ci.subscription_included_zero_marginal must be boolean")
    priv_mode = str(ci_raw.get("private_repo_plan_mode") or UNKNOWN).strip().lower()
    if priv_mode not in ALLOWED_CI_PLAN_MODES:
        raise CostError("invalid_billing_config", "Invalid ci.private_repo_plan_mode")
    rates_pm: dict[str, Decimal] = {}
    for os_key, rate_val in (ci_raw.get("rates_per_minute") or {}).items():
        os_norm = str(os_key).strip().lower()
        if os_norm not in ALLOWED_RUNNER_OS or os_norm == UNKNOWN:
            raise CostError("invalid_billing_config", f"Invalid ci.rates_per_minute key {os_key}")
        rates_pm[os_norm] = _to_nonneg_decimal(rate_val, f"ci.rates_per_minute.{os_norm}")

    hosted_usage: dict[str, list[dict[str, Any]]] = {}
    raw_hu = raw.get("hosted_usage")
    if raw_hu is not None:
        if not isinstance(raw_hu, dict):
            raise CostError("invalid_billing_config", "hosted_usage must be an object keyed by repo#number")
        for pr_k, items in raw_hu.items():
            norm_k = _parse_pr_key(pr_k)
            if norm_k is None or not isinstance(items, list):
                raise CostError("invalid_billing_config", "hosted_usage requires valid repo#number -> list")
            validated_items: list[dict[str, Any]] = []
            for h_idx, item in enumerate(items):
                if not isinstance(item, dict):
                    raise CostError("invalid_billing_config", f"hosted_usage.{norm_k}[{h_idx}] must be an object")
                outcome = str(item.get("outcome") or "succeeded").strip().lower()
                if outcome not in ALLOWED_OUTCOMES:
                    raise CostError("invalid_billing_config", f"hosted_usage.{norm_k}[{h_idx}].outcome invalid")
                if item.get("attempt_index") is not None and not _is_int(item.get("attempt_index")):
                    raise CostError("invalid_billing_config", f"hosted_usage.{norm_k}[{h_idx}].attempt_index must be int")
                validated_items.append(dict(item, outcome=outcome))
            hosted_usage[norm_k] = validated_items

    invoice_overrides: dict[str, dict[str, Decimal]] = {}
    raw_inv = raw.get("invoice_overrides")
    if raw_inv is not None:
        if not isinstance(raw_inv, dict):
            raise CostError("invalid_billing_config", "invoice_overrides must be an object keyed by repo#number")
        for pr_k, cat_map in raw_inv.items():
            norm_k = _parse_pr_key(pr_k)
            if norm_k is None or not isinstance(cat_map, dict):
                raise CostError("invalid_billing_config", "invoice_overrides requires valid repo#number -> object")
            parsed_cats: dict[str, Decimal] = {}
            for cat_name, usd_val in cat_map.items():
                if cat_name not in ("author", "specialist", "hosted_review", "retries", "ci"):
                    raise CostError("invalid_billing_config", f"Unsupported category in invoice_overrides: {cat_name}")
                parsed_cats[cat_name] = _to_nonneg_decimal(usd_val, f"invoice_overrides.{norm_k}.{cat_name}")
            invoice_overrides[norm_k] = parsed_cats

    benchmark_upkeep_cfg: dict[str, Any] = {}
    raw_bu = raw.get("benchmark_upkeep")
    if raw_bu is not None:
        if not isinstance(raw_bu, dict):
            raise CostError("invalid_billing_config", "benchmark_upkeep must be an object")
        if raw_bu.get("actual_usd") is not None:
            benchmark_upkeep_cfg["actual_usd"] = _to_nonneg_decimal(raw_bu["actual_usd"], "benchmark_upkeep.actual_usd")
        if raw_bu.get("amortization_prs") is not None:
            aprs = _to_nonneg_int(raw_bu["amortization_prs"], "benchmark_upkeep.amortization_prs")
            if aprs < 1:
                raise CostError("invalid_billing_config", "benchmark_upkeep.amortization_prs must be >= 1")
            benchmark_upkeep_cfg["amortization_prs"] = aprs
        if raw_bu.get("includes_active_effort") is not None:
            if not isinstance(raw_bu["includes_active_effort"], bool):
                raise CostError("invalid_billing_config", "benchmark_upkeep.includes_active_effort must be boolean")
            benchmark_upkeep_cfg["includes_active_effort"] = raw_bu["includes_active_effort"]

    private_pricing = None
    if raw.get("pricing") is not None:
        private_pricing = normalize_pricing_table(raw["pricing"], source_kind="private")

    return {
        "providers": _parse_mode_map(raw.get("providers"), "providers"),
        "models": _parse_mode_map(raw.get("models"), "models"),
        "vendors": _parse_mode_map(raw.get("vendors"), "vendors"),
        "ci": {
            "default_runner_os": default_os,
            "default_runner_tier": default_tier,
            "public_standard_runners_free": pub_free,
            "private_repo_plan_mode": priv_mode,
            "subscription_included_zero_marginal": ci_sub_zero,
            "rates_per_minute": rates_pm,
        },
        "hosted_usage": hosted_usage,
        "invoice_overrides": invoice_overrides,
        "benchmark_upkeep": benchmark_upkeep_cfg,
        "private_pricing": private_pricing,
    }


def normalize_benchmark_upkeep(raw: Any) -> dict[str, Any] | None:
    """Validate and normalize toolkit benchmark-upkeep --format json (schema_version 1)."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise CostError("invalid_benchmark_upkeep", "Benchmark upkeep report must be a JSON object")
    if raw.get("schema_version") != 1:
        raise CostError("unsupported_benchmark_upkeep_schema", "Benchmark upkeep schema_version must be 1")
    totals = raw.get("totals")
    if not isinstance(totals, dict):
        raise CostError("invalid_benchmark_upkeep", "Benchmark upkeep totals must be an object")
    inf = totals.get("inference")
    if not isinstance(inf, dict):
        raise CostError("invalid_benchmark_upkeep", "Benchmark upkeep totals.inference must be an object")

    n_known = _to_nonneg_int(inf.get("reports_with_known_total"), "benchmark_upkeep.totals.inference.reports_with_known_total")
    n_partial = _to_nonneg_int(inf.get("reports_with_partial_total"), "benchmark_upkeep.totals.inference.reports_with_partial_total")
    n_unknown = _to_nonneg_int(inf.get("reports_with_unknown_total"), "benchmark_upkeep.totals.inference.reports_with_unknown_total")
    if totals.get("reports") is not None:
        n_reports = _to_nonneg_int(totals.get("reports"), "benchmark_upkeep.totals.reports")
        if n_reports != n_known + n_partial + n_unknown:
            raise CostError("invalid_benchmark_upkeep", "totals.reports disagrees with inference report counts")
    else:
        n_reports = n_known + n_partial + n_unknown

    known_usd = (
        _to_nonneg_decimal(inf["known_estimated_usd"], "benchmark_upkeep.totals.inference.known_estimated_usd")
        if inf.get("known_estimated_usd") is not None
        else None
    )
    partial_usd = (
        _to_nonneg_decimal(inf["partial_recorded_usd"], "benchmark_upkeep.totals.inference.partial_recorded_usd")
        if inf.get("partial_recorded_usd") is not None
        else None
    )
    if n_known > 0 and known_usd is None:
        raise CostError("invalid_benchmark_upkeep", "known_estimated_usd required when reports_with_known_total > 0")
    if n_partial > 0 and partial_usd is None:
        raise CostError("invalid_benchmark_upkeep", "partial_recorded_usd required when reports_with_partial_total > 0")
    if n_known == 0 and known_usd is not None and known_usd > 0:
        raise CostError("invalid_benchmark_upkeep", "non-zero known_estimated_usd with reports_with_known_total == 0")
    if n_partial == 0 and partial_usd is not None and partial_usd > 0:
        raise CostError("invalid_benchmark_upkeep", "non-zero partial_recorded_usd with reports_with_partial_total == 0")

    dev_up = totals.get("development_upkeep") if isinstance(totals.get("development_upkeep"), dict) else {}
    active_effort = dev_up.get("active_agent_effort_recorded", False)
    if not isinstance(active_effort, bool):
        raise CostError("invalid_benchmark_upkeep", "development_upkeep.active_agent_effort_recorded must be boolean")
    git_hist_status = _safe_token(dev_up.get("git_history_status"), UNKNOWN)
    scope = raw.get("scope") if isinstance(raw.get("scope"), dict) else {}
    revision = _safe_token(scope.get("revision"), UNKNOWN)

    # Derive cost-pool digest strictly from immutable cost-bearing evidence (never clone-local Git history or revision aliases)!
    pool_seed = {
        "schema_version": 1,
        "revision": revision,
        "reports_total": n_reports,
        "reports_with_known_total": n_known,
        "reports_with_partial_total": n_partial,
        "reports_with_unknown_total": n_unknown,
        "known_estimated_usd": str(known_usd) if known_usd is not None else None,
        "partial_recorded_usd": str(partial_usd) if partial_usd is not None else None,
        "active_agent_effort_recorded": active_effort,
    }
    return {
        "schema_version": 1,
        "upkeep_digest": _canonical_digest12(pool_seed),
        "revision": revision,
        "reports_total": n_reports,
        "reports_with_known_total": n_known,
        "reports_with_partial_total": n_partial,
        "reports_with_unknown_total": n_unknown,
        "known_estimated_usd": known_usd,
        "partial_recorded_usd": partial_usd,
        "active_agent_effort_recorded": active_effort,
        "git_history_status": git_hist_status,
    }


def _resolve_billing_mode(
    billing_cfg: dict[str, Any],
    *,
    provider: str = UNKNOWN,
    model: str = UNKNOWN,
    vendor: str | None = None,
) -> dict[str, Any]:
    if vendor:
        v = billing_cfg["vendors"].get(vendor.lower())
        if v:
            return v
    if provider != UNKNOWN and model != UNKNOWN:
        m_full = billing_cfg["models"].get(f"{provider}/{model}".lower())
        if m_full:
            return m_full
    if model != UNKNOWN:
        m_bare = billing_cfg["models"].get(model.lower())
        if m_bare:
            return m_bare
    if provider != UNKNOWN:
        p = billing_cfg["providers"].get(provider.lower())
        if p:
            return p
    return {"billing_mode": UNKNOWN, "subscription_included_zero_marginal": False, "plan_label": None}


# ---------------------------------------------------------------------------
# Token validation & rate-card pricing helpers
# ---------------------------------------------------------------------------

def _validate_tokens(raw: Any, *, coarse_1k: bool, field: str) -> tuple[dict[str, int] | None, str | None]:
    """Return (tokens_dict, missing_reason). Never coerces missing/null token counts to 0."""
    if raw is None:
        return None, "token_counts_unavailable"
    if not isinstance(raw, dict):
        raise CostError("invalid_tokens", f"{field} must be an object")
    if coarse_1k and raw.get("granularity") != "1k":
        raise CostError("invalid_tokens", f"{field}.granularity must be '1k'")
    out: dict[str, int] = {}
    for tf in TOKEN_FIELDS:
        if tf not in raw or raw[tf] is None:
            return None, f"token_field_missing_or_null:{tf}"
        iv = _to_nonneg_int(raw[tf], f"{field}.{tf}")
        if coarse_1k and (iv % 1000 != 0):
            raise CostError("invalid_tokens", f"{field}.{tf} must be a multiple of 1000")
        out[tf] = iv
    return out, None


def _price_tokens(
    tokens: dict[str, int],
    rates: dict[str, Decimal],
    *,
    coarse_1k: bool,
) -> tuple[Decimal, Decimal, Decimal]:
    """Return (point_usd, low_usd, high_usd) in exact Decimal USD.

    For coarse 1k tokens, bounds contain the full preimage across both standard
    nearest-1k rounding and round_coarse_1k (0 -> [0, 499], 1000 -> [1, 1499],
    k*1000 -> [k*1000 - 500, k*1000 + 499]).
    """
    point = Decimal("0")
    low = Decimal("0")
    high = Decimal("0")
    for tf in TOKEN_FIELDS:
        cnt = tokens[tf]
        rate = rates[tf]
        point += (Decimal(cnt) * rate) / ONE_MILLION
        if coarse_1k:
            if cnt == 0:
                lo_cnt, hi_cnt = 0, 499
            elif cnt == 1000:
                lo_cnt, hi_cnt = 1, 1499
            else:
                lo_cnt, hi_cnt = cnt - 500, cnt + 499
            low += (Decimal(lo_cnt) * rate) / ONE_MILLION
            high += (Decimal(hi_cnt) * rate) / ONE_MILLION
        else:
            low += (Decimal(cnt) * rate) / ONE_MILLION
            high += (Decimal(cnt) * rate) / ONE_MILLION
    return point, low, high


def _add_token_dicts(dst: dict[str, int], src: dict[str, int]) -> None:
    for tf in TOKEN_FIELDS:
        dst[tf] = dst.get(tf, 0) + int(src.get(tf, 0))


# ---------------------------------------------------------------------------
# Category accumulator (enforces 4 strictly separated accounting planes)
# ---------------------------------------------------------------------------

class CategoryAccumulator:
    def __init__(self, category: str) -> None:
        self.category = category
        self.applicable = False
        self.actual_usd: Decimal | None = None
        self.actual_known_count = 0
        self.actual_unknown_count = 0
        self.actual_verified_zero = True
        self.actual_sources: set[str] = set()

        self.est_usd: Decimal | None = None
        self.est_low: Decimal | None = None
        self.est_high: Decimal | None = None
        self.est_known_count = 0
        self.est_unknown_count = 0
        self.est_bases: set[str] = set()
        self.est_sources: set[str] = set()
        self.pricing_digests: set[str] = set()

        self.sub_observed = False
        self.sub_unknown = False
        self.sub_modes: set[str] = set()
        self.sub_requests = 0
        self.sub_tokens: dict[str, int] = {tf: 0 for tf in TOKEN_FIELDS}
        self.sub_has_tokens = False
        self.sub_tokens_private = False
        self.sub_runner_minutes = Decimal("0")
        self.sub_minutes_private = False
        self.sub_providers: set[str] = set()
        self.sub_plan_labels: set[str] = set()

        self.unknown_components: list[dict[str, Any]] = []
        self._seen_unknown: set[tuple[str, str, str | None]] = set()
        self.counts: dict[str, Any] = {}
        self.notes: list[str] = []

    def mark_applicable(self) -> None:
        self.applicable = True

    def add_actual(self, usd: Decimal, source: str) -> None:
        self.applicable = True
        self.actual_usd = usd if self.actual_usd is None else (self.actual_usd + usd)
        self.actual_known_count += 1
        if usd > 0:
            self.actual_verified_zero = False
        self.actual_sources.add(source)

    def add_actual_unknown(self, component: str, reason: str, detail: str | None = None) -> None:
        self.applicable = True
        self.actual_unknown_count += 1
        self.actual_verified_zero = False
        self.add_unknown(component, reason, detail)

    def add_estimate(
        self,
        point: Decimal,
        low: Decimal,
        high: Decimal,
        *,
        basis: str,
        source: str,
        pricing_digest: str | None = None,
    ) -> None:
        self.applicable = True
        self.est_usd = point if self.est_usd is None else (self.est_usd + point)
        self.est_low = low if self.est_low is None else (self.est_low + low)
        self.est_high = high if self.est_high is None else (self.est_high + high)
        self.est_known_count += 1
        self.est_bases.add(basis)
        self.est_sources.add(source)
        if pricing_digest:
            self.pricing_digests.add(pricing_digest)

    def add_estimate_unknown(self, component: str, reason: str, detail: str | None = None) -> None:
        self.applicable = True
        self.est_unknown_count += 1
        self.add_unknown(component, reason, detail)

    def add_subscription(
        self,
        *,
        mode: str = "subscription",
        provider: str | None = None,
        requests: int = 0,
        tokens: dict[str, int] | None = None,
        tokens_private: bool = False,
        runner_minutes: Decimal = Decimal("0"),
        minutes_private: bool = False,
        plan_label: str | None = None,
    ) -> None:
        self.applicable = True
        self.sub_observed = True
        self.sub_modes.add(mode)
        if provider and provider != UNKNOWN:
            self.sub_providers.add(_safe_token(provider))
        self.sub_requests += requests
        if tokens is not None:
            _add_token_dicts(self.sub_tokens, tokens)
            self.sub_has_tokens = True
            if tokens_private:
                self.sub_tokens_private = True
        self.sub_runner_minutes += runner_minutes
        if minutes_private:
            self.sub_minutes_private = True
        if plan_label:
            self.sub_plan_labels.add(plan_label)

    def mark_subscription_unknown(
        self,
        component: str = "subscription_usage",
        reason: str = "subscription_usage_status_unknown",
    ) -> None:
        self.applicable = True
        self.sub_unknown = True
        self.add_unknown(component, reason)

    def add_unknown(self, component: str, reason: str, detail: str | None = None) -> None:
        safe_comp = _safe_token(component, "unknown_component")
        safe_reason = _safe_token(reason, UNKNOWN)
        safe_detail = None if (detail is None or has_privacy_leak(detail)) else detail
        key = (safe_comp, safe_reason, safe_detail)
        if key not in self._seen_unknown:
            self._seen_unknown.add(key)
            self.unknown_components.append({
                "component": safe_comp,
                "reason": safe_reason,
                "detail": safe_detail,
            })

    def finalize(self) -> dict[str, Any]:
        if not self.applicable:
            return {
                "status": "not_applicable",
                "actual_incremental_spend": {
                    "status": "not_applicable",
                    "usd": 0.0,
                    "verified_zero": True,
                    "sources": [],
                },
                "equivalent_api_estimate": {
                    "status": "not_applicable",
                    "usd": 0.0,
                    "usd_low": 0.0,
                    "usd_high": 0.0,
                    "basis": None,
                    "sources": [],
                    "pricing_digests": [],
                },
                "subscription_usage": {
                    "status": "none",
                    "billing_modes": [],
                    "requests": 0,
                    "tokens": None,
                    "tokens_private": False,
                    "runner_minutes": 0.0,
                    "minutes_private": False,
                    "providers": [],
                    "plan_labels": [],
                },
                "unknown_components": [],
                "counts": self.counts,
                "notes": self.notes,
            }

        if self.actual_known_count > 0 and self.actual_unknown_count == 0:
            actual_status = "known"
        elif self.actual_known_count > 0:
            actual_status = "partial"
        else:
            actual_status = UNKNOWN

        if self.est_known_count > 0 and self.est_unknown_count == 0:
            est_status = "known"
        elif self.est_known_count > 0:
            est_status = "partial"
        else:
            est_status = UNKNOWN

        if self.sub_observed and self.sub_unknown:
            sub_status = "partial"
        elif self.sub_observed:
            sub_status = "observed"
        elif self.sub_unknown:
            sub_status = UNKNOWN
        else:
            sub_status = "none"

        est_basis: str | None
        if not self.est_bases:
            est_basis = None
        elif len(self.est_bases) == 1:
            est_basis = next(iter(self.est_bases))
        else:
            est_basis = "mixed"

        has_any_known = (actual_status == "known" or est_status == "known" or self.sub_observed)
        has_any_unknown = (
            bool(self.unknown_components)
            or actual_status in (UNKNOWN, "partial")
            or est_status in (UNKNOWN, "partial")
        )
        if not has_any_unknown and has_any_known:
            cat_status = "known"
        elif has_any_known or self.actual_known_count > 0 or self.est_known_count > 0:
            cat_status = "partial"
        else:
            cat_status = UNKNOWN

        return {
            "status": cat_status,
            "actual_incremental_spend": {
                "status": actual_status,
                "usd": _dec_to_float(self.actual_usd) if self.actual_known_count > 0 else None,
                "verified_zero": bool(
                    actual_status == "known"
                    and self.actual_usd is not None
                    and self.actual_usd == Decimal("0")
                    and self.actual_verified_zero
                ),
                "sources": sorted(self.actual_sources),
            },
            "equivalent_api_estimate": {
                "status": est_status,
                "usd": _dec_to_float(self.est_usd) if self.est_known_count > 0 else None,
                "usd_low": _dec_to_float(self.est_low, rounding=ROUND_FLOOR) if self.est_known_count > 0 else None,
                "usd_high": _dec_to_float(self.est_high, rounding=ROUND_CEILING) if self.est_known_count > 0 else None,
                "basis": est_basis,
                "sources": sorted(self.est_sources),
                "pricing_digests": sorted(self.pricing_digests),
            },
            "subscription_usage": {
                "status": sub_status,
                "billing_modes": sorted(self.sub_modes),
                "requests": self.sub_requests,
                "tokens": dict(self.sub_tokens) if self.sub_has_tokens else None,
                "tokens_private": self.sub_tokens_private,
                "runner_minutes": float(self.sub_runner_minutes.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)),
                "minutes_private": self.sub_minutes_private,
                "providers": sorted(self.sub_providers),
                "plan_labels": sorted(self.sub_plan_labels),
            },
            "unknown_components": self.unknown_components,
            "counts": self.counts,
            "notes": self.notes,
        }


# ---------------------------------------------------------------------------
# Unified actual-spend & subscription precedence (single source of truth)
# ---------------------------------------------------------------------------

def _apply_actual_and_subscription(
    acc: CategoryAccumulator,
    *,
    component: str,
    mode_info: dict[str, Any],
    provider: str,
    tokens: dict[str, int] | None,
    tokens_private: bool,
    actual_cost_usd: Decimal | None,
    actual_source: str,
    requests: int,
    authoritative_zero: bool = False,
) -> None:
    """Apply consistent actual-spend and subscription precedence across all branches.

    Precedence:
      1. Positive reported actual_cost_usd > 0 is ALWAYS retained (even on zero_cost/subscription).
      2. zero_cost mode with no positive charge -> verified $0.
      3. subscription mode -> record subscription_usage; verified $0 only when
         subscription_included_zero_marginal is explicitly True.
      4. api_payg mode -> explicit 0.0 is known $0 ONLY from authoritative billing sources
         (never from local_ledger_exact without authoritative_zero=True, since Toolkit's
         local ledger defaults missing costs via COALESCE(..., 0.0)).
      5. unknown mode -> unconfigured 0.0 NEVER certifies verified $0, and subscription
         uncertainty records an explicit structured gap.
    """
    mode = mode_info["billing_mode"]
    has_positive_charge = actual_cost_usd is not None and actual_cost_usd > 0

    if mode == "subscription":
        acc.add_subscription(
            mode="subscription",
            provider=provider,
            requests=requests,
            tokens=tokens,
            tokens_private=tokens_private,
            plan_label=mode_info.get("plan_label"),
        )
        if has_positive_charge:
            acc.add_actual(actual_cost_usd, actual_source)
        elif mode_info.get("subscription_included_zero_marginal"):
            acc.add_actual(Decimal("0"), "private_billing_config")
        else:
            acc.add_actual_unknown(component, "subscription_marginal_spend_unseparated")
        return

    if has_positive_charge:
        acc.add_actual(actual_cost_usd, actual_source)
        if mode == UNKNOWN:
            acc.mark_subscription_unknown(component, "provider_subscription_usage_unknown")
        return

    if mode == "zero_cost":
        acc.add_actual(Decimal("0"), "verified_zero_cost_route")
    elif mode == "api_payg":
        if actual_cost_usd is not None and actual_cost_usd == 0:
            if actual_source == "local_ledger_exact" and not authoritative_zero:
                acc.add_actual_unknown(component, "local_ledger_zero_unverified")
            else:
                acc.add_actual(Decimal("0"), actual_source)
        else:
            acc.add_actual_unknown(component, "api_payg_invoice_not_provided")
    else:
        if actual_cost_usd is not None and actual_cost_usd == 0:
            acc.add_actual_unknown(component, "provider_billing_mode_unknown_zero_unverified")
        else:
            acc.add_actual_unknown(component, "provider_billing_mode_unknown")
        acc.mark_subscription_unknown(component, "provider_subscription_usage_unknown")


def _resolve_rates_with_source(
    provider: str,
    model: str,
    public_pricing: dict[str, Any],
    billing_cfg: dict[str, Any],
) -> tuple[dict[str, Decimal] | None, str | None, str | None]:
    rates = _lookup_model_rates(public_pricing, provider, model)
    if rates is not None:
        return rates, "public_pricing", public_pricing.get("digest")
    priv = billing_cfg.get("private_pricing")
    if isinstance(priv, dict):
        rates = _lookup_model_rates(priv, provider, model)
        if rates is not None:
            return rates, "private_pricing_config", priv.get("digest")
    return None, None, None


def _apply_model_usage_to_acc(
    acc: CategoryAccumulator,
    *,
    component: str,
    provider: str,
    model: str,
    tokens: dict[str, int] | None,
    token_missing_reason: str | None,
    coarse_1k: bool,
    tokens_private: bool,
    actual_cost_usd: Decimal | None,
    actual_source: str,
    requests: int,
    billing_cfg: dict[str, Any],
    public_pricing: dict[str, Any],
    mode_override: dict[str, Any] | None = None,
    authoritative_zero: bool = False,
) -> None:
    mode_info = mode_override if mode_override is not None else _resolve_billing_mode(billing_cfg, provider=provider, model=model)
    _apply_actual_and_subscription(
        acc,
        component=component,
        mode_info=mode_info,
        provider=provider,
        tokens=tokens,
        tokens_private=tokens_private,
        actual_cost_usd=actual_cost_usd,
        actual_source=actual_source,
        requests=requests,
        authoritative_zero=authoritative_zero,
    )

    if tokens is not None:
        rates, rate_src, digest = _resolve_rates_with_source(provider, model, public_pricing, billing_cfg)
        if rates is not None and rate_src is not None:
            pt, lo, hi = _price_tokens(tokens, rates, coarse_1k=coarse_1k)
            est_source = (
                "local_ledger_exact_tokens"
                if tokens_private
                else ("private_pricing_config" if rate_src == "private_pricing_config" else "public_coarse_tokens")
            )
            acc.add_estimate(
                pt,
                lo,
                hi,
                basis="coarse_1k_tokens" if coarse_1k else "exact_tokens",
                source=est_source,
                pricing_digest=digest,
            )
        else:
            acc.add_estimate_unknown(component, "model_pricing_rate_missing", f"{provider}/{model}")
    else:
        acc.add_estimate_unknown(component, token_missing_reason or "token_counts_unavailable")


# ---------------------------------------------------------------------------
# Input indexing & deduplication helpers
# ---------------------------------------------------------------------------

def index_local_ledger(rows: Any) -> dict[str, list[dict[str, Any]]]:
    """Index private 0600 pr-provenance.jsonl ledger rows by normalized 'owner/repo#number'."""
    if rows is None:
        return {}
    items = rows if isinstance(rows, list) else [rows]
    by_pr: dict[str, dict[str, dict[str, Any]]] = {}
    for idx, row in enumerate(items):
        if not isinstance(row, dict):
            raise CostError("invalid_local_ledger", f"Ledger entry {idx} must be a JSON object")
        pr_key = _parse_pr_key(row.get("pr_ref"))
        if pr_key is None and isinstance(row.get("repo"), str) and _is_int(row.get("pr_number")):
            pr_key = _normalize_pr_key(row["repo"], row["pr_number"])
        if pr_key is None:
            continue
        payload = row.get("payload") if isinstance(row.get("payload"), dict) else {}
        cur = payload.get("current") if isinstance(payload.get("current"), dict) else {}
        head = cur.get("head_sha") or row.get("head_sha")
        dedupe_key = str(head).lower() if isinstance(head, str) and SHA_RE.fullmatch(head.lower()) else f"hash:{_canonical_digest12(row)}"
        # Latest valid write for a given (pr_key, head_sha) supersedes stale refreshes.
        by_pr.setdefault(pr_key, {})[dedupe_key] = row
    return {k: list(v.values()) for k, v in by_pr.items()}


def index_review_evidence(raw: Any) -> dict[str, dict[str, Any]]:
    if raw is None:
        return {}
    items = raw if isinstance(raw, list) else [raw]
    out: dict[str, dict[str, Any]] = {}
    for idx, row in enumerate(items):
        if not isinstance(row, dict):
            raise CostError("invalid_review_evidence", f"Review evidence entry {idx} must be an object")
        repo = row.get("repo")
        num = row.get("number")
        if isinstance(repo, str) and _is_int(num) and num >= 1:
            out[_normalize_pr_key(repo, num)] = row
    return out


def index_provenance_map(raw: Any) -> dict[str, dict[str, Any]]:
    if raw is None:
        return {}
    if isinstance(raw, dict):
        if raw.get("schema_version") == 1 and isinstance(raw.get("current"), dict):
            raise CostError("invalid_provenance_map", "Provenance input must be keyed by 'owner/repo#number'")
        out: dict[str, dict[str, Any]] = {}
        for k, v in raw.items():
            pk = _parse_pr_key(k)
            if pk is None or not isinstance(v, dict):
                raise CostError("invalid_provenance_map", "Provenance map requires valid 'owner/repo#number' keys")
            out[pk] = v
        return out
    raise CostError("invalid_provenance_map", "Provenance input must be a JSON object keyed by 'owner/repo#number'")


def index_ci_billing(raw: Any) -> dict[str, dict[int, dict[str, Any]]]:
    """Index private CI billing rows by pr_key -> check_run_id -> metadata."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise CostError("invalid_ci_billing", "CI billing input must be a JSON object")
    out: dict[str, dict[int, dict[str, Any]]] = {}
    for pr_k, entries in raw.items():
        norm_k = _parse_pr_key(pr_k)
        if norm_k is None or not isinstance(entries, list):
            raise CostError("invalid_ci_billing", "CI billing requires 'owner/repo#number' -> list")
        by_id: dict[int, dict[str, Any]] = {}
        for idx, item in enumerate(entries):
            if not isinstance(item, dict) or not _is_int(item.get("check_run_id")):
                raise CostError("invalid_ci_billing", f"CI billing entry {idx} requires integer check_run_id")
            by_id[int(item["check_run_id"])] = item
        out[norm_k] = by_id
    return out


# ---------------------------------------------------------------------------
# Revision-scoped local accounting (author, specialist, local retries)
# ---------------------------------------------------------------------------

def _validate_provenance_payload(prov: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Validate pr-provenance:v1 shape and unique head_shas; fail closed on invalid payloads."""
    if not isinstance(prov, dict) or prov.get("schema_version") != 1:
        raise CostError("invalid_provenance_payload", "Provenance payload requires schema_version 1")
    cur = prov.get("current")
    if not isinstance(cur, dict):
        raise CostError("invalid_provenance_payload", "Provenance payload requires current object")
    cur_head = cur.get("head_sha")
    if not isinstance(cur_head, str) or not SHA_RE.fullmatch(cur_head.lower()):
        raise CostError("invalid_provenance_payload", "Provenance current.head_sha must be a 40-hex SHA")
    raw_revs = prov.get("revisions", [])
    if raw_revs is None:
        raw_revs = []
    if not isinstance(raw_revs, list):
        raise CostError("invalid_provenance_payload", "Provenance revisions must be a list")

    seen_heads = {cur_head.lower()}
    valid_revs: list[dict[str, Any]] = []
    for idx, rev in enumerate(raw_revs):
        if not isinstance(rev, dict):
            raise CostError("invalid_provenance_payload", f"Provenance revisions[{idx}] must be an object")
        rhead = rev.get("head_sha")
        if not isinstance(rhead, str) or not SHA_RE.fullmatch(rhead.lower()):
            raise CostError("invalid_provenance_payload", f"Provenance revisions[{idx}].head_sha invalid")
        rhead_l = rhead.lower()
        if rhead_l in seen_heads:
            raise CostError("duplicate_provenance_revision_head", f"Duplicate revision head in provenance: {rhead_l[:7]}")
        seen_heads.add(rhead_l)
        valid_revs.append(rev)
    return cur, valid_revs


def _extract_current_revision_contributors(cur: dict[str, Any]) -> dict[str, Any]:
    """Extract all contributing models, roles, invocation counts, specialist review passes, failures, and attempt-history validity."""
    all_models: set[tuple[str, str]] = set()
    author_models: set[tuple[str, str]] = set()
    spec_models: set[tuple[str, str]] = set()
    author_roles: set[str] = set()
    spec_roles: set[str] = set()
    author_invocations: dict[tuple[str, str, str], int] = {}
    spec_invocations: dict[tuple[str, str, str], int] = {}
    failed_invocations: dict[tuple[str, str, str], int] = {}
    author_unknown_invocations = 0
    spec_unknown_invocations = 0
    failed_unknown_invocations = 0
    spec_passes = 0
    failed = 0
    skipped = 0
    has_unknown_model = False

    raw_dev = cur.get("development")
    has_valid_dev_attempts = isinstance(raw_dev, list)
    for entry in (raw_dev if isinstance(raw_dev, list) else []):
        if not isinstance(entry, dict):
            has_valid_dev_attempts = False
            continue
        role = _safe_token(entry.get("role"))
        actor_type = str(entry.get("actor_type") or UNKNOWN)
        is_human_only = (actor_type == "human" and role == "human_manual")
        is_spec = role in SPECIALIST_ROLES
        if is_spec:
            spec_roles.add(role)
        elif not is_human_only:
            author_roles.add(role)

        raw_atts = entry.get("attempts")
        if not is_human_only and not isinstance(raw_atts, list):
            has_valid_dev_attempts = False

        entry_had_model = False
        att_succ_counts: dict[tuple[str, str], int] = {}
        att_unk_succ = 0
        for att in (raw_atts if isinstance(raw_atts, list) else []):
            if not isinstance(att, dict):
                has_valid_dev_attempts = False
                continue
            outc = str(att.get("outcome") or "").lower()
            if outc == "skipped":
                skipped += 1
                continue
            if outc == "failed":
                failed += 1
            mk = _model_identity_key(att)
            if mk is not None:
                all_models.add(mk)
                entry_had_model = True
                if outc == "succeeded" and not is_human_only:
                    att_succ_counts[mk] = att_succ_counts.get(mk, 0) + 1
                elif outc == "failed" and not is_human_only:
                    fk = (role, mk[0], mk[1])
                    failed_invocations[fk] = failed_invocations.get(fk, 0) + 1
            elif not is_human_only:
                has_unknown_model = True
                if outc == "succeeded":
                    att_unk_succ += 1
                elif outc == "failed":
                    failed_unknown_invocations += 1
        suc_list_counts: dict[tuple[str, str], int] = {}
        suc_unk_cnt = 0
        for s in (entry.get("succeeded") or []):
            mk = _model_identity_key(s)
            if mk is not None:
                all_models.add(mk)
                if is_spec:
                    spec_models.add(mk)
                elif not is_human_only:
                    author_models.add(mk)
                if not is_human_only:
                    suc_list_counts[mk] = suc_list_counts.get(mk, 0) + 1
                entry_had_model = True
            elif not is_human_only:
                has_unknown_model = True
                suc_unk_cnt += 1
        for mk in set(att_succ_counts) | set(suc_list_counts):
            cnt = max(att_succ_counts.get(mk, 0), suc_list_counts.get(mk, 0))
            inv_k = (role, mk[0], mk[1])
            if is_spec:
                spec_invocations[inv_k] = spec_invocations.get(inv_k, 0) + cnt
            elif not is_human_only:
                author_invocations[inv_k] = author_invocations.get(inv_k, 0) + cnt
        unk_inv = max(att_unk_succ, suc_unk_cnt)
        if not is_human_only and not entry_had_model:
            has_unknown_model = True
            unk_inv = max(unk_inv, 1)
        if unk_inv > 0:
            if is_spec:
                spec_unknown_invocations += unk_inv
            elif not is_human_only:
                author_unknown_invocations += unk_inv

    raw_ir = cur.get("internal_review")
    ir = raw_ir if isinstance(raw_ir, dict) else {}
    ir_mode = str(ir.get("mode") or UNKNOWN)
    raw_passes = ir.get("passes")
    has_valid_ir_attempts = isinstance(raw_ir, dict) and (
        (ir_mode == "none" and (raw_passes is None or raw_passes == []))
        or isinstance(raw_passes, list)
    )
    for p_entry in (raw_passes if isinstance(raw_passes, list) else []):
        if not isinstance(p_entry, dict):
            has_valid_ir_attempts = False
            continue
        indep = str(p_entry.get("independence") or "")
        is_human_pass = indep == "independent_human_local"
        is_spec_pass = indep not in ("self_same_session", "independent_human_local", "")
        if is_spec_pass:
            spec_roles.add("internal_review")
            spec_passes += 1
        p_atts = p_entry.get("attempts")
        if not is_human_pass and not isinstance(p_atts, list):
            has_valid_ir_attempts = False
        pass_had_model = False
        p_att_succ: dict[tuple[str, str], int] = {}
        p_att_unk_succ = 0
        for att in (p_atts if isinstance(p_atts, list) else []):
            if not isinstance(att, dict):
                has_valid_ir_attempts = False
                continue
            outc = str(att.get("outcome") or "").lower()
            if outc == "skipped":
                skipped += 1
                continue
            if outc == "failed":
                failed += 1
            mk = _model_identity_key(att)
            if mk is not None:
                all_models.add(mk)
                pass_had_model = True
                if outc == "succeeded" and is_spec_pass:
                    p_att_succ[mk] = p_att_succ.get(mk, 0) + 1
                elif outc == "failed" and not is_human_pass:
                    fk = ("internal_review", mk[0], mk[1])
                    failed_invocations[fk] = failed_invocations.get(fk, 0) + 1
            elif not is_human_pass:
                has_unknown_model = True
                if outc == "succeeded" and is_spec_pass:
                    p_att_unk_succ += 1
                elif outc == "failed":
                    failed_unknown_invocations += 1
        p_suc_counts: dict[tuple[str, str], int] = {}
        p_suc_unk = 0
        psuc = p_entry.get("succeeded")
        if isinstance(psuc, dict):
            mk = _model_identity_key(psuc)
            if mk is not None:
                all_models.add(mk)
                if is_spec_pass:
                    spec_models.add(mk)
                    p_suc_counts[mk] = p_suc_counts.get(mk, 0) + 1
                pass_had_model = True
            elif not is_human_pass:
                has_unknown_model = True
                if is_spec_pass:
                    p_suc_unk += 1
        elif isinstance(psuc, list):
            for s in psuc:
                mk = _model_identity_key(s)
                if mk is not None:
                    all_models.add(mk)
                    if is_spec_pass:
                        spec_models.add(mk)
                        p_suc_counts[mk] = p_suc_counts.get(mk, 0) + 1
                    pass_had_model = True
                elif not is_human_pass:
                    has_unknown_model = True
                    if is_spec_pass:
                        p_suc_unk += 1
        if is_spec_pass:
            for mk in set(p_att_succ) | set(p_suc_counts):
                cnt = max(p_att_succ.get(mk, 0), p_suc_counts.get(mk, 0))
                inv_k = ("internal_review", mk[0], mk[1])
                spec_invocations[inv_k] = spec_invocations.get(inv_k, 0) + cnt
            p_unk = max(p_att_unk_succ, p_suc_unk)
            if not pass_had_model:
                has_unknown_model = True
                p_unk = max(p_unk, 1)
            spec_unknown_invocations += p_unk
    if ir_mode in ("independent_subagent", "independent_fresh_session", "mixed"):
        spec_roles.add("internal_review")
        if not (raw_passes if isinstance(raw_passes, list) else []):
            has_unknown_model = True
            has_valid_ir_attempts = False
            spec_passes = max(spec_passes, 1)
            spec_unknown_invocations += 1

    return {
        "all_models": all_models,
        "author_models": author_models,
        "spec_models": spec_models,
        "author_roles": author_roles,
        "spec_roles": spec_roles,
        "author_invocations": author_invocations,
        "spec_invocations": spec_invocations,
        "failed_invocations": failed_invocations,
        "author_unknown_invocations": author_unknown_invocations,
        "spec_unknown_invocations": spec_unknown_invocations,
        "failed_unknown_invocations": failed_unknown_invocations,
        "spec_passes": spec_passes,
        "has_detailed_passes": isinstance(raw_passes, list),
        "has_valid_dev_attempts": has_valid_dev_attempts,
        "has_valid_ir_attempts": has_valid_ir_attempts,
        "failed": failed,
        "skipped": skipped,
        "has_unknown_model": has_unknown_model,
        "attempt_history_unavailable": not (has_valid_dev_attempts and has_valid_ir_attempts),
    }


def _extract_prior_revision_contributors(rev: dict[str, Any]) -> dict[str, Any]:
    """Extract all contributing models, roles, invocation counts, specialist review passes, and unknown flag from a prior revision.

    Compact v1 revisions omit failed-attempt history, so attempt_history_unavailable is always True
    unless same-head full attempt telemetry supplements it.
    """
    all_models: set[tuple[str, str]] = set()
    author_models: set[tuple[str, str]] = set()
    spec_models: set[tuple[str, str]] = set()
    author_roles: set[str] = set()
    spec_roles: set[str] = set()
    author_invocations: dict[tuple[str, str, str], int] = {}
    spec_invocations: dict[tuple[str, str, str], int] = {}
    author_unknown_invocations = 0
    spec_unknown_invocations = 0
    spec_passes = 0
    has_unknown_model = False
    for dm in (rev.get("dev_succeeded") or []):
        if not isinstance(dm, dict):
            continue
        role = _safe_token(dm.get("role"), "primary_author")
        is_spec = role in SPECIALIST_ROLES
        if is_spec:
            spec_roles.add(role)
        else:
            author_roles.add(role)
        mk = _model_identity_key(dm)
        if mk is not None:
            all_models.add(mk)
            if is_spec:
                spec_models.add(mk)
                spec_invocations[(role, mk[0], mk[1])] = spec_invocations.get((role, mk[0], mk[1]), 0) + 1
            elif role != "human_manual":
                author_models.add(mk)
                author_invocations[(role, mk[0], mk[1])] = author_invocations.get((role, mk[0], mk[1]), 0) + 1
        elif role != "human_manual":
            has_unknown_model = True
            if is_spec:
                spec_unknown_invocations += 1
            else:
                author_unknown_invocations += 1
    rmode = str(rev.get("internal_review_mode") or UNKNOWN)
    if rmode in ("independent_subagent", "independent_fresh_session", "mixed"):
        spec_roles.add("internal_review")
        if not (rev.get("internal_review_succeeded") or []):
            has_unknown_model = True
            spec_passes = max(spec_passes, 1)
            spec_unknown_invocations += 1
    for irm in (rev.get("internal_review_succeeded") or []):
        if not isinstance(irm, dict):
            continue
        is_spec_ir = irm.get("independence") not in ("self_same_session", "independent_human_local", None)
        if is_spec_ir:
            spec_roles.add("internal_review")
            spec_passes += 1
        mk = _model_identity_key(irm)
        if mk is not None:
            all_models.add(mk)
            if is_spec_ir:
                spec_models.add(mk)
                spec_invocations[("internal_review", mk[0], mk[1])] = spec_invocations.get(("internal_review", mk[0], mk[1]), 0) + 1
        elif irm.get("independence") != "independent_human_local":
            has_unknown_model = True
            if is_spec_ir:
                spec_unknown_invocations += 1
    return {
        "all_models": all_models,
        "author_models": author_models,
        "spec_models": spec_models,
        "author_roles": author_roles,
        "spec_roles": spec_roles,
        "author_invocations": author_invocations,
        "spec_invocations": spec_invocations,
        "author_unknown_invocations": author_unknown_invocations,
        "spec_unknown_invocations": spec_unknown_invocations,
        "spec_passes": spec_passes,
        "has_detailed_passes": False,
        "has_valid_dev_attempts": False,
        "has_valid_ir_attempts": False,
        "failed": 0,
        "skipped": 0,
        "has_unknown_model": has_unknown_model,
        "attempt_history_unavailable": True,
    }


def _aggregate_billing_mode(
    all_models: set[tuple[str, str]],
    billing_cfg: dict[str, Any],
    *,
    has_unknown_model: bool = False,
) -> tuple[dict[str, Any], str]:
    """Resolve a shared billing mode ONLY if all contributing models are known and agree."""
    if not all_models or has_unknown_model:
        return {"billing_mode": UNKNOWN, "subscription_included_zero_marginal": False, "plan_label": None}, UNKNOWN
    resolved = [_resolve_billing_mode(billing_cfg, provider=p, model=m) for p, m in sorted(all_models)]
    modes = {r["billing_mode"] for r in resolved}
    if len(modes) != 1:
        return {"billing_mode": UNKNOWN, "subscription_included_zero_marginal": False, "plan_label": None}, UNKNOWN
    sole_mode = next(iter(modes))
    providers = {p for p, _m in all_models if p != UNKNOWN}
    sole_prov = next(iter(providers)) if len(providers) == 1 else UNKNOWN
    if sole_mode == "subscription":
        all_zero_marg = all(r.get("subscription_included_zero_marginal") for r in resolved)
        plan_labels = {r.get("plan_label") for r in resolved if r.get("plan_label")}
        return {
            "billing_mode": "subscription",
            "subscription_included_zero_marginal": all_zero_marg,
            "plan_label": next(iter(plan_labels)) if len(plan_labels) == 1 else None,
        }, sole_prov
    return {"billing_mode": sole_mode, "subscription_included_zero_marginal": False, "plan_label": None}, sole_prov


def _account_author_specialist_and_local_retries(
    baseline: dict[str, Any],
    ledger_rows: list[dict[str, Any]],
    prov_payload: dict[str, Any] | None,
    billing_cfg: dict[str, Any],
    public_pricing: dict[str, Any],
    author_acc: CategoryAccumulator,
    specialist_acc: CategoryAccumulator,
    retries_acc: CategoryAccumulator,
) -> dict[str, Any]:
    """Reconcile local telemetry per head_sha (granular > aggregate > public > uncovered)."""
    auth = baseline.get("authorship") or {}
    auth_mode = str(auth.get("authorship_mode") or UNKNOWN)
    witness_status = str(auth.get("witness_status") or UNKNOWN)
    dev_entries = auth.get("development") if isinstance(auth.get("development"), list) else []
    ir = auth.get("internal_review") if isinstance(auth.get("internal_review"), dict) else {}
    pr_head_raw = (baseline.get("pr") or {}).get("head_sha")
    pr_head = pr_head_raw.lower() if isinstance(pr_head_raw, str) and SHA_RE.fullmatch(pr_head_raw.lower()) else None

    baseline_current_failed = 0
    author_models: set[str] = set()
    specialist_models: set[str] = set()
    baseline_author_roles_init: set[str] = set()
    baseline_spec_roles_init: set[str] = set()
    baseline_author_model_keys: set[tuple[str, str]] = set()
    baseline_spec_model_keys: set[tuple[str, str]] = set()
    baseline_current_model_keys: set[tuple[str, str]] = set()
    baseline_author_invocations: dict[tuple[str, str, str], int] = {}
    baseline_spec_invocations: dict[tuple[str, str, str], int] = {}
    baseline_author_unknown_invocations = 0
    baseline_spec_unknown_invocations = 0
    baseline_author_collapsed_roles: set[str] = set()
    baseline_spec_collapsed_roles: set[str] = set()

    for entry in dev_entries:
        if not isinstance(entry, dict):
            continue
        role = _safe_token(entry.get("role"))
        actor_type = str(entry.get("actor_type") or UNKNOWN)
        is_human_only = (actor_type == "human" and role == "human_manual")
        failed = int(entry.get("failed_attempts") or 0) if _is_int(entry.get("failed_attempts")) else 0
        baseline_current_failed += max(0, failed)
        models = [m for m in (entry.get("succeeded_models") or []) if isinstance(m, str)]
        entry_known_m = 0
        for m in models:
            mk = _model_identity_key(m)
            if mk is not None:
                entry_known_m += 1
                baseline_current_model_keys.add(mk)
                if role in SPECIALIST_ROLES:
                    baseline_spec_model_keys.add(mk)
                    baseline_spec_invocations[(role, mk[0], mk[1])] = baseline_spec_invocations.get((role, mk[0], mk[1]), 0) + 1
                elif not is_human_only:
                    baseline_author_model_keys.add(mk)
                    baseline_author_invocations[(role, mk[0], mk[1])] = baseline_author_invocations.get((role, mk[0], mk[1]), 0) + 1
            elif not is_human_only:
                if role in SPECIALIST_ROLES:
                    baseline_spec_unknown_invocations += 1
                else:
                    baseline_author_unknown_invocations += 1
        if not is_human_only and not models:
            if role in SPECIALIST_ROLES:
                baseline_spec_unknown_invocations += 1
            else:
                baseline_author_unknown_invocations += 1
        # Detect baseline summary collapsing multiple non-failed attempts into deduplicated succeeded_models!
        att_cnt = entry.get("attempts_count")
        if not is_human_only and _is_int(att_cnt) and _is_int(entry.get("failed_attempts")):
            non_failed_atts = int(att_cnt) - max(0, failed)
            if non_failed_atts > len(models):
                if role in SPECIALIST_ROLES:
                    baseline_spec_collapsed_roles.add(role)
                else:
                    baseline_author_collapsed_roles.add(role)
        if role in SPECIALIST_ROLES:
            baseline_spec_roles_init.add(role)
            specialist_models.update(models)
        elif not is_human_only:
            baseline_author_roles_init.add(role)
            author_models.update(models)

    ir_mode = str(ir.get("mode") or UNKNOWN)
    ir_pass_count = int(ir.get("pass_count") or 0) if _is_int(ir.get("pass_count")) else 0
    ir_models = [m for m in (ir.get("succeeded_models") or []) if isinstance(m, str)]
    baseline_spec_passes = 0
    baseline_ir_unknown_invocations = 0
    if ir_mode in ("independent_subagent", "independent_fresh_session", "mixed") or (
        ir_pass_count > 0 and ir_mode not in ("none", "self_review", "independent_human_local")
    ):
        baseline_spec_roles_init.add("internal_review")
        baseline_spec_passes = max(1, ir_pass_count)
        specialist_models.update(ir_models)
        if not ir_models:
            baseline_ir_unknown_invocations += baseline_spec_passes
        for m in ir_models:
            mk = _model_identity_key(m)
            if mk is not None:
                baseline_current_model_keys.add(mk)
                baseline_spec_model_keys.add(mk)
                baseline_spec_invocations[("internal_review", mk[0], mk[1])] = baseline_spec_invocations.get(("internal_review", mk[0], mk[1]), 0) + 1
            else:
                baseline_ir_unknown_invocations += 1

    # Immutable current-head sets (never mutated by prior heads); mutable sets hold cross-revision counts only.
    immutable_cur_author_roles = frozenset(baseline_author_roles_init)
    immutable_cur_spec_roles = frozenset(baseline_spec_roles_init)
    immutable_cur_author_models = frozenset(baseline_author_model_keys)
    immutable_cur_spec_models = frozenset(baseline_spec_model_keys)
    author_roles_seen: set[str] = set(baseline_author_roles_init)
    specialist_roles_seen: set[str] = set(baseline_spec_roles_init)

    if witness_status == "mismatch":
        author_acc.add_unknown("authorship_provenance", "provenance_witness_digest_mismatch")
    if str(auth.get("telemetry_status") or UNKNOWN) in ("partial", "missing"):
        author_acc.mark_applicable()
        author_acc.add_unknown("authorship_telemetry", f"telemetry_{auth.get('telemetry_status')}")

    # Validate public provenance payload if supplied (reject entire mismatched payload before indexing revisions).
    prov_by_head: dict[str, tuple[str, dict[str, Any]]] = {}
    prov_head_mismatched = False
    if prov_payload is not None:
        cur_p, rev_list = _validate_provenance_payload(prov_payload)
        cur_p_head = cur_p["head_sha"].lower()
        if pr_head is not None and cur_p_head != pr_head:
            prov_head_mismatched = True
            author_acc.mark_applicable()
            author_acc.add_actual_unknown("provenance_payload", "provenance_head_mismatch")
            author_acc.add_estimate_unknown("provenance_payload", "provenance_head_mismatch")
        else:
            prov_by_head[cur_p_head] = ("current", cur_p)
            for rev in rev_list:
                prov_by_head[rev["head_sha"].lower()] = ("prior", rev)

    # Index private ledger rows by head_sha (preserving any non-SHA rows under synthetic keys).
    ledger_by_head: dict[str, dict[str, Any]] = {}
    unheaded_ledger: list[dict[str, Any]] = []
    for row in ledger_rows:
        payload = row.get("payload") if isinstance(row.get("payload"), dict) else {}
        cur = payload.get("current") if isinstance(payload.get("current"), dict) else {}
        h = cur.get("head_sha") or row.get("head_sha")
        if isinstance(h, str) and SHA_RE.fullmatch(h.lower()):
            ledger_by_head[h.lower()] = row
        else:
            unheaded_ledger.append(row)

    # Collect ordered universe of known PR revision heads.
    ordered_heads: list[str] = []
    seen_ordered: set[str] = set()

    def _add_head(sha: Any) -> None:
        if isinstance(sha, str) and SHA_RE.fullmatch(sha.lower()):
            sl = sha.lower()
            if sl not in seen_ordered:
                seen_ordered.add(sl)
                ordered_heads.append(sl)

    for rev in (baseline.get("revisions") or []):
        if isinstance(rev, dict):
            _add_head(rev.get("head_sha"))
    for h in ledger_by_head:
        _add_head(h)
    for h in prov_by_head:
        _add_head(h)
    if pr_head is not None:
        _add_head(pr_head)

    # Manual-only PR with zero AI activity across baseline, ledger, and optional zero-AI provenance.
    prov_has_ai_or_tokens = False
    for p_kind, p_obj in prov_by_head.values():
        p_info = _extract_current_revision_contributors(p_obj) if p_kind == "current" else _extract_prior_revision_contributors(p_obj)
        if (
            p_info["author_roles"]
            or p_info["spec_roles"]
            or p_info["all_models"]
            or p_info["failed"]
            or p_obj.get("coarse_tokens") is not None
        ):
            prov_has_ai_or_tokens = True
            break
    if (
        auth_mode == "manual_only"
        and not author_models
        and not specialist_models
        and not ledger_rows
        and not prov_has_ai_or_tokens
        and not prov_head_mismatched
    ):
        author_acc.counts = {"roles": [], "models": [], "revisions_with_telemetry": 0, "manual_only": True}
        specialist_acc.counts = {"roles": [], "models": [], "internal_review_passes": 0, "revisions_with_telemetry": 0}
        return {
            "local_failed_attempts": 0,
            "local_skipped_attempts": 0,
            "author_unseparated_actual_roles": set(),
        }

    total_local_failed = 0
    total_local_skipped = 0
    current_head_failed_recorded = 0
    author_revs_with_tel = 0
    spec_revs_with_tel = 0
    author_unseparated_actual_roles: set[str] = set()

    baseline_has_unknown_model = False
    for entry in dev_entries:
        if not isinstance(entry, dict):
            continue
        role = _safe_token(entry.get("role"))
        actor_type = str(entry.get("actor_type") or UNKNOWN)
        if not (actor_type == "human" and role == "human_manual"):
            models_e = [m for m in (entry.get("succeeded_models") or []) if isinstance(m, str)]
            if not models_e or any(_model_identity_key(m) is None for m in models_e):
                baseline_has_unknown_model = True
    if ir_mode in ("independent_subagent", "independent_fresh_session", "mixed") and (
        not ir_models or any(_model_identity_key(m) is None for m in ir_models)
    ):
        baseline_has_unknown_model = True

    baseline_head_mismatched = (auth.get("head_matches_pr") is False)
    if baseline_head_mismatched:
        author_acc.add_actual_unknown("authorship_provenance", "baseline_provenance_head_mismatch")
        author_acc.add_estimate_unknown("authorship_provenance", "baseline_provenance_head_mismatch")

    def _merge_head_contributors(
        lrow: dict[str, Any] | None,
        p_entry: tuple[str, dict[str, Any]] | None,
        is_current: bool,
    ) -> dict[str, Any]:
        """Union all contributing models, roles, specialist passes, and failure counts across same-head sources."""
        all_m: set[tuple[str, str]] = set()
        auth_m: set[tuple[str, str]] = set()
        spec_m: set[tuple[str, str]] = set()
        a_roles: set[str] = set()
        s_roles: set[str] = set()
        a_invs: dict[tuple[str, str, str], int] = {}
        s_invs: dict[tuple[str, str, str], int] = {}
        f_invs: dict[tuple[str, str, str], int] = {}
        full_a_invs: dict[tuple[str, str, str], int] = {}
        full_s_invs: dict[tuple[str, str, str], int] = {}
        full_a_roles: set[str] = set()
        full_s_roles: set[str] = set()
        full_spec_passes = 0
        a_unk_invs = 0
        s_unk_invs = 0
        f_unk_invs = 0
        a_collapsed: set[str] = set()
        s_collapsed: set[str] = set()
        s_passes = 0
        failed_c = 0
        skipped_c = 0
        unk_model = False
        has_full_attempt_source = False
        has_valid_dev_attempts = False
        has_valid_ir_attempts = False
        has_compact_prior_only = False
        has_detailed_passes = False

        def _absorb(info: dict[str, Any]) -> None:
            nonlocal s_passes, failed_c, skipped_c, unk_model, a_unk_invs, s_unk_invs, f_unk_invs, full_spec_passes
            nonlocal has_full_attempt_source, has_valid_dev_attempts, has_valid_ir_attempts, has_compact_prior_only, has_detailed_passes
            all_m.update(info["all_models"])
            auth_m.update(info["author_models"])
            spec_m.update(info["spec_models"])
            a_roles.update(info["author_roles"])
            s_roles.update(info["spec_roles"])
            for k, cnt in (info.get("author_invocations") or {}).items():
                a_invs[k] = max(a_invs.get(k, 0), cnt)
            for k, cnt in (info.get("spec_invocations") or {}).items():
                s_invs[k] = max(s_invs.get(k, 0), cnt)
            for k, cnt in (info.get("failed_invocations") or {}).items():
                f_invs[k] = max(f_invs.get(k, 0), cnt)
            a_unk_invs = max(a_unk_invs, int(info.get("author_unknown_invocations") or 0))
            s_unk_invs = max(s_unk_invs, int(info.get("spec_unknown_invocations") or 0))
            f_unk_invs = max(f_unk_invs, int(info.get("failed_unknown_invocations") or 0))
            s_passes = max(s_passes, info["spec_passes"])
            failed_c = max(failed_c, info["failed"])
            skipped_c = max(skipped_c, info["skipped"])
            unk_model = unk_model or info["has_unknown_model"]
            if info.get("has_detailed_passes"):
                has_detailed_passes = True
            if info.get("has_valid_dev_attempts"):
                has_valid_dev_attempts = True
            if info.get("has_valid_ir_attempts"):
                has_valid_ir_attempts = True
            if info.get("attempt_history_unavailable"):
                has_compact_prior_only = True
            else:
                has_full_attempt_source = True
                full_a_roles.update(info["author_roles"])
                full_s_roles.update(info["spec_roles"])
                full_spec_passes = max(full_spec_passes, info["spec_passes"])
                for k, cnt in (info.get("author_invocations") or {}).items():
                    full_a_invs[k] = max(full_a_invs.get(k, 0), cnt)
                for k, cnt in (info.get("spec_invocations") or {}).items():
                    full_s_invs[k] = max(full_s_invs.get(k, 0), cnt)

        if lrow is not None:
            payload = lrow.get("payload") if isinstance(lrow.get("payload"), dict) else {}
            cur = payload.get("current") if isinstance(payload.get("current"), dict) else {}
            if cur:
                _absorb(_extract_current_revision_contributors(cur))

        if p_entry is not None:
            p_kind, p_obj = p_entry
            if p_kind == "current":
                _absorb(_extract_current_revision_contributors(p_obj))
            else:
                _absorb(_extract_prior_revision_contributors(p_obj))

        ir_attempt_history_unavailable = False
        if is_current and not baseline_head_mismatched:
            if baseline_current_failed > failed_c:
                unk_model = True
            all_m.update(baseline_current_model_keys)
            auth_m.update(immutable_cur_author_models)
            a_roles.update(immutable_cur_author_roles)
            s_roles.update(immutable_cur_spec_roles)
            for k, cnt in baseline_author_invocations.items():
                a_invs[k] = max(a_invs.get(k, 0), cnt)
            a_unk_invs = max(a_unk_invs, baseline_author_unknown_invocations)
            # Only flag collapsed baseline summaries when full same-head development attempt lists are absent!
            if not has_valid_dev_attempts:
                a_collapsed.update(baseline_author_collapsed_roles)
                s_collapsed.update(baseline_spec_collapsed_roles)
            # Prefer filtered same-head pass metadata over unfiltered baseline summary (which counts self/human passes).
            if not has_detailed_passes:
                spec_m.update(immutable_cur_spec_models)
                s_passes = max(s_passes, baseline_spec_passes)
                s_unk_invs = max(s_unk_invs, baseline_spec_unknown_invocations + baseline_ir_unknown_invocations)
                for k, cnt in baseline_spec_invocations.items():
                    s_invs[k] = max(s_invs.get(k, 0), cnt)
            else:
                s_unk_invs = max(s_unk_invs, baseline_spec_unknown_invocations)
                for k, cnt in baseline_spec_invocations.items():
                    if k[0] != "internal_review":
                        s_invs[k] = max(s_invs.get(k, 0), cnt)
            failed_c = max(failed_c, baseline_current_failed)
            unk_model = unk_model or baseline_has_unknown_model
            # Baseline internal_review summary omits failed attempts -> require full same-head IR attempt lists when passes exist!
            if baseline_spec_passes > 0 and not has_valid_ir_attempts:
                ir_attempt_history_unavailable = True
            elif not has_compact_prior_only:
                has_full_attempt_source = True
                full_a_roles.update(a_roles)
                full_s_roles.update(s_roles)
                full_spec_passes = max(full_spec_passes, s_passes)
                for k, cnt in a_invs.items():
                    full_a_invs[k] = max(full_a_invs.get(k, 0), cnt)
                for k, cnt in s_invs.items():
                    full_s_invs[k] = max(full_s_invs.get(k, 0), cnt)

        # Full attempt source can ONLY clear a compact prior-revision history gap if it actually covers all documented contributors!
        full_covers_all_documented = (
            has_full_attempt_source
            and a_roles.issubset(full_a_roles)
            and s_roles.issubset(full_s_roles)
            and full_spec_passes >= s_passes
            and all(full_a_invs.get(k, 0) >= cnt for k, cnt in a_invs.items())
            and all(full_s_invs.get(k, 0) >= cnt for k, cnt in s_invs.items())
        )
        attempt_history_unavailable = (has_compact_prior_only and not full_covers_all_documented) or ir_attempt_history_unavailable
        if attempt_history_unavailable:
            # Missing failed-attempt history (compact prior revision or summary-only internal review) leaves model/retry completeness unknown!
            unk_model = True

        return {
            "all_models": all_m,
            "author_models": auth_m,
            "spec_models": spec_m,
            "author_roles": a_roles,
            "spec_roles": s_roles,
            "author_invocations": a_invs,
            "spec_invocations": s_invs,
            "failed_invocations": f_invs,
            "author_unknown_invocations": a_unk_invs,
            "spec_unknown_invocations": s_unk_invs,
            "failed_unknown_invocations": f_unk_invs,
            "author_collapsed_roles": a_collapsed,
            "spec_collapsed_roles": s_collapsed,
            "spec_passes": s_passes,
            "failed": failed_c,
            "skipped": skipped_c,
            "has_unknown_model": unk_model,
            "attempt_history_unavailable": attempt_history_unavailable,
            "attempt_history_reason": (
                "internal_review_attempt_history_unavailable"
                if (ir_attempt_history_unavailable and not has_compact_prior_only)
                else "prior_revision_attempt_history_unavailable"
            ),
        }

    def _process_granular(
        head_tag: str,
        g_rows: list[dict[str, Any]],
        is_current: bool,
        expected: dict[str, Any],
    ) -> None:
        nonlocal total_local_failed, total_local_skipped, current_head_failed_recorded
        nonlocal author_revs_with_tel, spec_revs_with_tel
        head_author_roles_covered: set[str] = set()
        head_spec_roles_covered: set[str] = set()
        head_author_models_covered: set[tuple[str, str]] = set()
        head_spec_models_covered: set[tuple[str, str]] = set()
        head_author_invs_covered: dict[tuple[str, str, str], int] = {}
        head_spec_invs_covered: dict[tuple[str, str, str], int] = {}
        head_failed_invs_covered: dict[tuple[str, str, str], int] = {}
        head_author_unk_covered = 0
        head_spec_unk_covered = 0
        head_failed_unk_covered = 0
        head_spec_passes_covered = 0
        head_failed = 0

        for g_idx, gr in enumerate(g_rows):
            if not isinstance(gr, dict):
                raise CostError("invalid_local_ledger", f"role_metrics[{g_idx}] must be an object")
            if gr.get("covers_models"):
                raise CostError(
                    "unsupported_cross_model_coverage",
                    "Single-model granular rows cannot claim coverage for other models; emit separate rows per model",
                )
            role = _safe_token(gr.get("role"))
            outcome = str(gr.get("outcome") or "succeeded").strip().lower()
            if outcome not in ALLOWED_OUTCOMES:
                raise CostError("invalid_role_outcome", f"Unsupported role_metrics outcome: {outcome}")
            if outcome == "skipped":
                total_local_skipped += 1
                continue
            prov, model, _eff = _parse_model_token(
                gr.get("model_ref") or {"provider": gr.get("provider"), "model": gr.get("model"), "effort": gr.get("effort")}
            )
            mk = (prov, model) if model != UNKNOWN else None
            tokens, tok_miss = _validate_tokens(gr.get("tokens"), coarse_1k=False, field=f"role_metrics[{g_idx}].tokens")
            act_usd = (
                _to_nonneg_decimal(gr["actual_cost_usd"], f"role_metrics[{g_idx}].actual_cost_usd")
                if gr.get("actual_cost_usd") is not None
                else None
            )
            reqs = _to_nonneg_int(gr.get("requests", 1), f"role_metrics[{g_idx}].requests")
            auth_zero = bool(gr.get("authoritative_zero") is True)
            explicit_invs = (
                _to_nonneg_int(gr["invocations_covered"], f"role_metrics[{g_idx}].invocations_covered")
                if gr.get("invocations_covered") is not None
                else None
            )

            if outcome == "failed":
                # Track failed invocations by explicit invocations_covered (default 1) + (role, provider, model), never requests!
                inv_inc = explicit_invs if explicit_invs is not None else 1
                head_failed += inv_inc
                is_rev_role = role in ("code_reviewer", "security_reviewer", "code", "security", "reviewer", "internal_review")
                if mk is not None:
                    head_failed_invs_covered[(role, mk[0], mk[1])] = head_failed_invs_covered.get((role, mk[0], mk[1]), 0) + inv_inc
                    if is_rev_role and role != "internal_review":
                        head_failed_invs_covered[("internal_review", mk[0], mk[1])] = head_failed_invs_covered.get(("internal_review", mk[0], mk[1]), 0) + inv_inc
                else:
                    head_failed_unk_covered += inv_inc
                target_acc, comp_prefix = retries_acc, "local_retry"
            elif role in SPECIALIST_ROLES or gr.get("category") == "specialist":
                head_spec_roles_covered.add(role)
                is_rev_role = role in ("code_reviewer", "security_reviewer", "code", "security", "reviewer", "internal_review")
                if is_rev_role:
                    head_spec_roles_covered.add("internal_review")
                    passes_c = _to_nonneg_int(gr.get("passes_covered", 1), f"role_metrics[{g_idx}].passes_covered")
                    head_spec_passes_covered += max(1, passes_c)
                    inv_inc = explicit_invs if explicit_invs is not None else max(1, passes_c)
                else:
                    inv_inc = explicit_invs if explicit_invs is not None else 1
                if mk is not None:
                    head_spec_models_covered.add(mk)
                    head_spec_invs_covered[(role, mk[0], mk[1])] = head_spec_invs_covered.get((role, mk[0], mk[1]), 0) + inv_inc
                    if is_rev_role and role != "internal_review":
                        head_spec_invs_covered[("internal_review", mk[0], mk[1])] = head_spec_invs_covered.get(("internal_review", mk[0], mk[1]), 0) + inv_inc
                else:
                    head_spec_unk_covered += inv_inc
                specialist_roles_seen.add(role)
                if prov != UNKNOWN and model != UNKNOWN:
                    specialist_models.add(f"{prov}/{model}")
                target_acc, comp_prefix = specialist_acc, "specialist"
            else:
                inv_inc = explicit_invs if explicit_invs is not None else 1
                head_author_roles_covered.add(role)
                if mk is not None:
                    head_author_models_covered.add(mk)
                    head_author_invs_covered[(role, mk[0], mk[1])] = head_author_invs_covered.get((role, mk[0], mk[1]), 0) + inv_inc
                else:
                    head_author_unk_covered += inv_inc
                author_roles_seen.add(role)
                if prov != UNKNOWN and model != UNKNOWN:
                    author_models.add(f"{prov}/{model}")
                target_acc, comp_prefix = author_acc, "author"
            _apply_model_usage_to_acc(
                target_acc,
                component=f"{comp_prefix}:{head_tag}:{role}:{g_idx}",
                provider=prov,
                model=model,
                tokens=tokens,
                token_missing_reason=tok_miss,
                coarse_1k=False,
                tokens_private=True,
                actual_cost_usd=act_usd,
                actual_source="local_ledger_exact",
                requests=reqs,
                billing_cfg=billing_cfg,
                public_pricing=public_pricing,
                authoritative_zero=auth_zero,
            )
        if head_author_roles_covered:
            author_revs_with_tel += 1
        if head_spec_roles_covered:
            spec_revs_with_tel += 1
        effective_head_failed = max(head_failed, expected["failed"])
        total_local_failed += effective_head_failed
        if is_current:
            current_head_failed_recorded += effective_head_failed

        # Reconcile expected author/specialist roles, models, per-invocation counts, unknown-model invocations, collapsed summaries, and failures!
        missing_author_roles = expected["author_roles"] - head_author_roles_covered
        if missing_author_roles:
            author_acc.add_actual_unknown(f"author:{head_tag}", "granular_ledger_omits_author_role", ",".join(sorted(missing_author_roles)))
            author_acc.add_estimate_unknown(f"author:{head_tag}", "granular_ledger_omits_author_role", ",".join(sorted(missing_author_roles)))
        missing_author_models = expected["author_models"] - head_author_models_covered
        if missing_author_models:
            mlist = ",".join(f"{p}/{m}" for p, m in sorted(missing_author_models))
            author_acc.add_actual_unknown(f"author_models:{head_tag}", "granular_ledger_omits_author_model", mlist)
            author_acc.add_estimate_unknown(f"author_models:{head_tag}", "granular_ledger_omits_author_model", mlist)
        for inv_k, exp_cnt in sorted((expected.get("author_invocations") or {}).items()):
            cov_cnt = head_author_invs_covered.get(inv_k, 0)
            if cov_cnt < exp_cnt:
                detail = f"{inv_k[0]}:{inv_k[1]}/{inv_k[2]}:{cov_cnt}/{exp_cnt}"
                author_acc.add_actual_unknown(f"author_invocations:{head_tag}:{inv_k[0]}", "granular_ledger_omits_author_invocation", detail)
                author_acc.add_estimate_unknown(f"author_invocations:{head_tag}:{inv_k[0]}", "granular_ledger_omits_author_invocation", detail)
        if expected.get("author_unknown_invocations", 0) > head_author_unk_covered:
            author_acc.add_actual_unknown(f"author_unknown_model:{head_tag}", "granular_ledger_omits_unknown_model_invocation")
            author_acc.add_estimate_unknown(f"author_unknown_model:{head_tag}", "granular_ledger_omits_unknown_model_invocation")
        if expected.get("author_collapsed_roles"):
            rlist = ",".join(sorted(expected["author_collapsed_roles"]))
            author_acc.add_actual_unknown(f"author_attempts:{head_tag}", "baseline_summary_collapsed_same_model_attempts", rlist)
            author_acc.add_estimate_unknown(f"author_attempts:{head_tag}", "baseline_summary_collapsed_same_model_attempts", rlist)

        missing_spec_roles = expected["spec_roles"] - head_spec_roles_covered
        if missing_spec_roles:
            specialist_roles_seen.update(missing_spec_roles)
            for mrole in sorted(missing_spec_roles):
                specialist_acc.add_actual_unknown(f"specialist:{head_tag}:{mrole}", "granular_ledger_omits_specialist_role")
                specialist_acc.add_estimate_unknown(f"specialist:{head_tag}:{mrole}", "granular_ledger_omits_specialist_role")
        missing_spec_models = expected["spec_models"] - head_spec_models_covered
        if missing_spec_models:
            mlist = ",".join(f"{p}/{m}" for p, m in sorted(missing_spec_models))
            specialist_acc.add_actual_unknown(f"specialist_models:{head_tag}", "granular_ledger_omits_specialist_model", mlist)
            specialist_acc.add_estimate_unknown(f"specialist_models:{head_tag}", "granular_ledger_omits_specialist_model", mlist)
        for inv_k, exp_cnt in sorted((expected.get("spec_invocations") or {}).items()):
            cov_cnt = head_spec_invs_covered.get(inv_k, 0)
            if cov_cnt < exp_cnt:
                detail = f"{inv_k[0]}:{inv_k[1]}/{inv_k[2]}:{cov_cnt}/{exp_cnt}"
                specialist_acc.add_actual_unknown(f"specialist_invocations:{head_tag}:{inv_k[0]}", "granular_ledger_omits_specialist_invocation", detail)
                specialist_acc.add_estimate_unknown(f"specialist_invocations:{head_tag}:{inv_k[0]}", "granular_ledger_omits_specialist_invocation", detail)
        if expected.get("spec_unknown_invocations", 0) > head_spec_unk_covered:
            specialist_acc.add_actual_unknown(f"specialist_unknown_model:{head_tag}", "granular_ledger_omits_unknown_model_invocation")
            specialist_acc.add_estimate_unknown(f"specialist_unknown_model:{head_tag}", "granular_ledger_omits_unknown_model_invocation")
        if expected.get("spec_collapsed_roles"):
            rlist = ",".join(sorted(expected["spec_collapsed_roles"]))
            specialist_acc.add_actual_unknown(f"specialist_attempts:{head_tag}", "baseline_summary_collapsed_same_model_attempts", rlist)
            specialist_acc.add_estimate_unknown(f"specialist_attempts:{head_tag}", "baseline_summary_collapsed_same_model_attempts", rlist)
        if expected["spec_passes"] > head_spec_passes_covered:
            specialist_acc.add_actual_unknown(f"specialist_passes:{head_tag}", "granular_ledger_omits_review_pass")
            specialist_acc.add_estimate_unknown(f"specialist_passes:{head_tag}", "granular_ledger_omits_review_pass")
        for inv_k, exp_cnt in sorted((expected.get("failed_invocations") or {}).items()):
            cov_cnt = head_failed_invs_covered.get(inv_k, 0)
            if cov_cnt < exp_cnt:
                detail = f"{inv_k[0]}:{inv_k[1]}/{inv_k[2]}:{cov_cnt}/{exp_cnt}"
                retries_acc.add_actual_unknown(f"local_retry:{head_tag}:{inv_k[0]}", "granular_ledger_omits_failed_attempt_invocation", detail)
                retries_acc.add_estimate_unknown(f"local_retry:{head_tag}:{inv_k[0]}", "granular_ledger_omits_failed_attempt_invocation", detail)
        if expected.get("failed_unknown_invocations", 0) > head_failed_unk_covered:
            retries_acc.add_actual_unknown(f"local_retry_unknown_model:{head_tag}", "granular_ledger_omits_unknown_model_failed_attempt")
            retries_acc.add_estimate_unknown(f"local_retry_unknown_model:{head_tag}", "granular_ledger_omits_unknown_model_failed_attempt")
        if expected["failed"] > head_failed:
            retries_acc.add_actual_unknown(f"local_retry:{head_tag}", "granular_ledger_omits_failed_attempts")
            retries_acc.add_estimate_unknown(f"local_retry:{head_tag}", "granular_ledger_omits_failed_attempts")
        if expected.get("attempt_history_unavailable"):
            ah_rsn = expected.get("attempt_history_reason") or "prior_revision_attempt_history_unavailable"
            retries_acc.add_actual_unknown(f"local_retry:{head_tag}", ah_rsn)
            retries_acc.add_estimate_unknown(f"local_retry:{head_tag}", ah_rsn)

    def _process_aggregate(
        head_tag: str,
        *,
        tokens: dict[str, int] | None,
        tok_miss: str | None,
        coarse_1k: bool,
        tokens_private: bool,
        actual_cost_usd: Decimal | None,
        actual_source: str,
        authoritative_zero: bool,
        expected: dict[str, Any],
        is_current: bool,
    ) -> None:
        nonlocal total_local_failed, total_local_skipped, current_head_failed_recorded, author_revs_with_tel, spec_revs_with_tel
        all_models = expected["all_models"]
        has_unknown_model = expected["has_unknown_model"]
        auth_roles = expected["author_roles"]
        spec_roles = expected["spec_roles"]
        rev_failed = expected["failed"]
        rev_skipped = expected["skipped"]

        specialist_roles_seen.update(spec_roles)
        total_local_failed += rev_failed
        total_local_skipped += rev_skipped
        if is_current:
            current_head_failed_recorded += rev_failed

        # Route single-category aggregates directly to their contributing category;
        # reserve unseparated fallback strictly for genuinely mixed-category work!
        has_author = bool(auth_roles)
        has_spec = bool(spec_roles)
        has_retry = rev_failed > 0
        if has_spec and not has_author and not has_retry:
            primary_acc, primary_prefix = specialist_acc, "specialist_rev"
            mixed_roles = False
        elif has_retry and not has_author and not has_spec:
            primary_acc, primary_prefix = retries_acc, "retry_rev"
            mixed_roles = False
        else:
            primary_acc, primary_prefix = author_acc, "author_rev"
            mixed_roles = bool(has_spec or has_retry)

        if tokens is not None or actual_cost_usd is not None:
            if primary_acc is specialist_acc:
                spec_revs_with_tel += 1
            elif primary_acc is author_acc:
                author_revs_with_tel += 1
            shared_mode, shared_prov = _aggregate_billing_mode(all_models, billing_cfg, has_unknown_model=has_unknown_model)
            if len(all_models) == 1 and not has_unknown_model:
                prov, model = next(iter(all_models))
                _apply_model_usage_to_acc(
                    primary_acc,
                    component=f"{primary_prefix}:{head_tag}",
                    provider=prov,
                    model=model,
                    tokens=tokens,
                    token_missing_reason=tok_miss,
                    coarse_1k=coarse_1k,
                    tokens_private=tokens_private,
                    actual_cost_usd=actual_cost_usd,
                    actual_source=actual_source,
                    requests=1,
                    billing_cfg=billing_cfg,
                    public_pricing=public_pricing,
                    mode_override=shared_mode,
                    authoritative_zero=authoritative_zero,
                )
            else:
                _apply_actual_and_subscription(
                    primary_acc,
                    component=f"{primary_prefix}:{head_tag}",
                    mode_info=shared_mode,
                    provider=shared_prov,
                    tokens=tokens,
                    tokens_private=tokens_private,
                    actual_cost_usd=actual_cost_usd,
                    actual_source=actual_source,
                    requests=1,
                    authoritative_zero=authoritative_zero,
                )
                reason = (
                    "unresolved_model_contributor"
                    if has_unknown_model
                    else ("multi_model_unseparated_tokens" if len(all_models) > 1 else "model_identity_unknown")
                )
                primary_acc.add_estimate_unknown(f"{primary_prefix}:{head_tag}", reason)
            if mixed_roles:
                if spec_roles:
                    specialist_acc.add_actual_unknown(f"specialist:{head_tag}", "unseparated_from_pr_aggregate")
                    specialist_acc.add_estimate_unknown(f"specialist:{head_tag}", "unseparated_from_pr_aggregate")
                    if actual_cost_usd is not None and actual_cost_usd > 0:
                        author_unseparated_actual_roles.add("specialist")
                if rev_failed > 0:
                    retries_acc.add_actual_unknown(f"local_retry:{head_tag}", "unseparated_from_pr_aggregate")
                    retries_acc.add_estimate_unknown(f"local_retry:{head_tag}", "unseparated_from_pr_aggregate")
                    if actual_cost_usd is not None and actual_cost_usd > 0:
                        author_unseparated_actual_roles.add("retries")
                author_acc.add_unknown(
                    f"author_rev:{head_tag}",
                    "includes_unseparated_specialist_or_retry_usage",
                    ",".join(sorted(spec_roles)) if spec_roles else "local_retries",
                )
                note = "PR-level aggregate totals include unseparated specialist or local retry usage; not double-counted in specialist/retries."
                if note not in author_acc.notes:
                    author_acc.notes.append(note)
            if expected.get("attempt_history_unavailable"):
                ah_rsn = expected.get("attempt_history_reason") or "prior_revision_attempt_history_unavailable"
                retries_acc.add_actual_unknown(f"local_retry:{head_tag}", ah_rsn)
                retries_acc.add_estimate_unknown(f"local_retry:{head_tag}", ah_rsn)
        else:
            miss_rsn = tok_miss or "revision_telemetry_missing"
            if has_author or not (has_spec or has_retry):
                author_acc.add_actual_unknown(f"author_rev:{head_tag}", miss_rsn)
                author_acc.add_estimate_unknown(f"author_rev:{head_tag}", miss_rsn)
            if spec_roles:
                specialist_acc.add_actual_unknown(f"specialist:{head_tag}", miss_rsn)
                specialist_acc.add_estimate_unknown(f"specialist:{head_tag}", miss_rsn)
            if rev_failed > 0 or expected.get("attempt_history_unavailable"):
                ah_rsn = (expected.get("attempt_history_reason") or "prior_revision_attempt_history_unavailable") if expected.get("attempt_history_unavailable") else miss_rsn
                retries_acc.add_actual_unknown(f"local_retry:{head_tag}", ah_rsn)
                retries_acc.add_estimate_unknown(f"local_retry:{head_tag}", ah_rsn)

    # Reconcile every known revision head independently (granular > aggregate > public > uncovered).
    if ordered_heads:
        for head in ordered_heads:
            is_current = (head == pr_head)
            head_tag = head[:7]
            lrow = ledger_by_head.get(head)
            p_entry = prov_by_head.get(head)
            exp = _merge_head_contributors(lrow, p_entry, is_current)
            author_roles_seen.update(exp["author_roles"])
            specialist_roles_seen.update(exp["spec_roles"])

            if lrow is not None:
                lm = lrow.get("local_metrics") if isinstance(lrow.get("local_metrics"), dict) else {}
                rm = lm.get("role_metrics") or lrow.get("role_metrics")
                if isinstance(rm, list) and rm:
                    _process_granular(head_tag, rm, is_current, exp)
                    continue
                exact_tokens, tok_miss = _validate_tokens(
                    lm.get("exact_tokens"), coarse_1k=False, field=f"ledger[{head_tag}].exact_tokens"
                )
                use_tokens = exact_tokens
                use_coarse = False
                use_private_tok = True
                if use_tokens is None and p_entry is not None:
                    ct_fb, ct_miss = _validate_tokens(
                        p_entry[1].get("coarse_tokens"), coarse_1k=True, field=f"provenance[{head_tag}].coarse_tokens"
                    )
                    if ct_fb is not None:
                        use_tokens = ct_fb
                        tok_miss = None
                        use_coarse = True
                        use_private_tok = False
                    elif tok_miss is None:
                        tok_miss = ct_miss
                exact_cost = (
                    _to_nonneg_decimal(lm["exact_cost_usd"], f"ledger[{head_tag}].exact_cost_usd")
                    if lm.get("exact_cost_usd") is not None
                    else None
                )
                _process_aggregate(
                    head_tag,
                    tokens=use_tokens,
                    tok_miss=tok_miss,
                    coarse_1k=use_coarse,
                    tokens_private=use_private_tok,
                    actual_cost_usd=exact_cost,
                    actual_source="local_ledger_exact",
                    authoritative_zero=bool(lm.get("authoritative_zero") is True),
                    expected=exp,
                    is_current=is_current,
                )
            elif p_entry is not None:
                ct, tok_miss = _validate_tokens(
                    p_entry[1].get("coarse_tokens"), coarse_1k=True, field=f"provenance[{head_tag}].coarse_tokens"
                )
                _process_aggregate(
                    head_tag,
                    tokens=ct,
                    tok_miss=tok_miss,
                    coarse_1k=True,
                    tokens_private=False,
                    actual_cost_usd=None,
                    actual_source="none",
                    authoritative_zero=False,
                    expected=exp,
                    is_current=is_current,
                )
            else:
                reason = (
                    "provenance_absent_or_invalid"
                    if (is_current and auth.get("status") != "present")
                    else "revision_telemetry_not_supplied"
                )
                author_acc.add_actual_unknown(f"author_rev:{head_tag}", reason)
                author_acc.add_estimate_unknown(f"author_rev:{head_tag}", reason)
                if exp["spec_roles"]:
                    specialist_acc.add_actual_unknown(f"specialist:{head_tag}", "specialist_token_telemetry_not_supplied")
                    specialist_acc.add_estimate_unknown(f"specialist:{head_tag}", "specialist_token_telemetry_not_supplied")
                if exp["failed"] > 0:
                    total_local_failed += exp["failed"]
                    if is_current:
                        current_head_failed_recorded += exp["failed"]
                    retries_acc.add_actual_unknown(f"local_retry:{head_tag}", "local_retry_token_telemetry_not_supplied")
                    retries_acc.add_estimate_unknown(f"local_retry:{head_tag}", "local_retry_token_telemetry_not_supplied")
                if exp.get("attempt_history_unavailable"):
                    ah_rsn = exp.get("attempt_history_reason") or "prior_revision_attempt_history_unavailable"
                    retries_acc.add_actual_unknown(f"local_retry:{head_tag}", ah_rsn)
                    retries_acc.add_estimate_unknown(f"local_retry:{head_tag}", ah_rsn)
                if is_current:
                    for m_tok in sorted(author_models):
                        p, m, _e = _parse_model_token(m_tok)
                        mi = _resolve_billing_mode(billing_cfg, provider=p, model=m)
                        if mi["billing_mode"] == "subscription":
                            author_acc.add_subscription(mode="subscription", provider=p, requests=1, plan_label=mi.get("plan_label"))
                    for m_tok in sorted(specialist_models):
                        p, m, _e = _parse_model_token(m_tok)
                        mi = _resolve_billing_mode(billing_cfg, provider=p, model=m)
                        if mi["billing_mode"] == "subscription":
                            specialist_acc.add_subscription(mode="subscription", provider=p, requests=1, plan_label=mi.get("plan_label"))
    else:
        if immutable_cur_author_roles or author_models or auth.get("status") != "present":
            reason = "provenance_absent_or_invalid" if auth.get("status") != "present" else "local_token_telemetry_not_supplied"
            author_acc.add_actual_unknown("author_development", reason)
            author_acc.add_estimate_unknown("author_development", reason)
        if immutable_cur_spec_roles:
            specialist_acc.add_actual_unknown("specialist_sessions", "specialist_token_telemetry_not_supplied")
            specialist_acc.add_estimate_unknown("specialist_sessions", "specialist_token_telemetry_not_supplied")
        if baseline_current_failed > 0:
            total_local_failed += baseline_current_failed
            current_head_failed_recorded += baseline_current_failed
            retries_acc.add_actual_unknown("local_failed_attempts", "local_retry_token_telemetry_not_supplied")
            retries_acc.add_estimate_unknown("local_failed_attempts", "local_retry_token_telemetry_not_supplied")
        if baseline_spec_passes > 0:
            retries_acc.add_actual_unknown("local_retry:unknown_head", "internal_review_attempt_history_unavailable")
            retries_acc.add_estimate_unknown("local_retry:unknown_head", "internal_review_attempt_history_unavailable")

    # Process any unheaded ledger rows cleanly.
    for u_idx, lrow in enumerate(unheaded_ledger):
        lm = lrow.get("local_metrics") if isinstance(lrow.get("local_metrics"), dict) else {}
        rm = lm.get("role_metrics") or lrow.get("role_metrics")
        empty_exp = {
            "all_models": set(baseline_current_model_keys),
            "author_models": set(),
            "spec_models": set(),
            "author_roles": set(),
            "spec_roles": set(immutable_cur_spec_roles),
            "spec_passes": 0,
            "failed": 0,
            "skipped": 0,
            "has_unknown_model": baseline_has_unknown_model,
        }
        if isinstance(rm, list) and rm:
            _process_granular(f"unheaded_{u_idx}", rm, False, empty_exp)
        else:
            exact_tokens, tok_miss = _validate_tokens(lm.get("exact_tokens"), coarse_1k=False, field=f"ledger_u[{u_idx}].exact_tokens")
            exact_cost = (
                _to_nonneg_decimal(lm["exact_cost_usd"], f"ledger_u[{u_idx}].exact_cost_usd")
                if lm.get("exact_cost_usd") is not None
                else None
            )
            _process_aggregate(
                f"unheaded_{u_idx}",
                tokens=exact_tokens,
                tok_miss=tok_miss,
                coarse_1k=False,
                tokens_private=True,
                actual_cost_usd=exact_cost,
                actual_source="local_ledger_exact",
                authoritative_zero=bool(lm.get("authoritative_zero") is True),
                expected=empty_exp,
                is_current=False,
            )

    if baseline_current_failed > current_head_failed_recorded:
        total_local_failed += (baseline_current_failed - current_head_failed_recorded)

    author_acc.counts = {
        "roles": sorted(author_roles_seen),
        "models": sorted(author_models),
        "revisions_with_telemetry": author_revs_with_tel,
        "revisions_observed": len(ordered_heads),
    }
    specialist_acc.counts = {
        "roles": sorted(specialist_roles_seen),
        "models": sorted(specialist_models),
        "internal_review_passes": ir_pass_count if "internal_review" in specialist_roles_seen else 0,
        "revisions_with_telemetry": spec_revs_with_tel,
    }
    return {
        "local_failed_attempts": total_local_failed,
        "local_skipped_attempts": total_local_skipped,
        "author_unseparated_actual_roles": author_unseparated_actual_roles,
    }


# ---------------------------------------------------------------------------
# Hosted review & retry accounting (with delivery cutoff & dismissed reviews)
# ---------------------------------------------------------------------------

def _delivery_cutoff_dt(baseline: dict[str, Any]) -> datetime | None:
    pr = baseline.get("pr") or {}
    if pr.get("merged"):
        return _parse_ts(pr.get("merged_at"))
    if str(pr.get("state") or "").lower() == "closed":
        return _parse_ts(pr.get("closed_at"))
    return None


def _account_hosted_reviews_and_retries(
    baseline: dict[str, Any],
    review_ev: dict[str, Any] | None,
    hosted_usage_items: list[dict[str, Any]],
    billing_cfg: dict[str, Any],
    public_pricing: dict[str, Any],
    hosted_acc: CategoryAccumulator,
    retries_acc: CategoryAccumulator,
) -> dict[str, int]:
    """Account succeeded/dismissed hosted reviews separately from failed retry attempts within cutoff."""
    rev_sec = baseline.get("review_evidence") or {}
    entries = rev_sec.get("entries") if isinstance(rev_sec.get("entries"), list) else []
    failures = rev_sec.get("failures") if isinstance(rev_sec.get("failures"), list) else []
    dismissed_refs = rev_sec.get("dismissed_refs") if isinstance(rev_sec.get("dismissed_refs"), list) else []
    cutoff_dt = _delivery_cutoff_dt(baseline)

    route_by_ref: dict[tuple[Any, Any], dict[str, Any]] = {}
    if isinstance(review_ev, dict):
        for r in (review_ev.get("evidence") or []):
            if isinstance(r, dict):
                route_by_ref[(r.get("source"), r.get("id"))] = {
                    "head": r.get("head"),
                    "route": r.get("route") or {},
                }

    # Enforce delivery cutoff BEFORE indexing so matched references can never admit post-cutoff spend!
    usage_succeeded: dict[tuple[str, Any], dict[str, Any]] = {}
    usage_failed_indexed: dict[tuple[str, Any, int], dict[str, Any]] = {}
    usage_failed_unindexed: dict[tuple[str, Any], list[dict[str, Any]]] = {}
    post_cutoff_excluded = 0
    for hu in hosted_usage_items:
        outcome = str(hu.get("outcome") or "succeeded").lower()
        if outcome == "skipped":
            continue
        hu_dt = _parse_ts(hu.get("submitted") or hu.get("occurred_at"))
        if cutoff_dt is not None and hu_dt is not None and hu_dt > cutoff_dt:
            post_cutoff_excluded += 1
            continue
        src = str(hu.get("source") or "comment")
        rid = hu.get("id")
        if outcome == "failed":
            aidx = hu.get("attempt_index")
            if _is_int(aidx):
                usage_failed_indexed[(src, rid, int(aidx))] = hu
            else:
                usage_failed_unindexed.setdefault((src, rid), []).append(hu)
        else:
            usage_succeeded[(src, rid)] = hu

    standard_reviews = 0
    benchmark_reviews = 0
    dismissed_reviews = 0
    hosted_failed_attempts = 0
    hosted_skipped_attempts = 0
    seen_review_ids: set[tuple[str, Any]] = set()
    consumed_succeeded: set[tuple[str, Any]] = set()
    consumed_failed_indexed: set[tuple[str, Any, int]] = set()
    cutoff_excluded_succeeded_refs: set[tuple[str, Any]] = set()

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        src = str(entry.get("source") or UNKNOWN)
        rid = entry.get("id")
        sub_dt = _parse_ts(entry.get("submitted"))
        if cutoff_dt is not None and sub_dt is not None and sub_dt > cutoff_dt:
            post_cutoff_excluded += 1
            cutoff_excluded_succeeded_refs.add((src, rid))
            continue

        seen_review_ids.add((src, rid))
        actor = str(entry.get("actor") or UNKNOWN)
        if entry.get("benchmark") is True:
            benchmark_reviews += 1
        else:
            standard_reviews += 1

        hu = usage_succeeded.get((src, rid))
        if hu is not None:
            consumed_succeeded.add((src, rid))
        hu_tokens, hu_tok_miss = (
            _validate_tokens(hu.get("tokens"), coarse_1k=False, field="hosted_usage.tokens")
            if hu
            else (None, "token_counts_unavailable")
        )
        hu_usd = (
            _to_nonneg_decimal(hu["actual_cost_usd"], "hosted_usage.actual_cost_usd")
            if (hu and hu.get("actual_cost_usd") is not None)
            else None
        )

        if actor == "custom":
            supp = route_by_ref.get((src, rid))
            route = supp["route"] if supp is not None else None
            prov_status = str(entry.get("provenance_status") or UNKNOWN)
            # Require valid, equal review head SHAs and consistent succeeded model before trusting supplemental route!
            supp_mismatch = False
            if supp is not None:
                entry_head = str(entry.get("head") or "").lower()
                supp_head = str(supp.get("head") or "").lower()
                if not (SHA_RE.fullmatch(entry_head) and SHA_RE.fullmatch(supp_head) and entry_head == supp_head):
                    supp_mismatch = True
                elif entry.get("succeeded_model") and isinstance(route, dict) and route.get("succeeded"):
                    if _model_identity_key(entry["succeeded_model"]) != _model_identity_key(route["succeeded"]):
                        supp_mismatch = True
            if supp_mismatch:
                route = None
                hosted_acc.add_unknown(f"hosted_review:{src}:{rid}", "hosted_route_revision_mismatch")
                retries_acc.add_unknown(f"hosted_retry:{src}:{rid}", "hosted_route_revision_mismatch")
            route_ok = (prov_status == "present") and (not supp_mismatch) and (route is None or route.get("status") == "present")
            if route_ok and entry.get("succeeded_model"):
                prov, model, _eff = _parse_model_token(entry["succeeded_model"])
            else:
                # Never trust declared_model when provenance is missing/invalid/conflict!
                prov, model = UNKNOWN, UNKNOWN
                if not route_ok:
                    hosted_acc.add_unknown(f"hosted_review:{src}:{rid}", f"hosted_provenance_{_safe_token(prov_status)}")

            _apply_model_usage_to_acc(
                hosted_acc,
                component=f"hosted_review:{src}:{rid}",
                provider=prov,
                model=model,
                tokens=hu_tokens,
                token_missing_reason=hu_tok_miss,
                coarse_1k=False,
                tokens_private=bool(hu_tokens is not None),
                actual_cost_usd=hu_usd,
                actual_source="hosted_usage_private",
                requests=1,
                billing_cfg=billing_cfg,
                public_pricing=public_pricing,
            )

            # Require matching verified provenance (route_ok) before trusting route.attempts for pricing/zero-cost.
            attempts = (
                route.get("attempts")
                if (route_ok and isinstance(route, dict) and isinstance(route.get("attempts"), list) and route.get("attempts"))
                else None
            )
            baseline_f_cnt = int(entry.get("failed_attempts") or 0) if _is_int(entry.get("failed_attempts")) else 0
            if attempts is not None:
                route_failed = 0
                for a_idx, att in enumerate(attempts):
                    if not isinstance(att, dict):
                        continue
                    outcome = str(att.get("outcome") or "").lower()
                    if outcome == "skipped":
                        hosted_skipped_attempts += 1
                        continue
                    if outcome != "failed":
                        continue
                    route_failed += 1
                    hosted_failed_attempts += 1
                    ap, am, _ae = _parse_model_token(att)
                    rhu = usage_failed_indexed.get((src, rid, a_idx))
                    if rhu is not None:
                        consumed_failed_indexed.add((src, rid, a_idx))
                    elif usage_failed_unindexed.get((src, rid)):
                        rhu = usage_failed_unindexed[(src, rid)].pop(0)
                    rtok, rtok_miss = (
                        _validate_tokens(rhu.get("tokens"), coarse_1k=False, field="hosted_usage.retry.tokens")
                        if rhu
                        else (None, "token_counts_unavailable")
                    )
                    rusd = (
                        _to_nonneg_decimal(rhu["actual_cost_usd"], "hosted_usage.retry.actual_cost_usd")
                        if (rhu and rhu.get("actual_cost_usd") is not None)
                        else None
                    )
                    _apply_model_usage_to_acc(
                        retries_acc,
                        component=f"hosted_retry:{src}:{rid}:{a_idx}",
                        provider=ap,
                        model=am,
                        tokens=rtok,
                        token_missing_reason=rtok_miss,
                        coarse_1k=False,
                        tokens_private=bool(rtok is not None),
                        actual_cost_usd=rusd,
                        actual_source="hosted_usage_private",
                        requests=1,
                        billing_cfg=billing_cfg,
                        public_pricing=public_pricing,
                    )
                # Reconcile any leftover unmatched failed hosted_usage rows for this review (never silently drop charges!).
                leftover_keys = [
                    (fs, fid, ai) for (fs, fid, ai) in sorted(usage_failed_indexed.keys())
                    if fs == src and fid == rid and (fs, fid, ai) not in consumed_failed_indexed
                ]
                leftover_rows = [usage_failed_indexed[k] for k in leftover_keys] + list(usage_failed_unindexed.pop((src, rid), []))
                consumed_failed_indexed.update(leftover_keys)
                for l_idx, rhu in enumerate(leftover_rows):
                    rtok, rtok_miss = _validate_tokens(rhu.get("tokens"), coarse_1k=False, field="hosted_usage.retry.tokens")
                    rusd = (
                        _to_nonneg_decimal(rhu["actual_cost_usd"], "hosted_usage.retry.actual_cost_usd")
                        if rhu.get("actual_cost_usd") is not None
                        else None
                    )
                    _apply_model_usage_to_acc(
                        retries_acc,
                        component=f"hosted_retry_unmatched:{src}:{rid}:{l_idx}",
                        provider=UNKNOWN,
                        model=UNKNOWN,
                        tokens=rtok,
                        token_missing_reason=rtok_miss,
                        coarse_1k=False,
                        tokens_private=bool(rtok is not None),
                        actual_cost_usd=rusd,
                        actual_source="hosted_usage_private",
                        requests=1,
                        billing_cfg=billing_cfg,
                        public_pricing=public_pricing,
                    )
                    retries_acc.add_unknown(f"hosted_retry_unmatched:{src}:{rid}:{l_idx}", "hosted_retry_usage_unmatched_in_route")
                total_covered_f = route_failed + len(leftover_rows)
                if baseline_f_cnt > total_covered_f:
                    extra = baseline_f_cnt - total_covered_f
                    hosted_failed_attempts += extra + len(leftover_rows)
                    retries_acc.add_actual_unknown(f"hosted_retry:{src}:{rid}", "hosted_retry_count_exceeds_route")
                    retries_acc.add_estimate_unknown(f"hosted_retry:{src}:{rid}", "hosted_retry_count_exceeds_route")
                else:
                    hosted_failed_attempts += len(leftover_rows)
            else:
                # Consume any supplied indexed or unindexed failed hosted_usage rows even without verified route_by_ref.
                matched_keys = [
                    (fs, fid, ai) for (fs, fid, ai) in sorted(usage_failed_indexed.keys())
                    if fs == src and fid == rid and (fs, fid, ai) not in consumed_failed_indexed
                ]
                matched_failed_rows = [usage_failed_indexed[k] for k in matched_keys] + list(usage_failed_unindexed.pop((src, rid), []))
                consumed_failed_indexed.update(matched_keys)
                effective_f_cnt = max(baseline_f_cnt, len(matched_failed_rows))
                hosted_failed_attempts += effective_f_cnt
                for f_idx, rhu in enumerate(matched_failed_rows):
                    # When provenance is unverified/conflicting, never trust unverified model identity for zero_cost!
                    ap, am = (UNKNOWN, UNKNOWN) if not route_ok else _parse_model_token(rhu.get("model_ref") or rhu)[:2]
                    rtok, rtok_miss = _validate_tokens(rhu.get("tokens"), coarse_1k=False, field="hosted_usage.retry.tokens")
                    rusd = (
                        _to_nonneg_decimal(rhu["actual_cost_usd"], "hosted_usage.retry.actual_cost_usd")
                        if rhu.get("actual_cost_usd") is not None
                        else None
                    )
                    _apply_model_usage_to_acc(
                        retries_acc,
                        component=f"hosted_retry:{src}:{rid}:{f_idx}",
                        provider=ap,
                        model=am,
                        tokens=rtok,
                        token_missing_reason=rtok_miss,
                        coarse_1k=False,
                        tokens_private=bool(rtok is not None),
                        actual_cost_usd=rusd,
                        actual_source="hosted_usage_private",
                        requests=1,
                        billing_cfg=billing_cfg,
                        public_pricing=public_pricing,
                    )
                if effective_f_cnt > len(matched_failed_rows):
                    retries_acc.add_actual_unknown(f"hosted_retry:{src}:{rid}", "hosted_retry_attempt_details_unavailable")
                    retries_acc.add_estimate_unknown(f"hosted_retry:{src}:{rid}", "hosted_retry_tokens_unavailable")
        else:
            # External vendor bot (Copilot, CodeRabbit, etc.): use unified actual-spend precedence.
            v_info = _resolve_billing_mode(billing_cfg, vendor=actor)
            _apply_actual_and_subscription(
                hosted_acc,
                component=f"vendor_review:{_safe_token(actor)}:{rid}",
                mode_info=v_info,
                provider=actor,
                tokens=None,
                tokens_private=False,
                actual_cost_usd=hu_usd,
                actual_source="hosted_usage_private",
                requests=1,
            )
            hosted_acc.add_estimate_unknown(f"vendor_review:{_safe_token(actor)}:{rid}", "vendor_tokens_not_exposed")

    # Reconcile pre-cutoff dismissed bot reviews (billed/consumed review work omitted from active entries).
    for dref in dismissed_refs:
        if not isinstance(dref, dict):
            continue
        did = dref.get("id")
        sub_dt = _parse_ts(dref.get("submitted"))
        if cutoff_dt is not None and sub_dt is not None and sub_dt > cutoff_dt:
            post_cutoff_excluded += 1
            cutoff_excluded_succeeded_refs.add(("review", did))
            continue
        if ("review", did) in seen_review_ids:
            continue
        seen_review_ids.add(("review", did))
        dismissed_reviews += 1
        actor = str(dref.get("actor") or UNKNOWN)
        hu = usage_succeeded.get(("review", did))
        if hu is not None:
            consumed_succeeded.add(("review", did))
        hu_usd = (
            _to_nonneg_decimal(hu["actual_cost_usd"], "hosted_usage.dismissed.actual_cost_usd")
            if (hu and hu.get("actual_cost_usd") is not None)
            else None
        )
        v_info = _resolve_billing_mode(billing_cfg, vendor=actor)
        _apply_actual_and_subscription(
            hosted_acc,
            component=f"dismissed_review:{_safe_token(actor)}:{did}",
            mode_info=v_info,
            provider=actor,
            tokens=None,
            tokens_private=False,
            actual_cost_usd=hu_usd,
            actual_source="hosted_usage_private",
            requests=1,
        )
        hosted_acc.add_estimate_unknown(f"dismissed_review:{_safe_token(actor)}:{did}", "vendor_tokens_not_exposed")

    # Failure stubs (e.g., Copilot unable_to_review) within delivery cutoff -> retries category.
    for fail in failures:
        if not isinstance(fail, dict):
            continue
        actor = str(fail.get("actor") or UNKNOWN)
        fid = fail.get("id")
        sub_dt = _parse_ts(fail.get("submitted"))
        if cutoff_dt is not None and sub_dt is not None and sub_dt > cutoff_dt:
            post_cutoff_excluded += 1
            continue
        hosted_failed_attempts += 1
        fhu: dict[str, Any] | None = None
        if usage_failed_unindexed.get(("review", fid)):
            fhu = usage_failed_unindexed[("review", fid)].pop(0)
        elif usage_failed_unindexed.get((actor, fid)):
            fhu = usage_failed_unindexed[(actor, fid)].pop(0)
        elif ("review", fid, 0) in usage_failed_indexed and ("review", fid, 0) not in consumed_failed_indexed:
            fhu = usage_failed_indexed[("review", fid, 0)]
            consumed_failed_indexed.add(("review", fid, 0))
        f_usd = (
            _to_nonneg_decimal(fhu["actual_cost_usd"], "hosted_usage.failure.actual_cost_usd")
            if (fhu and fhu.get("actual_cost_usd") is not None)
            else None
        )
        v_info = _resolve_billing_mode(billing_cfg, vendor=actor)
        _apply_actual_and_subscription(
            retries_acc,
            component=f"hosted_failure:{_safe_token(actor)}:{fid}",
            mode_info=v_info,
            provider=actor,
            tokens=None,
            tokens_private=False,
            actual_cost_usd=f_usd,
            actual_source="hosted_usage_private",
            requests=1,
        )
        retries_acc.add_estimate_unknown(f"hosted_failure:{_safe_token(actor)}:{fid}", "vendor_tokens_not_exposed")

    # Reconcile any remaining unmatched private hosted_usage rows (never let paid calls vanish as $0!).
    def _reconcile_unmatched_row(target_acc: CategoryAccumulator, tag: str, hu_row: dict[str, Any], *, is_retry: bool) -> None:
        nonlocal post_cutoff_excluded, hosted_failed_attempts
        row_dt = _parse_ts(hu_row.get("submitted") or hu_row.get("occurred_at"))
        if cutoff_dt is not None and row_dt is not None and row_dt > cutoff_dt:
            post_cutoff_excluded += 1
            return
        if is_retry:
            hosted_failed_attempts += 1
        rtok, rtok_miss = _validate_tokens(hu_row.get("tokens"), coarse_1k=False, field="hosted_usage.unmatched.tokens")
        rusd = (
            _to_nonneg_decimal(hu_row["actual_cost_usd"], "hosted_usage.unmatched.actual_cost_usd")
            if hu_row.get("actual_cost_usd") is not None
            else None
        )
        if cutoff_dt is not None and row_dt is None:
            # Delivery window unverified: never silently claim $0/complete; record explicit binding & cutoff gap!
            if rusd is not None and rusd > 0:
                target_acc.add_actual(rusd, "hosted_usage_private")
            else:
                target_acc.add_actual_unknown(tag, "unmatched_hosted_usage_cutoff_unverified")
            target_acc.add_estimate_unknown(tag, "unmatched_hosted_usage_cutoff_unverified")
            target_acc.add_unknown(tag, "unmatched_hosted_usage_cutoff_unverified")
            return
        _apply_model_usage_to_acc(
            target_acc,
            component=tag,
            provider=UNKNOWN,
            model=UNKNOWN,
            tokens=rtok,
            token_missing_reason=rtok_miss,
            coarse_1k=False,
            tokens_private=bool(rtok is not None),
            actual_cost_usd=rusd,
            actual_source="hosted_usage_private",
            requests=1,
            billing_cfg=billing_cfg,
            public_pricing=public_pricing,
        )
        target_acc.add_unknown(tag, "unmatched_hosted_usage_row")

    unmatched_hosted_rows = 0
    for (usrc, urid), hu_row in sorted(usage_succeeded.items(), key=lambda kv: (str(kv[0][0]), str(kv[0][1]))):
        if (usrc, urid) in consumed_succeeded or (usrc, urid) in cutoff_excluded_succeeded_refs:
            continue
        unmatched_hosted_rows += 1
        _reconcile_unmatched_row(hosted_acc, f"hosted_unmatched:{_safe_token(usrc)}:{urid}", hu_row, is_retry=False)

    # Reconcile failed billing rows by their own timestamps (a failed fallback before merge may belong to a review submitted after merge).
    for (usrc, urid, uai), hu_row in sorted(usage_failed_indexed.items(), key=lambda kv: (str(kv[0][0]), str(kv[0][1]), kv[0][2])):
        if (usrc, urid, uai) in consumed_failed_indexed:
            continue
        unmatched_hosted_rows += 1
        _reconcile_unmatched_row(retries_acc, f"hosted_retry_unmatched:{_safe_token(usrc)}:{urid}:{uai}", hu_row, is_retry=True)

    for (usrc, urid), u_list in sorted(usage_failed_unindexed.items(), key=lambda kv: (str(kv[0][0]), str(kv[0][1]))):
        for u_i, hu_row in enumerate(u_list):
            unmatched_hosted_rows += 1
            _reconcile_unmatched_row(retries_acc, f"hosted_retry_unmatched:{_safe_token(usrc)}:{urid}:{u_i}", hu_row, is_retry=True)

    hosted_acc.counts = {
        "total_reviews": standard_reviews + benchmark_reviews + dismissed_reviews,
        "standard_reviews": standard_reviews,
        "benchmark_reviews": benchmark_reviews,
        "dismissed_reviews": dismissed_reviews,
        "failure_stubs": len(failures),
        "post_cutoff_excluded_reviews": post_cutoff_excluded,
        "unmatched_hosted_usage_rows": unmatched_hosted_rows,
    }
    return {
        "hosted_failed_attempts": hosted_failed_attempts,
        "hosted_skipped_attempts": hosted_skipped_attempts,
    }


# ---------------------------------------------------------------------------
# CI & CI-rerun accounting (strictly disjoint, Actions-scoped defaults)
# ---------------------------------------------------------------------------

def _account_ci_and_ci_retries(
    baseline: dict[str, Any],
    ci_billing_map: dict[int, dict[str, Any]],
    billing_cfg: dict[str, Any],
    ci_acc: CategoryAccumulator,
    retries_acc: CategoryAccumulator,
) -> dict[str, int]:
    """Account effective CI runs separately from same-SHA reruns without fabricating actual spend."""
    repo_sec = baseline.get("repository") or {}
    pr_sec = baseline.get("pr") or {}
    verif = baseline.get("verification") or {}
    refs = verif.get("refs") if isinstance(verif.get("refs"), list) else []
    cutoff_dt = _delivery_cutoff_dt(baseline)
    has_terminal_cutoff = bool(pr_sec.get("merged")) or str(pr_sec.get("state") or "").lower() == "closed"
    repo_private = repo_sec.get("private")

    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    status_ci_refs: list[dict[str, Any]] = []
    check_run_name_keys: set[tuple[str, str, str]] = set()
    consumed_ci_ids: set[int] = set()
    cutoff_excluded_ci_ids: set[int] = set()
    post_merge_excluded = 0
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        src = ref.get("source")
        cat = ref.get("category")
        # Include real Actions governance check runs in runner accounting while keeping governance commit statuses excluded!
        if src == "check_run" and cat in ("ci", "governance"):
            s_check = _parse_ts(ref.get("started_at"))
            if (has_terminal_cutoff and ref.get("at_merge") is False) or (
                cutoff_dt is not None and s_check is not None and s_check > cutoff_dt
            ):
                post_merge_excluded += 1
                if _is_int(ref.get("id")):
                    cutoff_excluded_ci_ids.add(int(ref["id"]))
                continue
            sha_k = str(ref.get("head_sha") or "")
            name_k = str(ref.get("name") or "")
            app_k = str(ref.get("app") or "").strip().lower()
            if app_k:
                check_run_name_keys.add((sha_k, name_k.lower(), app_k))
            groups.setdefault((sha_k, name_k, str(ref.get("app") or "")), []).append(ref)
        elif src == "commit_status" and cat == "ci":
            s_ts = _parse_ts(ref.get("created_at") or ref.get("updated_at"))
            if (has_terminal_cutoff and ref.get("at_merge") is False) or (
                cutoff_dt is not None and s_ts is not None and s_ts > cutoff_dt
            ):
                post_merge_excluded += 1
                continue
            status_ci_refs.append(ref)

    effective_runs = 0
    rerun_attempts = 0
    clock_skew_runs = 0
    external_ci_runs = 0
    total_wall_seconds = Decimal("0")
    total_billable_minutes = 0
    used_private_ci_minutes = False

    def _run_sort_key(r: dict[str, Any]) -> tuple[str, str, int]:
        return (
            str(r.get("started_at") or ""),
            str(r.get("completed_at") or ""),
            int(r["id"]) if _is_int(r.get("id")) else 0,
        )

    ci_cfg = billing_cfg["ci"]

    def _charge_run(run: dict[str, Any], target_acc: CategoryAccumulator, label: str) -> None:
        nonlocal clock_skew_runs, external_ci_runs, total_wall_seconds, total_billable_minutes, used_private_ci_minutes
        cid = run.get("id")
        meta = ci_billing_map.get(int(cid)) if _is_int(cid) else None
        # Enforce delivery cutoff on matched private ci_billing metadata too!
        if meta is not None and cutoff_dt is not None:
            meta_dt = _parse_ts(meta.get("started_at") or meta.get("occurred_at"))
            if meta_dt is not None and meta_dt > cutoff_dt:
                meta = None
        app_slug = str(run.get("app") or "").strip().lower()
        is_actions = app_slug in GITHUB_ACTIONS_APPS
        s_dt = _parse_ts(run.get("started_at"))
        e_dt = _parse_ts(run.get("completed_at"))
        conclusion = str(run.get("conclusion") or "").lower()

        # Parse authoritative explicit billing charges and resolve effective billing mode BEFORE early returns!
        explicit_usd = (
            _to_nonneg_decimal(meta["actual_usd"], f"ci_billing[{cid}].actual_usd")
            if (meta and meta.get("actual_usd") is not None)
            else None
        )
        # GitHub Actions defaults apply ONLY to verified GitHub Actions check runs!
        runner_os = str((meta or {}).get("runner_os") or (ci_cfg["default_runner_os"] if is_actions else UNKNOWN)).strip().lower()
        runner_tier = str((meta or {}).get("runner_tier") or (ci_cfg["default_runner_tier"] if is_actions else UNKNOWN)).strip().lower()
        explicit_mode = str((meta or {}).get("billing_mode") or UNKNOWN).strip().lower()

        eff_mode = explicit_mode
        if eff_mode == UNKNOWN and is_actions:
            if repo_private is False and runner_tier == "standard" and ci_cfg["public_standard_runners_free"]:
                eff_mode = "public_free"
            elif repo_private is True and ci_cfg["private_repo_plan_mode"] != UNKNOWN:
                eff_mode = ci_cfg["private_repo_plan_mode"]

        def _reconcile_positive_invoice_sub(b_min: int | None, min_priv: bool) -> None:
            if eff_mode == "subscription":
                if b_min is not None:
                    target_acc.add_subscription(
                        mode="subscription",
                        provider=app_slug or "github-actions",
                        requests=1,
                        runner_minutes=Decimal(b_min),
                        minutes_private=min_priv,
                    )
                else:
                    target_acc.mark_subscription_unknown(label, "ci_subscription_minutes_unavailable")
            elif eff_mode == UNKNOWN:
                target_acc.mark_subscription_unknown(label, "ci_subscription_usage_unknown")

        if conclusion == "skipped":
            if explicit_usd is not None and explicit_usd > 0:
                skip_min: int | None = None
                skip_priv = False
                if meta and meta.get("billable_minutes") is not None:
                    skip_min = _to_nonneg_int(meta["billable_minutes"], f"ci_billing[{cid}].billable_minutes")
                    skip_priv = True
                    used_private_ci_minutes = True
                    total_billable_minutes += skip_min
                target_acc.add_actual(explicit_usd, "private_ci_billing")
                _reconcile_positive_invoice_sub(skip_min, skip_priv)
                target_acc.add_estimate_unknown(label, "skipped_check_run_with_explicit_charge")
            else:
                target_acc.add_actual(Decimal("0"), "skipped_check_run")
                target_acc.add_estimate(Decimal("0"), Decimal("0"), Decimal("0"), basis="ci_runner_rate", source="skipped_check_run")
            return

        if not is_actions:
            external_ci_runs += 1

        # Accumulate valid wall-clock duration INDEPENDENTLY of whether private billable_minutes is supplied!
        has_clock_skew = bool(s_dt is not None and e_dt is not None and e_dt < s_dt)
        delta_sec: Decimal | None = None
        if s_dt is not None and e_dt is not None and not has_clock_skew:
            delta_sec = Decimal(str((e_dt - s_dt).total_seconds()))
            total_wall_seconds += delta_sec

        billable_min: int | None = None
        minutes_from_private = False
        if meta and meta.get("billable_minutes") is not None:
            billable_min = _to_nonneg_int(meta["billable_minutes"], f"ci_billing[{cid}].billable_minutes")
            minutes_from_private = True
            used_private_ci_minutes = True
        elif has_clock_skew:
            clock_skew_runs += 1
            if explicit_usd is not None and explicit_usd > 0:
                target_acc.add_actual(explicit_usd, "private_ci_billing")
                _reconcile_positive_invoice_sub(None, False)
            else:
                target_acc.add_actual_unknown(label, "ci_clock_skew_negative_duration")
                target_acc.mark_subscription_unknown(label, "ci_clock_skew_negative_duration")
            target_acc.add_estimate_unknown(label, "ci_clock_skew_negative_duration")
            return
        elif delta_sec is not None:
            billable_min = math.ceil(float(delta_sec) / 60.0) if delta_sec > 0 else 0

        if billable_min is not None:
            total_billable_minutes += billable_min

        # 1. Actual incremental spend & subscription usage (never fabricate actual USD from rate estimates!)
        if explicit_usd is not None and explicit_usd > 0:
            target_acc.add_actual(explicit_usd, "private_ci_billing")
            _reconcile_positive_invoice_sub(billable_min, minutes_from_private)
        elif eff_mode == "public_free" and is_actions:
            target_acc.add_actual(Decimal("0"), "public_actions_runner")
        elif eff_mode == "subscription":
            if billable_min is not None:
                target_acc.add_subscription(
                    mode="subscription",
                    provider=app_slug or "github-actions",
                    requests=1,
                    runner_minutes=Decimal(billable_min),
                    minutes_private=minutes_from_private,
                )
            else:
                target_acc.mark_subscription_unknown(label, "ci_subscription_usage_unknown")
            sub_zero = bool(
                (meta and meta.get("subscription_included_zero_marginal") is True)
                or (is_actions and ci_cfg["subscription_included_zero_marginal"])
            )
            if explicit_usd is not None and explicit_usd == 0:
                target_acc.add_actual(Decimal("0"), "private_ci_billing")
            elif sub_zero:
                target_acc.add_actual(Decimal("0"), "private_billing_config")
            else:
                target_acc.add_actual_unknown(label, "ci_subscription_marginal_unverified")
        elif eff_mode == "api_payg":
            if explicit_usd is not None:
                target_acc.add_actual(explicit_usd, "private_ci_billing")
            else:
                # Wall-clock rate estimates belong in equivalent_api_estimate, never actual_incremental_spend!
                target_acc.add_actual_unknown(label, "ci_payg_billed_amount_not_provided")
        else:
            if not is_actions and meta is None:
                reason = "external_ci_app_billing_unknown"
            elif billable_min is None:
                reason = "ci_duration_unavailable"
            else:
                reason = "ci_runner_tier_or_plan_unknown"
            target_acc.add_actual_unknown(label, reason)
            target_acc.mark_subscription_unknown(label, "ci_subscription_usage_unknown")

        # 2. Equivalent API / runner rate estimate (Actions default rates apply ONLY to GitHub Actions!)
        explicit_rate = (
            _to_nonneg_decimal(meta["rate_per_minute"], f"ci_billing[{cid}].rate_per_minute")
            if (meta and meta.get("rate_per_minute") is not None)
            else None
        )
        if explicit_rate is not None:
            rate = explicit_rate
            est_src = "private_ci_billing"
        elif is_actions:
            rate = ci_cfg["rates_per_minute"].get(runner_os)
            est_src = "private_pricing_config"
        else:
            rate = None
            est_src = "private_ci_billing"
        if billable_min is not None and rate is not None:
            est = Decimal(billable_min) * rate
            target_acc.add_estimate(est, est, est, basis="ci_runner_rate", source=est_src)
        else:
            if not is_actions and explicit_rate is None:
                reason = "external_ci_app_rate_unknown"
            elif billable_min is None:
                reason = "ci_duration_unavailable"
            else:
                reason = "ci_runner_os_or_rate_unknown"
            target_acc.add_estimate_unknown(label, reason)

    for (_sha, _name, _app), runs in sorted(groups.items()):
        ordered = sorted(runs, key=_run_sort_key)
        for earlier in ordered[:-1]:
            if _is_int(earlier.get("id")):
                consumed_ci_ids.add(int(earlier["id"]))
            # Skipped check runs performed no work and must not inflate retry-event counts.
            if str(earlier.get("conclusion") or "").lower() != "skipped":
                rerun_attempts += 1
            _charge_run(earlier, retries_acc, f"ci_rerun:{earlier.get('id')}")
        final_run = ordered[-1]
        if _is_int(final_run.get("id")):
            consumed_ci_ids.add(int(final_run["id"]))
        effective_runs += 1
        _charge_run(final_run, ci_acc, f"ci_run:{final_run.get('id')}")

    # Reconcile status-only CI references: never collapse with a check run by SHA+name alone without a proven shared producer!
    status_only_ci_count = 0
    seen_status_keys: set[tuple[str, str, str]] = set()
    for sref in status_ci_refs:
        sha_k = str(sref.get("head_sha") or "")
        ctx = str(sref.get("context") or sref.get("name") or UNKNOWN)
        app_k = str(sref.get("app") or "").strip().lower()
        sk_with_app = (sha_k, ctx.lower(), app_k)
        if (app_k and sk_with_app in check_run_name_keys) or sk_with_app in seen_status_keys:
            continue
        seen_status_keys.add(sk_with_app)
        status_only_ci_count += 1
        label = f"ci_status:{_safe_token(ctx)}"
        ci_acc.add_actual_unknown(label, "status_only_ci_billing_unknown")
        ci_acc.add_estimate_unknown(label, "status_only_ci_duration_unknown")
        ci_acc.mark_subscription_unknown(label, "status_only_ci_subscription_unknown")

    # Reconcile unmatched private ci_billing_map rows instead of silently dropping known spend!
    unmatched_ci_billing_rows = 0
    for cid, meta in sorted(ci_billing_map.items()):
        if cid in consumed_ci_ids or cid in cutoff_excluded_ci_ids:
            continue
        row_dt = _parse_ts(meta.get("started_at") or meta.get("occurred_at"))
        if cutoff_dt is not None and row_dt is not None and row_dt > cutoff_dt:
            post_merge_excluded += 1
            continue
        unmatched_ci_billing_rows += 1
        label = f"ci_unmatched:{cid}"
        explicit_usd = (
            _to_nonneg_decimal(meta["actual_usd"], f"ci_billing[{cid}].actual_usd")
            if meta.get("actual_usd") is not None
            else None
        )
        bmin = (
            _to_nonneg_int(meta["billable_minutes"], f"ci_billing[{cid}].billable_minutes")
            if meta.get("billable_minutes") is not None
            else None
        )
        if bmin is not None:
            total_billable_minutes += bmin
            used_private_ci_minutes = True
        if explicit_usd is not None and explicit_usd > 0:
            ci_acc.add_actual(explicit_usd, "private_ci_billing")
            if str(meta.get("billing_mode") or UNKNOWN).strip().lower() in (UNKNOWN, "subscription"):
                ci_acc.mark_subscription_unknown(label, "ci_subscription_usage_unknown")
        else:
            ci_acc.add_actual_unknown(label, "unmatched_ci_billing_row")
            ci_acc.mark_subscription_unknown(label, "ci_subscription_usage_unknown")
        gap_rsn = "unmatched_ci_billing_cutoff_unverified" if (cutoff_dt is not None and row_dt is None) else "unmatched_ci_billing_row"
        ci_acc.add_estimate_unknown(label, gap_rsn)
        ci_acc.add_unknown(label, gap_rsn)

    ci_acc.counts = {
        "effective_ci_runs": effective_runs,
        "external_ci_runs": external_ci_runs,
        "status_only_ci_refs": status_only_ci_count,
        "unmatched_ci_billing_rows": unmatched_ci_billing_rows,
        "post_merge_excluded_runs": post_merge_excluded,
        "clock_skew_runs": clock_skew_runs,
        "total_wall_seconds": float(total_wall_seconds.quantize(Decimal("0.001"), rounding=ROUND_HALF_UP)),
        "total_billable_minutes": total_billable_minutes,
        "billable_minutes_private": used_private_ci_minutes,
        "repo_private": repo_private if isinstance(repo_private, bool) else UNKNOWN,
    }
    return {"ci_rerun_attempts": rerun_attempts}


# ---------------------------------------------------------------------------
# Totals aggregation, missing_data propagation & record assembly
# ---------------------------------------------------------------------------

def _account_amortized_benchmark(
    benchmark_upkeep: dict[str, Any] | None,
    billing_cfg: dict[str, Any],
    amortization_prs: int | None,
    bench_acc: CategoryAccumulator,
) -> None:
    """Amortize benchmark upkeep costs across an explicit PR denominator without conflating estimates and invoices."""
    if amortization_prs is not None:
        if not _is_int(amortization_prs) or amortization_prs < 1 or amortization_prs > MAX_COUNT_VALUE:
            raise CostError("invalid_amortization_prs", "amortization_prs must be a positive integer")
    cfg_bu = billing_cfg.get("benchmark_upkeep") or {}
    cfg_prs = cfg_bu.get("amortization_prs")
    if amortization_prs is not None and cfg_prs is not None and amortization_prs != cfg_prs:
        raise CostError("conflicting_amortization_prs", "CLI --amortization-prs conflicts with billing_config.benchmark_upkeep.amortization_prs")
    eff_prs = amortization_prs if amortization_prs is not None else cfg_prs
    denom_from_private = (amortization_prs is None and cfg_prs is not None)

    # Subscription usage uncertainty depends on upkeep evidence availability, NOT on whether an amortization denominator was supplied!
    if benchmark_upkeep is None:
        bench_acc.mark_subscription_unknown("benchmark_upkeep", "benchmark_upkeep_subscription_not_recorded")
    elif not benchmark_upkeep["active_agent_effort_recorded"] or benchmark_upkeep["reports_with_unknown_total"] > 0:
        bench_acc.mark_subscription_unknown("benchmark_upkeep", "benchmark_upkeep_subscription_not_recorded")

    if benchmark_upkeep is None and not cfg_bu:
        bench_acc.add_actual_unknown("benchmark_upkeep", "benchmark_upkeep_not_supplied")
        bench_acc.add_estimate_unknown("benchmark_upkeep", "benchmark_upkeep_not_supplied")
        bench_acc.counts = {
            "upkeep_supplied": False,
            "amortization_prs": eff_prs,
            "amortization_prs_private": denom_from_private,
        }
        return

    if eff_prs is None:
        bench_acc.add_actual_unknown("benchmark_upkeep", "amortization_denominator_not_supplied")
        bench_acc.add_estimate_unknown("benchmark_upkeep", "amortization_denominator_not_supplied")
        bench_acc.counts = {
            "upkeep_supplied": benchmark_upkeep is not None,
            "amortization_prs": None,
            "amortization_prs_private": False,
        }
        return

    denom = Decimal(eff_prs)
    # 1. Actual incremental spend (requires explicit private billing invoice/ledger; never fabricated from benchmark estimates!)
    if cfg_bu.get("actual_usd") is not None:
        per_pr_act = cfg_bu["actual_usd"] / denom
        bench_acc.add_actual(per_pr_act, "private_billing_config")
        if not cfg_bu.get("includes_active_effort", False):
            bench_acc.add_actual_unknown("benchmark_upkeep_effort", "active_agent_effort_unrecorded")
    else:
        bench_acc.add_actual_unknown("benchmark_upkeep", "benchmark_upkeep_invoice_not_provided")

    # 2. Equivalent API / historical inference estimate from toolkit benchmark-upkeep --format json
    est_source = "private_pricing_config" if denom_from_private else "benchmark_upkeep_json"
    if benchmark_upkeep is not None:
        n_k = benchmark_upkeep["reports_with_known_total"]
        n_p = benchmark_upkeep["reports_with_partial_total"]
        n_u = benchmark_upkeep["reports_with_unknown_total"]
        tot_rec = (benchmark_upkeep["known_estimated_usd"] or Decimal("0")) + (benchmark_upkeep["partial_recorded_usd"] or Decimal("0"))
        if n_k + n_p > 0:
            per_pr_est = tot_rec / denom
            bench_acc.add_estimate(
                per_pr_est,
                per_pr_est,
                per_pr_est,
                basis="benchmark_upkeep_amortized",
                source=est_source,
                pricing_digest=benchmark_upkeep["upkeep_digest"],
            )
            if n_p > 0:
                bench_acc.add_estimate_unknown("benchmark_inference_partial", "benchmark_upkeep_partial_reports", str(n_p))
            if n_u > 0:
                bench_acc.add_estimate_unknown("benchmark_inference_unknown", "benchmark_upkeep_unknown_reports", str(n_u))
        elif n_u > 0:
            bench_acc.add_estimate_unknown("benchmark_inference", "benchmark_upkeep_inference_unknown", str(n_u))
        else:
            bench_acc.add_estimate(
                Decimal("0"),
                Decimal("0"),
                Decimal("0"),
                basis="benchmark_upkeep_amortized",
                source=est_source,
                pricing_digest=benchmark_upkeep["upkeep_digest"],
            )
        if not benchmark_upkeep["active_agent_effort_recorded"]:
            bench_acc.add_estimate_unknown("benchmark_upkeep_effort", "active_agent_effort_unrecorded")
            bench_acc.mark_subscription_unknown("benchmark_upkeep", "benchmark_upkeep_subscription_not_recorded")
        elif n_u > 0:
            bench_acc.mark_subscription_unknown("benchmark_upkeep", "benchmark_upkeep_subscription_not_recorded")
        bench_acc.counts = {
            "upkeep_supplied": True,
            "amortization_prs": eff_prs,
            "amortization_prs_private": denom_from_private,
            "upkeep_revision": benchmark_upkeep["revision"],
            "upkeep_digest": benchmark_upkeep["upkeep_digest"],
            "reports_total": benchmark_upkeep["reports_total"],
            "reports_with_known_total": n_k,
            "reports_with_partial_total": n_p,
            "reports_with_unknown_total": n_u,
            "active_agent_effort_recorded": benchmark_upkeep["active_agent_effort_recorded"],
            "git_history_status": benchmark_upkeep["git_history_status"],
        }
    else:
        bench_acc.add_estimate_unknown("benchmark_upkeep", "benchmark_upkeep_not_supplied")
        bench_acc.counts = {
            "upkeep_supplied": False,
            "amortization_prs": eff_prs,
            "amortization_prs_private": denom_from_private,
        }


def _aggregate_totals(
    categories: dict[str, dict[str, Any]],
    *,
    active_keys: tuple[str, ...],
    direct_keys: tuple[str, ...] = DIRECT_CATEGORY_KEYS,
) -> dict[str, Any]:
    actual_usd = Decimal("0")
    actual_known = 0
    actual_unknown = 0
    actual_verified_zero = True
    actual_sources: set[str] = set()

    est_usd = Decimal("0")
    est_low = Decimal("0")
    est_high = Decimal("0")
    est_known = 0
    est_unknown = 0
    est_bases: set[str] = set()
    est_sources: set[str] = set()
    pricing_digests: set[str] = set()

    sub_observed = False
    sub_unknown = False
    sub_modes: set[str] = set()
    sub_requests = 0
    sub_tokens: dict[str, int] = {tf: 0 for tf in TOKEN_FIELDS}
    sub_has_tokens = False
    sub_tokens_private = False
    sub_runner_minutes = Decimal("0")
    sub_minutes_private = False
    sub_providers: set[str] = set()
    sub_plan_labels: set[str] = set()

    unknown_costs: list[dict[str, Any]] = []
    deferred_categories: list[str] = []

    for key, cat in categories.items():
        if key not in active_keys:
            if str(cat.get("status") or "").startswith("deferred"):
                deferred_categories.append(key)
            continue
        if cat.get("status") == "not_applicable":
            continue

        act = cat["actual_incremental_spend"]
        if act["status"] == "known" and act["usd"] is not None:
            v = Decimal(str(act["usd"]))
            actual_usd += v
            actual_known += 1
            if not act.get("verified_zero") or v > 0:
                actual_verified_zero = False
            actual_sources.update(act.get("sources") or [])
        elif act["status"] == "partial" and act["usd"] is not None:
            actual_usd += Decimal(str(act["usd"]))
            actual_known += 1
            actual_unknown += 1
            actual_verified_zero = False
            actual_sources.update(act.get("sources") or [])
        else:
            actual_unknown += 1
            actual_verified_zero = False

        est = cat["equivalent_api_estimate"]
        if est["status"] == "known" and est["usd"] is not None:
            est_usd += Decimal(str(est["usd"]))
            est_low += Decimal(str(est["usd_low"]))
            est_high += Decimal(str(est["usd_high"]))
            est_known += 1
            if est.get("basis"):
                est_bases.add(est["basis"])
            est_sources.update(est.get("sources") or [])
            pricing_digests.update(est.get("pricing_digests") or [])
        elif est["status"] == "partial" and est["usd"] is not None:
            est_usd += Decimal(str(est["usd"]))
            est_low += Decimal(str(est["usd_low"]))
            est_high += Decimal(str(est["usd_high"]))
            est_known += 1
            est_unknown += 1
            if est.get("basis"):
                est_bases.add(est["basis"])
            est_sources.update(est.get("sources") or [])
            pricing_digests.update(est.get("pricing_digests") or [])
        else:
            est_unknown += 1

        sub = cat["subscription_usage"]
        if sub["status"] in ("observed", "partial"):
            sub_observed = True
            if sub["status"] == "partial":
                sub_unknown = True
            sub_modes.update(sub.get("billing_modes") or [])
            sub_requests += int(sub.get("requests") or 0)
            if isinstance(sub.get("tokens"), dict):
                _add_token_dicts(sub_tokens, sub["tokens"])
                sub_has_tokens = True
                if sub.get("tokens_private"):
                    sub_tokens_private = True
            sub_runner_minutes += Decimal(str(sub.get("runner_minutes") or 0))
            if sub.get("minutes_private"):
                sub_minutes_private = True
            sub_providers.update(sub.get("providers") or [])
            sub_plan_labels.update(sub.get("plan_labels") or [])
        elif sub["status"] == UNKNOWN:
            sub_unknown = True

        for uc in (cat.get("unknown_components") or []):
            unknown_costs.append({
                "category": key,
                "component": uc["component"],
                "reason": uc["reason"],
                "detail": uc.get("detail"),
            })

    if actual_known == 0 and actual_unknown == 0:
        actual_status = "not_applicable"
        actual_out_usd: float | None = 0.0
    elif actual_known > 0 and actual_unknown == 0:
        actual_status = "known"
        actual_out_usd = _dec_to_float(actual_usd)
    elif actual_known > 0:
        actual_status = "partial"
        actual_out_usd = _dec_to_float(actual_usd)
    else:
        actual_status = UNKNOWN
        actual_out_usd = None

    if est_known == 0 and est_unknown == 0:
        est_status = "not_applicable"
        est_out_usd: float | None = 0.0
        est_out_lo: float | None = 0.0
        est_out_hi: float | None = 0.0
    elif est_known > 0 and est_unknown == 0:
        est_status = "known"
        est_out_usd = _dec_to_float(est_usd)
        est_out_lo = _dec_to_float(est_low, rounding=ROUND_FLOOR)
        est_out_hi = _dec_to_float(est_high, rounding=ROUND_CEILING)
    elif est_known > 0:
        est_status = "partial"
        est_out_usd = _dec_to_float(est_usd)
        est_out_lo = _dec_to_float(est_low, rounding=ROUND_FLOOR)
        est_out_hi = _dec_to_float(est_high, rounding=ROUND_CEILING)
    else:
        est_status = UNKNOWN
        est_out_usd = None
        est_out_lo = None
        est_out_hi = None

    sub_status = (
        "partial"
        if (sub_observed and sub_unknown)
        else ("observed" if sub_observed else (UNKNOWN if sub_unknown else "none"))
    )
    est_basis = None if not est_bases else (next(iter(est_bases)) if len(est_bases) == 1 else "mixed")
    direct_complete = True
    for dk in direct_keys:
        dcat = categories.get(dk)
        if not isinstance(dcat, dict):
            direct_complete = False
            break
        if dcat.get("status") == "not_applicable":
            continue
        if (
            dcat["actual_incremental_spend"]["status"] not in ("known", "not_applicable")
            or dcat["equivalent_api_estimate"]["status"] not in ("known", "not_applicable")
            or dcat["subscription_usage"]["status"] in (UNKNOWN, "partial")
            or bool(dcat.get("unknown_components"))
        ):
            direct_complete = False
            break

    overall_complete = (
        actual_status in ("known", "not_applicable")
        and est_status in ("known", "not_applicable")
        and not sub_unknown
        and not unknown_costs
        and not deferred_categories
    )

    return {
        "status": "known" if overall_complete else ("partial" if (actual_known > 0 or est_known > 0 or sub_observed) else UNKNOWN),
        "scope_a_categories_complete": direct_complete,
        "all_categories_complete": overall_complete,
        "deferred_categories": sorted(deferred_categories),
        "actual_incremental_spend": {
            "status": actual_status,
            "usd": actual_out_usd,
            "verified_zero": bool(
                actual_status in ("known", "not_applicable")
                and actual_usd == Decimal("0")
                and actual_verified_zero
            ),
            "sources": sorted(actual_sources),
        },
        "equivalent_api_estimate": {
            "status": est_status,
            "usd": est_out_usd,
            "usd_low": est_out_lo,
            "usd_high": est_out_hi,
            "basis": est_basis,
            "sources": sorted(est_sources),
            "pricing_digests": sorted(pricing_digests),
        },
        "subscription_usage": {
            "status": sub_status,
            "billing_modes": sorted(sub_modes),
            "requests": sub_requests,
            "tokens": dict(sub_tokens) if sub_has_tokens else None,
            "tokens_private": sub_tokens_private,
            "runner_minutes": float(sub_runner_minutes.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)),
            "minutes_private": sub_minutes_private,
            "providers": sorted(sub_providers),
            "plan_labels": sorted(sub_plan_labels),
        },
        "unknown_costs": unknown_costs,
    }


def _apply_invoice_override(acc: CategoryAccumulator, usd: Decimal) -> None:
    """Replace actual_incremental_spend plane with an explicit private invoice amount."""
    acc.applicable = True
    acc.actual_usd = usd
    acc.actual_known_count = 1
    acc.actual_unknown_count = 0
    acc.actual_verified_zero = (usd == Decimal("0"))
    acc.actual_sources = {"invoice_override"}
    acc.unknown_components = [
        u for u in acc.unknown_components
        if u["reason"] not in (
            "api_payg_invoice_not_provided",
            "local_ledger_zero_unverified",
            "provider_billing_mode_unknown",
            "provider_billing_mode_unknown_zero_unverified",
            "vendor_billing_mode_unknown",
            "subscription_marginal_spend_unseparated",
            "ci_runner_tier_or_plan_unknown",
            "ci_subscription_marginal_unverified",
            "ci_payg_billed_amount_not_provided",
            "external_ci_app_billing_unknown",
            "status_only_ci_billing_unknown",
        )
    ]
    acc._seen_unknown = {(u["component"], u["reason"], u["detail"]) for u in acc.unknown_components}


def _propagate_baseline_missing_data(
    baseline: dict[str, Any],
    author_acc: CategoryAccumulator,
    specialist_acc: CategoryAccumulator,
    hosted_acc: CategoryAccumulator,
    ci_acc: CategoryAccumulator,
    retries_acc: CategoryAccumulator,
) -> None:
    """Propagate real delivery-baseline.py missing_data fields so gaps never look complete."""
    for gap in (baseline.get("missing_data") or []):
        if not isinstance(gap, dict):
            continue
        sec = str(gap.get("section") or "")
        fld = str(gap.get("field") or "")
        rsn = _safe_token(gap.get("reason"), "unavailable")
        if sec == "authorship":
            comp = f"authorship_source:{_safe_token(fld)}"
            if "attempts" in fld:
                retries_acc.add_actual_unknown(comp, f"baseline_missing_{rsn}")
                retries_acc.add_estimate_unknown(comp, f"baseline_missing_{rsn}")
                retries_acc.mark_subscription_unknown(comp, f"baseline_missing_{rsn}")
                author_acc.add_actual_unknown(comp, f"baseline_missing_{rsn}")
                author_acc.add_estimate_unknown(comp, f"baseline_missing_{rsn}")
                author_acc.mark_subscription_unknown(comp, f"baseline_missing_{rsn}")
            elif "internal_review" in fld:
                specialist_acc.add_actual_unknown(comp, f"baseline_missing_{rsn}")
                specialist_acc.add_estimate_unknown(comp, f"baseline_missing_{rsn}")
                specialist_acc.mark_subscription_unknown(comp, f"baseline_missing_{rsn}")
                retries_acc.add_actual_unknown(comp, f"baseline_missing_{rsn}")
                retries_acc.add_estimate_unknown(comp, f"baseline_missing_{rsn}")
                retries_acc.mark_subscription_unknown(comp, f"baseline_missing_{rsn}")
            else:
                author_acc.add_actual_unknown(comp, f"baseline_missing_{rsn}")
                author_acc.add_estimate_unknown(comp, f"baseline_missing_{rsn}")
                author_acc.mark_subscription_unknown(comp, f"baseline_missing_{rsn}")
                if fld in ("pr_provenance_v1", "current", "revisions", "telemetry_status", "current.development", "current.development[]"):
                    specialist_acc.add_actual_unknown(comp, f"baseline_missing_{rsn}")
                    specialist_acc.add_estimate_unknown(comp, f"baseline_missing_{rsn}")
                    specialist_acc.mark_subscription_unknown(comp, f"baseline_missing_{rsn}")
                    retries_acc.add_actual_unknown(comp, f"baseline_missing_{rsn}")
                    retries_acc.add_estimate_unknown(comp, f"baseline_missing_{rsn}")
                    retries_acc.mark_subscription_unknown(comp, f"baseline_missing_{rsn}")
        elif sec == "review_evidence" and (
            fld in ("reviews", "comments", "central_reviewer", "at_merge_reconstruction")
            or fld.startswith("client:")
            or fld.startswith("comment:")
        ):
            comp = f"review_source:{_safe_token(fld)}"
            hosted_acc.add_actual_unknown(comp, f"baseline_missing_{rsn}")
            hosted_acc.add_estimate_unknown(comp, f"baseline_missing_{rsn}")
            hosted_acc.mark_subscription_unknown(comp, f"baseline_missing_{rsn}")
            retries_acc.add_actual_unknown(comp, f"baseline_missing_{rsn}")
            retries_acc.add_estimate_unknown(comp, f"baseline_missing_{rsn}")
            retries_acc.mark_subscription_unknown(comp, f"baseline_missing_{rsn}")
        elif sec == "verification" and (
            fld in ("check_runs", "prior_check_runs", "commit_statuses")
            or fld.startswith("check_runs:")
        ):
            comp = f"ci_source:{_safe_token(fld)}"
            ci_acc.add_actual_unknown(comp, f"baseline_missing_{rsn}")
            ci_acc.add_estimate_unknown(comp, f"baseline_missing_{rsn}")
            ci_acc.mark_subscription_unknown(comp, f"baseline_missing_{rsn}")
            retries_acc.add_actual_unknown(comp, f"baseline_missing_{rsn}")
            retries_acc.add_estimate_unknown(comp, f"baseline_missing_{rsn}")
            retries_acc.mark_subscription_unknown(comp, f"baseline_missing_{rsn}")
        elif sec == "revisions" and fld == "commits":
            author_acc.add_actual_unknown("revisions_commits", f"baseline_missing_{rsn}")
            author_acc.add_estimate_unknown("revisions_commits", f"baseline_missing_{rsn}")
            author_acc.mark_subscription_unknown("revisions_commits", f"baseline_missing_{rsn}")


def record_digest(record: dict[str, Any]) -> str:
    stable = {k: v for k, v in record.items() if k not in ("computed_at", "record_digest")}
    return _canonical_digest12(stable)


def build_cost_record(
    baseline: dict[str, Any],
    *,
    public_pricing: dict[str, Any] | None = None,
    billing_config: dict[str, Any] | None = None,
    ledger_rows: list[dict[str, Any]] | None = None,
    provenance_payload: dict[str, Any] | None = None,
    review_evidence: dict[str, Any] | None = None,
    ci_billing_map: dict[int, dict[str, Any]] | None = None,
    benchmark_upkeep: dict[str, Any] | None = None,
    amortization_prs: int | None = None,
    computed_at: str | None = None,
) -> dict[str, Any]:
    """Build a versioned private delivery_cost v1 record from a delivery_baseline v1 record."""
    if not isinstance(baseline, dict):
        raise CostError("invalid_baseline_record", "Baseline record must be a JSON object")
    if baseline.get("schema_version") != 1 or baseline.get("record_kind") != "delivery_baseline":
        raise CostError("unsupported_baseline_schema", "Expected delivery_baseline schema_version 1")

    repo_sec = baseline.get("repository") or {}
    pr_sec = baseline.get("pr") or {}
    repo = validate_repo_slug(repo_sec.get("repo"))
    number = _to_nonneg_int(pr_sec.get("number"), "pr.number")
    if number < 1:
        raise CostError("invalid_pr_number", "pr.number must be >= 1")
    pr_key = _normalize_pr_key(repo, number)

    pub_pricing = public_pricing if public_pricing is not None else normalize_pricing_table(None)
    bcfg = billing_config if billing_config is not None else normalize_billing_config(None)

    author_acc = CategoryAccumulator("author")
    specialist_acc = CategoryAccumulator("specialist")
    hosted_acc = CategoryAccumulator("hosted_review")
    retries_acc = CategoryAccumulator("retries")
    ci_acc = CategoryAccumulator("ci")

    local_res = _account_author_specialist_and_local_retries(
        baseline,
        ledger_rows or [],
        provenance_payload,
        bcfg,
        pub_pricing,
        author_acc,
        specialist_acc,
        retries_acc,
    )
    hosted_counts = _account_hosted_reviews_and_retries(
        baseline,
        review_evidence,
        bcfg["hosted_usage"].get(pr_key) or [],
        bcfg,
        pub_pricing,
        hosted_acc,
        retries_acc,
    )
    ci_counts = _account_ci_and_ci_retries(
        baseline,
        ci_billing_map or {},
        bcfg,
        ci_acc,
        retries_acc,
    )
    retries_acc.counts = {
        "local_failed_attempts": local_res["local_failed_attempts"],
        "local_skipped_attempts": local_res["local_skipped_attempts"],
        "hosted_failed_attempts": hosted_counts["hosted_failed_attempts"],
        "hosted_skipped_attempts": hosted_counts["hosted_skipped_attempts"],
        "ci_rerun_attempts": ci_counts["ci_rerun_attempts"],
        "total_retry_events": (
            local_res["local_failed_attempts"]
            + hosted_counts["hosted_failed_attempts"]
            + ci_counts["ci_rerun_attempts"]
        ),
    }

    _propagate_baseline_missing_data(baseline, author_acc, specialist_acc, hosted_acc, ci_acc, retries_acc)

    # Reconcile explicit private invoice overrides without double-counting unseparated aggregates.
    overrides = bcfg["invoice_overrides"].get(pr_key) or {}
    unsep_roles: set[str] = local_res["author_unseparated_actual_roles"]
    if unsep_roles:
        overlapping = unsep_roles & set(overrides.keys())
        if overlapping and "author" not in overrides:
            raise CostError(
                "overlapping_invoice_override",
                "Cannot override specialist/retries actual spend while author holds unseparated PR aggregate spend without also overriding author with a disjoint amount.",
            )
        if "author" in overrides and not (unsep_roles <= set(overrides.keys())):
            raise CostError(
                "overlapping_invoice_override",
                "Overriding author actual spend alone would erase unseparated aggregate evidence for specialist/retries; supply disjoint overrides for all included roles.",
            )

    acc_map = {
        "author": author_acc,
        "specialist": specialist_acc,
        "hosted_review": hosted_acc,
        "retries": retries_acc,
        "ci": ci_acc,
    }
    for cat_name, inv_usd in overrides.items():
        _apply_invoice_override(acc_map[cat_name], inv_usd)

    bench_acc = CategoryAccumulator("amortized_benchmark")
    _account_amortized_benchmark(benchmark_upkeep, bcfg, amortization_prs, bench_acc)

    categories = {
        "author": author_acc.finalize(),
        "specialist": specialist_acc.finalize(),
        "hosted_review": hosted_acc.finalize(),
        "retries": retries_acc.finalize(),
        "ci": ci_acc.finalize(),
        "amortized_benchmark": bench_acc.finalize(),
    }

    totals = _aggregate_totals(categories, active_keys=ALL_CATEGORY_KEYS, direct_keys=DIRECT_CATEGORY_KEYS)

    now_iso = _fmt_ts(_parse_ts(computed_at) or datetime.now(timezone.utc))
    auth_mode_out = _safe_token((baseline.get("authorship") or {}).get("authorship_mode"), UNKNOWN)
    record: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "record_kind": RECORD_KIND,
        "record_id": f"cost:v1:{pr_key}",
        "baseline_record_id": baseline.get("record_id") or f"delivery:v1:{pr_key}",
        "baseline_record_digest": baseline.get("record_digest"),
        "privacy_mode": "private",
        "computed_at": now_iso,
        "repository": {
            "repo": repo,
            "private": repo_sec.get("private") if isinstance(repo_sec.get("private"), bool) else UNKNOWN,
        },
        "pr": {
            "number": number,
            "state": _safe_token(pr_sec.get("state")),
            "authorship_mode": auth_mode_out,
            "head_sha": pr_sec.get("head_sha") if isinstance(pr_sec.get("head_sha"), str) and SHA_RE.fullmatch(pr_sec["head_sha"]) else None,
            "merged": bool(pr_sec.get("merged")),
            "merged_at": pr_sec.get("merged_at"),
        },
        "categories": categories,
        "totals": totals,
        "incomplete": bool(
            totals["unknown_costs"]
            or totals["actual_incremental_spend"]["status"] in (UNKNOWN, "partial")
            or totals["equivalent_api_estimate"]["status"] in (UNKNOWN, "partial")
            or bool(totals["deferred_categories"])
        ),
    }
    record["record_digest"] = record_digest(record)
    return record


# ---------------------------------------------------------------------------
# Fail-closed public-safe redaction barrier
# ---------------------------------------------------------------------------

def _redact_plane_dict(obj: dict[str, Any]) -> None:
    act = obj.get("actual_incremental_spend")
    if isinstance(act, dict):
        sources = set(act.get("sources") or [])
        has_private = bool(sources & PRIVATE_ACTUAL_SOURCES)
        if has_private:
            act["spend_observed"] = act.get("usd") is not None
            act["usd"] = None
            act["verified_zero"] = False
            act["redacted_private_billing"] = True
            act["sources"] = sorted((sources - PRIVATE_ACTUAL_SOURCES) | {"redacted_private_source"})
        else:
            act["redacted_private_billing"] = False

    est = obj.get("equivalent_api_estimate")
    if isinstance(est, dict):
        sources = set(est.get("sources") or [])
        has_private = bool(sources & PRIVATE_ESTIMATE_SOURCES)
        if has_private:
            est["estimate_observed"] = est.get("usd") is not None
            est["usd"] = None
            est["usd_low"] = None
            est["usd_high"] = None
            est["redacted_private_billing"] = True
            est["pricing_digests"] = []
            est["sources"] = sorted((sources - PRIVATE_ESTIMATE_SOURCES) | {"redacted_private_source"})
        else:
            est["redacted_private_billing"] = False

    sub = obj.get("subscription_usage")
    if isinstance(sub, dict):
        if sub.get("plan_labels"):
            sub["plan_labels"] = []
            sub["plan_labels_redacted"] = True
        else:
            sub["plan_labels_redacted"] = False
        if sub.get("tokens_private"):
            sub["tokens"] = None
            sub["tokens_redacted"] = True
        else:
            sub["tokens_redacted"] = False
        if sub.get("minutes_private"):
            sub["runner_minutes"] = None
            sub["minutes_redacted"] = True
        else:
            sub["minutes_redacted"] = False
        sub.pop("tokens_private", None)
        sub.pop("minutes_private", None)

    counts = obj.get("counts")
    if isinstance(counts, dict) and counts.get("billable_minutes_private"):
        counts["total_billable_minutes"] = None
        counts["billable_minutes_redacted"] = True
        counts.pop("billable_minutes_private", None)
    elif isinstance(counts, dict) and "billable_minutes_private" in counts:
        counts["billable_minutes_redacted"] = False
        counts.pop("billable_minutes_private", None)
    if isinstance(counts, dict) and counts.get("amortization_prs_private"):
        counts["amortization_prs"] = None
        counts["amortization_prs_redacted"] = True
        counts.pop("amortization_prs_private", None)
    elif isinstance(counts, dict) and "amortization_prs_private" in counts:
        counts["amortization_prs_redacted"] = False
        counts.pop("amortization_prs_private", None)


def _assert_no_privacy_leak(value: Any, path: str = "root") -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            if has_privacy_leak(k):
                raise CostError("privacy_leak_blocked", f"Blocked sensitive key at {path}")
            _assert_no_privacy_leak(v, f"{path}.{k}")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _assert_no_privacy_leak(item, f"{path}[{idx}]")
    elif isinstance(value, str):
        if has_privacy_leak(value):
            raise CostError("privacy_leak_blocked", f"Blocked sensitive string at {path}")


def to_public_safe(record: dict[str, Any]) -> dict[str, Any]:
    """Strip all private billing data, exact private tokens/USD/minutes, and plan labels; fail closed."""
    pub = deepcopy(record)
    pub["privacy_mode"] = "public_safe"
    for cat in (pub.get("categories") or {}).values():
        if isinstance(cat, dict) and "actual_incremental_spend" in cat:
            _redact_plane_dict(cat)
    if isinstance(pub.get("totals"), dict):
        _redact_plane_dict(pub["totals"])
    _assert_no_privacy_leak(pub)
    pub["record_digest"] = record_digest(pub)
    return pub


# ---------------------------------------------------------------------------
# Cohort rollups (4.3 Scope B)
# ---------------------------------------------------------------------------

def _rollup_plane_bucket(objs: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate one 4-plane bucket across PRs (category or totals) without ever conflating or leaking private planes."""
    act_sum = Decimal("0")
    act_known = act_partial = act_unknown = act_na = act_vzero = act_redacted = 0
    act_has_num = False

    est_sum = Decimal("0")
    est_lo = Decimal("0")
    est_hi = Decimal("0")
    est_known = est_partial = est_unknown = est_na = est_redacted = 0
    est_has_num = False

    sub_obs = sub_partial = sub_unknown = sub_none = 0
    sub_reqs = 0
    sub_mins = Decimal("0")
    sub_mins_redacted = False
    sub_tokens: dict[str, int] = {tf: 0 for tf in TOKEN_FIELDS}
    sub_has_tokens = False
    sub_tokens_redacted = False

    for obj in objs:
        act = obj.get("actual_incremental_spend") or {}
        ast = str(act.get("status") or UNKNOWN)
        if ast == "known":
            act_known += 1
        elif ast == "partial":
            act_partial += 1
        elif ast == "not_applicable":
            act_na += 1
        else:
            act_unknown += 1
        if act.get("verified_zero"):
            act_vzero += 1
        if act.get("redacted_private_billing"):
            act_redacted += 1
        elif act.get("usd") is not None:
            act_sum += _to_nonneg_decimal(act["usd"], "rollup.actual_incremental_spend.usd")
            act_has_num = True

        est = obj.get("equivalent_api_estimate") or {}
        est_st = str(est.get("status") or UNKNOWN)
        if est_st == "known":
            est_known += 1
        elif est_st == "partial":
            est_partial += 1
        elif est_st == "not_applicable":
            est_na += 1
        else:
            est_unknown += 1
        if est.get("redacted_private_billing"):
            est_redacted += 1
        elif est.get("usd") is not None:
            est_sum += _to_nonneg_decimal(est["usd"], "rollup.equivalent_api_estimate.usd")
            lo_v = est.get("usd_low") if est.get("usd_low") is not None else est["usd"]
            hi_v = est.get("usd_high") if est.get("usd_high") is not None else est["usd"]
            est_lo += _to_nonneg_decimal(lo_v, "rollup.equivalent_api_estimate.usd_low")
            est_hi += _to_nonneg_decimal(hi_v, "rollup.equivalent_api_estimate.usd_high")
            est_has_num = True

        sub = obj.get("subscription_usage") or {}
        sst = str(sub.get("status") or "none")
        if sst == "observed":
            sub_obs += 1
        elif sst == "partial":
            sub_partial += 1
        elif sst == UNKNOWN:
            sub_unknown += 1
        else:
            sub_none += 1
        sub_reqs += _to_nonneg_int(sub.get("requests") if sub.get("requests") is not None else 0, "rollup.subscription_usage.requests")
        if sub.get("minutes_redacted"):
            sub_mins_redacted = True
        elif sub.get("runner_minutes") is not None:
            sub_mins += _to_nonneg_decimal(sub["runner_minutes"], "rollup.subscription_usage.runner_minutes")
        if sub.get("tokens_redacted"):
            sub_tokens_redacted = True
        elif isinstance(sub.get("tokens"), dict):
            for tf in TOKEN_FIELDS:
                if tf in sub["tokens"] and sub["tokens"][tf] is not None:
                    sub_tokens[tf] += _to_nonneg_int(sub["tokens"][tf], f"rollup.subscription_usage.tokens.{tf}")
            sub_has_tokens = True

    total_n = len(objs)
    if total_n == 0:
        act_status = "not_applicable"
        est_status = "not_applicable"
        sub_status = "none"
    else:
        if act_redacted > 0:
            act_status = "redacted"
        elif act_unknown == 0 and act_partial == 0:
            act_status = "not_applicable" if act_known == 0 else "known"
        elif act_known > 0 or act_partial > 0:
            act_status = "partial"
        else:
            act_status = UNKNOWN

        if est_redacted > 0:
            est_status = "redacted"
        elif est_unknown == 0 and est_partial == 0:
            est_status = "not_applicable" if est_known == 0 else "known"
        elif est_known > 0 or est_partial > 0:
            est_status = "partial"
        else:
            est_status = UNKNOWN

        if sub_mins_redacted or sub_tokens_redacted:
            sub_status = "redacted"
        elif (sub_obs > 0 or sub_partial > 0) and (sub_unknown > 0 or sub_partial > 0):
            sub_status = "partial"
        elif sub_obs > 0:
            sub_status = "observed"
        elif sub_unknown > 0:
            sub_status = UNKNOWN
        else:
            sub_status = "none"

    return {
        "actual_incremental_spend": {
            "status": act_status,
            "sum_known_and_partial_usd": None if (act_redacted > 0 or not act_has_num) else _dec_to_float(act_sum),
            "redacted_private_billing": act_redacted > 0,
            "known_pr_count": act_known,
            "partial_pr_count": act_partial,
            "unknown_pr_count": act_unknown,
            "not_applicable_pr_count": act_na,
            "verified_zero_pr_count": act_vzero,
            "redacted_pr_count": act_redacted,
        },
        "equivalent_api_estimate": {
            "status": est_status,
            "sum_known_and_partial_usd": None if (est_redacted > 0 or not est_has_num) else _dec_to_float(est_sum),
            "sum_usd_low": None if (est_redacted > 0 or not est_has_num) else _dec_to_float(est_lo, rounding=ROUND_FLOOR),
            "sum_usd_high": None if (est_redacted > 0 or not est_has_num) else _dec_to_float(est_hi, rounding=ROUND_CEILING),
            "redacted_private_billing": est_redacted > 0,
            "known_pr_count": est_known,
            "partial_pr_count": est_partial,
            "unknown_pr_count": est_unknown,
            "not_applicable_pr_count": est_na,
            "redacted_pr_count": est_redacted,
        },
        "subscription_usage": {
            "status": sub_status,
            "observed_pr_count": sub_obs,
            "partial_pr_count": sub_partial,
            "unknown_pr_count": sub_unknown,
            "none_pr_count": sub_none,
            "total_requests": sub_reqs,
            "tokens": None if (sub_tokens_redacted or not sub_has_tokens) else dict(sub_tokens),
            "tokens_redacted": sub_tokens_redacted,
            "total_runner_minutes": None if sub_mins_redacted else float(sub_mins.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)),
            "minutes_redacted": sub_mins_redacted,
        },
    }


def _rollup_records_group(group: list[dict[str, Any]]) -> dict[str, Any]:
    totals_objs: list[dict[str, Any]] = []
    for r in group:
        tot = r["totals"]
        if tot.get("deferred_categories"):
            # Legacy v1 records with deferred categories cannot report known/none totals across all 6 categories!
            t_adj = deepcopy(tot)
            for pkey in ("actual_incremental_spend", "equivalent_api_estimate"):
                pobj = t_adj.get(pkey)
                if isinstance(pobj, dict) and pobj.get("status") in ("known", "not_applicable"):
                    pobj["status"] = "partial" if pobj.get("usd") is not None and pobj.get("status") == "known" else UNKNOWN
            sub_obj = t_adj.get("subscription_usage")
            if isinstance(sub_obj, dict):
                if sub_obj.get("status") == "observed":
                    sub_obj["status"] = "partial"
                elif sub_obj.get("status") == "none":
                    sub_obj["status"] = UNKNOWN
            totals_objs.append(t_adj)
        else:
            totals_objs.append(tot)
    planes = _rollup_plane_bucket(totals_objs)
    unknown_cat_stub = {
        "actual_incremental_spend": {"status": UNKNOWN},
        "equivalent_api_estimate": {"status": UNKNOWN},
        "subscription_usage": {"status": UNKNOWN},
    }
    by_category: dict[str, dict[str, Any]] = {}
    for cat_key in ALL_CATEGORY_KEYS:
        cat_objs: list[dict[str, Any]] = []
        for r in group:
            c_entry = (r.get("categories") or {}).get(cat_key)
            if isinstance(c_entry, dict) and "actual_incremental_spend" in c_entry:
                cat_objs.append(c_entry)
            else:
                # Preserve missing or legacy deferred_4_3_b placeholder categories as unknown contributions!
                cat_objs.append(unknown_cat_stub)
        by_category[cat_key] = _rollup_plane_bucket(cat_objs)

    reason_counts: dict[str, int] = {}
    unknown_pr_count = 0
    for r in group:
        ucs = (r.get("totals") or {}).get("unknown_costs") or []
        cats = r.get("categories") or {}
        missing_or_deferred = [
            ck for ck in ALL_CATEGORY_KEYS
            if not (isinstance(cats.get(ck), dict) and "actual_incremental_spend" in cats[ck])
        ]
        deferred_list = list((r.get("totals") or {}).get("deferred_categories") or [])
        if ucs or missing_or_deferred or deferred_list:
            unknown_pr_count += 1
        for uc in ucs:
            rsn = str(uc.get("reason") or UNKNOWN)
            reason_counts[rsn] = reason_counts.get(rsn, 0) + 1
        for ck in sorted(set(missing_or_deferred) | set(deferred_list)):
            c_entry = cats.get(ck)
            rsn = "deferred_category" if (isinstance(c_entry, dict) and str(c_entry.get("status") or "").startswith("deferred")) or ck in deferred_list else "missing_category"
            reason_counts[rsn] = reason_counts.get(rsn, 0) + 1

    # Scope over-allocation check per upkeep cost pool using exact rational 1/N summation!
    amort_denoms: set[int] = set()
    amort_supplied_prs = 0
    amort_redacted_prs = 0
    pool_shares: dict[str, Fraction] = {}
    pool_check_unknown = False
    for r in group:
        bcat = (r.get("categories") or {}).get("amortized_benchmark") or {}
        bc = bcat.get("counts") if isinstance(bcat.get("counts"), dict) else {}
        if bc.get("amortization_prs_redacted"):
            amort_redacted_prs += 1
        if bc.get("upkeep_supplied") or bc.get("amortization_prs") is not None or bc.get("amortization_prs_redacted"):
            amort_supplied_prs += 1
            denom_val = bc.get("amortization_prs")
            if _is_int(denom_val) and int(denom_val) >= 1:
                amort_denoms.add(int(denom_val))
            pool_id = bc.get("upkeep_digest") if isinstance(bc.get("upkeep_digest"), str) and bc["upkeep_digest"] else None
            if bc.get("amortization_prs_redacted") or pool_id is None or not (_is_int(denom_val) and int(denom_val) >= 1):
                pool_check_unknown = True
            else:
                pool_shares[pool_id] = pool_shares.get(pool_id, Fraction(0)) + Fraction(1, int(denom_val))
    over_allocated: bool | None
    if any(share > 1 for share in pool_shares.values()):
        over_allocated = True
    elif pool_check_unknown:
        over_allocated = None
    else:
        over_allocated = False

    return {
        "pr_count": len(group),
        "complete_direct_pr_count": sum(1 for r in group if bool((r.get("totals") or {}).get("scope_a_categories_complete"))),
        "complete_all_pr_count": sum(1 for r in group if bool((r.get("totals") or {}).get("all_categories_complete"))),
        "unknown_cost_pr_count": unknown_pr_count,
        "unknown_reason_counts": dict(sorted(reason_counts.items())),
        "amortized_benchmark_summary": {
            "prs_with_amortization": amort_supplied_prs,
            "cost_pools_observed": sorted(pool_shares.keys()),
            "denominators_observed": sorted(amort_denoms),
            "denominators_redacted": amort_redacted_prs > 0,
            "amortized_share_exceeds_denominator": over_allocated,
        },
        **planes,
        "by_category": by_category,
    }


def _merge_state_bucket(rec: dict[str, Any]) -> str:
    pr = rec.get("pr") or {}
    if pr.get("merged"):
        return "merged"
    st = str(pr.get("state") or "").strip().lower()
    if st == "open":
        return "open"
    if st == "closed":
        return "closed_unmerged"
    return UNKNOWN


def build_cohort_rollup(
    records: list[dict[str, Any]],
    *,
    computed_at: str | None = None,
) -> dict[str, Any]:
    """Build a versioned cohort cost rollup from private OR public_safe delivery_cost v1 records."""
    if not isinstance(records, list):
        raise CostError("invalid_cost_records", "Rollup input must be a list of delivery_cost v1 records")
    seen_prs: set[str] = set()
    modes: set[str] = set()
    for idx, rec in enumerate(records):
        if not isinstance(rec, dict) or rec.get("schema_version") != SCHEMA_VERSION or rec.get("record_kind") != RECORD_KIND:
            raise CostError("invalid_cost_record", f"records[{idx}] must be a delivery_cost schema_version 1 object")
        if not isinstance(rec.get("totals"), dict) or not isinstance(rec.get("categories"), dict):
            raise CostError("invalid_cost_record", f"records[{idx}] requires totals and categories objects")
        pm = str(rec.get("privacy_mode") or "")
        if pm not in ("private", "public_safe"):
            raise CostError("invalid_cost_record", f"records[{idx}] has unsupported privacy_mode")
        modes.add(pm)
        repo = validate_repo_slug((rec.get("repository") or {}).get("repo"))
        num = _to_nonneg_int((rec.get("pr") or {}).get("number"), f"records[{idx}].pr.number")
        if num < 1:
            raise CostError("invalid_pr_number", f"records[{idx}].pr.number must be >= 1")
        pk = _normalize_pr_key(repo, num)
        if pk in seen_prs:
            raise CostError("duplicate_cost_record", f"Duplicate delivery_cost record in rollup: {pk}")
        seen_prs.add(pk)
    if len(modes) > 1:
        raise CostError("mixed_privacy_modes", "Cannot mix private and public_safe delivery_cost records in one rollup")
    privacy_mode = next(iter(modes)) if modes else "public_safe"

    by_repo_groups: dict[str, list[dict[str, Any]]] = {}
    by_auth_groups: dict[str, list[dict[str, Any]]] = {}
    by_state_groups: dict[str, list[dict[str, Any]]] = {}
    for rec in records:
        by_repo_groups.setdefault(rec["repository"]["repo"].lower(), []).append(rec)
        amode = _safe_token((rec.get("pr") or {}).get("authorship_mode"), UNKNOWN)
        by_auth_groups.setdefault(amode, []).append(rec)
        by_state_groups.setdefault(_merge_state_bucket(rec), []).append(rec)

    now_iso = _fmt_ts(_parse_ts(computed_at) or datetime.now(timezone.utc))
    rollup: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "record_kind": ROLLUP_RECORD_KIND,
        "privacy_mode": privacy_mode,
        "computed_at": now_iso,
        "overall": _rollup_records_group(records),
        "by_repository": {k: _rollup_records_group(by_repo_groups[k]) for k in sorted(by_repo_groups)},
        "by_authorship_mode": {k: _rollup_records_group(by_auth_groups[k]) for k in sorted(by_auth_groups)},
        "by_merge_state": {k: _rollup_records_group(by_state_groups[k]) for k in sorted(by_state_groups)},
    }
    _assert_no_privacy_leak(rollup)
    rollup["record_digest"] = record_digest(rollup)
    return rollup


def format_rollup_markdown(rollup: dict[str, Any]) -> str:
    ov = rollup["overall"]
    act = ov["actual_incremental_spend"]
    est = ov["equivalent_api_estimate"]
    sub = ov["subscription_usage"]
    sub_mins_str = "redacted" if sub.get("minutes_redacted") else f"{sub['total_runner_minutes']:.1f}m"
    lines = [
        f"# Delivery Cost Cohort Rollup (`v1`, `{rollup['privacy_mode']}`)",
        "",
        f"- **PRs:** {ov['pr_count']} (`complete_direct={ov['complete_direct_pr_count']}`, `complete_all={ov['complete_all_pr_count']}`, `with_unknowns={ov['unknown_cost_pr_count']}`)",
        f"- **Actual incremental spend:** {_fmt_usd(act.get('sum_known_and_partial_usd'), redacted=bool(act.get('redacted_private_billing')))} (`status={act['status']}`, `known={act['known_pr_count']}`, `partial={act['partial_pr_count']}`, `unknown={act['unknown_pr_count']}`)",
        f"- **Equivalent API estimate:** {_fmt_usd(est.get('sum_known_and_partial_usd'), redacted=bool(est.get('redacted_private_billing')))} (`status={est['status']}`, `known={est['known_pr_count']}`, `partial={est['partial_pr_count']}`, `unknown={est['unknown_pr_count']}`)",
        f"- **Subscription usage:** `{sub['total_requests']} req` / `{sub_mins_str}` (`status={sub['status']}`, `observed={sub['observed_pr_count']}`, `partial={sub['partial_pr_count']}`, `unknown={sub['unknown_pr_count']}`)",
        "",
        "## By Category",
        "",
        "| Category | Actual USD | Actual Status | Equiv. API Estimate | Estimate Status |",
        "| --- | --- | --- | --- | --- |",
    ]
    for cat_key in ALL_CATEGORY_KEYS:
        cb = ov["by_category"][cat_key]
        ca = cb["actual_incremental_spend"]
        ce = cb["equivalent_api_estimate"]
        lines.append(
            f"| `{cat_key}` "
            f"| {_fmt_usd(ca.get('sum_known_and_partial_usd'), redacted=bool(ca.get('redacted_private_billing')))} | `{ca['status']}` "
            f"| {_fmt_usd(ce.get('sum_known_and_partial_usd'), redacted=bool(ce.get('redacted_private_billing')))} | `{ce['status']}` |"
        )
    if rollup["by_repository"]:
        lines.extend(["", "## By Repository", "", "| Repository | PRs | Complete Direct | Actual USD | Equiv. API Estimate |", "| --- | ---: | ---: | --- | --- |"])
        for repo, rb in rollup["by_repository"].items():
            ra = rb["actual_incremental_spend"]
            re_ = rb["equivalent_api_estimate"]
            lines.append(
                f"| `{repo}` | {rb['pr_count']} | {rb['complete_direct_pr_count']} "
                f"| {_fmt_usd(ra.get('sum_known_and_partial_usd'), redacted=bool(ra.get('redacted_private_billing')))} "
                f"| {_fmt_usd(re_.get('sum_known_and_partial_usd'), redacted=bool(re_.get('redacted_private_billing')))} |"
            )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Markdown formatting & CLI
# ---------------------------------------------------------------------------

def _fmt_usd(val: float | None, *, redacted: bool = False) -> str:
    if redacted:
        return "`redacted (private)`"
    if val is None:
        return "`unknown`"
    return f"`${val:.4f}`"


def format_markdown(records: list[dict[str, Any]]) -> str:
    lines = [
        "# Delivery Cost Accounting (`v1`)",
        "",
        "| PR | Privacy | Status | Actual USD | Equiv. API Estimate | Subscription Usage | Unknown Components |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for rec in records:
        pr_label = f"`{rec['repository']['repo']}#{rec['pr']['number']}`"
        tot = rec["totals"]
        act = tot["actual_incremental_spend"]
        est = tot["equivalent_api_estimate"]
        sub = tot["subscription_usage"]
        if sub["status"] == "observed":
            mins = "redacted" if sub.get("minutes_redacted") else f"{sub['runner_minutes']:.1f}m"
            sub_str = f"`{sub['requests']} req / {mins}`"
        else:
            sub_str = f"`{sub['status']}`"
        lines.append(
            f"| {pr_label} | `{rec['privacy_mode']}` | `{tot['status']}` "
            f"| {_fmt_usd(act.get('usd'), redacted=bool(act.get('redacted_private_billing')))} (`{act['status']}`) "
            f"| {_fmt_usd(est.get('usd'), redacted=bool(est.get('redacted_private_billing')))} (`{est['status']}`) "
            f"| {sub_str} | `{len(tot.get('unknown_costs') or [])}` |"
        )
    return "\n".join(lines) + "\n"


def _load_baseline_records(path: Path) -> list[dict[str, Any]]:
    raw = read_json_or_jsonl(path, require_private=False)
    items = raw if isinstance(raw, list) else [raw]
    out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            raise CostError("invalid_baseline_record", f"Record {idx} must be a JSON object")
        repo = validate_repo_slug((item.get("repository") or {}).get("repo"))
        num = _to_nonneg_int((item.get("pr") or {}).get("number"), f"records[{idx}].pr.number")
        pk = _normalize_pr_key(repo, num)
        if pk in seen_ids:
            raise CostError("duplicate_baseline_record", f"Duplicate PR record in input: {pk}")
        seen_ids.add(pk)
        out.append(item)
    return out


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Compute versioned delivery cost records (4.3) with strict private-billing isolation."
    )
    p.add_argument("--records", required=True, help="Path to delivery-baseline.py v1 JSON or JSONL records.")
    p.add_argument("--pricing", help="Optional public token rate card JSON (compatible with pricing.json).")
    p.add_argument("--provenance", help="Optional public pr-provenance:v1 map JSON keyed by owner/repo#number.")
    p.add_argument("--review-evidence", help="Optional review-evidence.py JSON/JSONL records for full retry routes.")
    p.add_argument("--billing-config", help="Optional private 0600 billing config JSON.")
    p.add_argument("--local-ledger", help="Optional private 0600 pr-provenance.jsonl ledger.")
    p.add_argument("--ci-billing", help="Optional private 0600 CI runner billing JSON.")
    p.add_argument("--benchmark-upkeep", help="Optional toolkit benchmark-upkeep --format json (schema_version 1) report for amortized_benchmark.")
    p.add_argument("--amortization-prs", type=int, help="Explicit positive PR count denominator used to amortize benchmark upkeep costs.")
    p.add_argument("--private-output", help="Optional atomic 0600 output path inside a 0700 directory for full private records or rollup.")
    p.add_argument("--computed-at", help="Optional explicit UTC ISO-8601 timestamp for deterministic output.")
    p.add_argument(
        "--format",
        choices=("json", "jsonl", "markdown", "rollup", "rollup-markdown"),
        default="json",
        help="Stdout format (always public-safe).",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        baselines = _load_baseline_records(Path(args.records))
        pub_pricing = (
            normalize_pricing_table(read_json_or_jsonl(Path(args.pricing), require_private=False), source_kind="public")
            if args.pricing
            else normalize_pricing_table(None)
        )
        bcfg = (
            normalize_billing_config(read_json_or_jsonl(Path(args.billing_config), require_private=True))
            if args.billing_config
            else normalize_billing_config(None)
        )
        ledger_idx = (
            index_local_ledger(read_json_or_jsonl(Path(args.local_ledger), require_private=True))
            if args.local_ledger
            else {}
        )
        prov_idx = (
            index_provenance_map(read_json_or_jsonl(Path(args.provenance), require_private=False))
            if args.provenance
            else {}
        )
        rev_idx = (
            index_review_evidence(read_json_or_jsonl(Path(args.review_evidence), require_private=False))
            if args.review_evidence
            else {}
        )
        ci_idx = (
            index_ci_billing(read_json_or_jsonl(Path(args.ci_billing), require_private=True))
            if args.ci_billing
            else {}
        )
        bench_upkeep = (
            normalize_benchmark_upkeep(read_json_or_jsonl(Path(args.benchmark_upkeep), require_private=False))
            if args.benchmark_upkeep
            else None
        )

        private_records: list[dict[str, Any]] = []
        public_records: list[dict[str, Any]] = []
        for base in baselines:
            pr_key = _normalize_pr_key(base["repository"]["repo"], base["pr"]["number"])
            priv = build_cost_record(
                base,
                public_pricing=pub_pricing,
                billing_config=bcfg,
                ledger_rows=ledger_idx.get(pr_key),
                provenance_payload=prov_idx.get(pr_key),
                review_evidence=rev_idx.get(pr_key),
                ci_billing_map=ci_idx.get(pr_key),
                benchmark_upkeep=bench_upkeep,
                amortization_prs=args.amortization_prs,
                computed_at=args.computed_at,
            )
            _assert_no_privacy_leak(priv)
            private_records.append(priv)
            public_records.append(to_public_safe(priv))

        is_rollup = args.format in ("rollup", "rollup-markdown")
        if args.private_output:
            if is_rollup:
                out_payload: Any = build_cohort_rollup(private_records, computed_at=args.computed_at)
            else:
                out_payload = private_records[0] if len(private_records) == 1 else private_records
            write_private_json(Path(args.private_output), out_payload)

        if args.format == "rollup-markdown":
            pub_rollup = build_cohort_rollup(public_records, computed_at=args.computed_at)
            sys.stdout.write(format_rollup_markdown(pub_rollup))
        elif args.format == "rollup":
            pub_rollup = build_cohort_rollup(public_records, computed_at=args.computed_at)
            sys.stdout.write(json.dumps(pub_rollup, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
        elif args.format == "markdown":
            sys.stdout.write(format_markdown(public_records))
        elif args.format == "jsonl":
            for rec in public_records:
                sys.stdout.write(json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
        else:
            payload: Any = public_records[0] if len(public_records) == 1 else public_records
            sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
        return 0
    except (CostError, RecursionError, OSError) as err:
        code = err.code if isinstance(err, CostError) else type(err).__name__.lower()
        sys.stderr.write(f"delivery-cost error: {code}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
