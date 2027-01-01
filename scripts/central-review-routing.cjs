const { createHash } = require('node:crypto');

const NOISE_FILE_RE = /(^|\/)(docs\/|__snapshots__\/|dist\/|build\/)|\.(md|snap|min\.js)$|(^|\/)(package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|Cargo\.lock|uv\.lock|poetry\.lock)$/i;
const TEST_DIRECTORY_RE = /(?:^|\/)(?:tests?|__tests__)\//i;
const TEST_FILE_RE = /(?:(?:^|\/)test_[^/]+\.py|_test\.go|\.(?:test|spec)\.[a-z0-9]+)$/i;
const STRICT_RISK_RE = /(^|\/)(?!(author|tokeni[sz]|secretar)[a-z]*)(auth|permissions|security|crypto|billing|migration|schema|database|concurrency|secret|token|oauth|rbac)/i;

function parseModelList(raw) {
  return String(raw || '').split(',').map((s) => s.trim()).filter(Boolean);
}

function parseThreshold(raw, fallback) {
  const n = Number(raw);
  const floored = Math.floor(n);
  return Number.isFinite(n) && floored >= 1 ? floored : fallback;
}

function parseBenchmarkPercent(raw) {
  const pct = Number(raw);
  return Number.isFinite(pct) && Math.floor(pct) >= 1 ? Math.min(100, Math.floor(pct)) : 0;
}

function isBenchmarkPr(slug, prNumber, percent) {
  if (percent <= 0) return false;
  if (percent >= 100) return true;
  const bucket = createHash('sha256').update(`${slug}#${prNumber}:benchmark`).digest().readUInt32BE(0) % 100;
  return bucket < percent;
}

function rotateArray(list, offset) {
  if (list.length <= 1) return [...list];
  const shift = ((offset % list.length) + list.length) % list.length;
  return [...list.slice(shift), ...list.slice(0, shift)];
}

function dedupJoin(lists) {
  const seen = new Set();
  const out = [];
  for (const list of lists) {
    for (const item of list) {
      if (!item || seen.has(item)) continue;
      seen.add(item);
      out.push(item);
    }
  }
  return out.join(',');
}

function parseReviewCommand(rawLine) {
  const line1 = String(rawLine || '/review').replace(/\r\n/g, '\n').split('\n')[0].trim().slice(0, 500);
  if (!/^\/review(?:[ \t]|$)/.test(line1)) return { commentBody: '/review', tierOverride: '' };
  const rest = line1.slice('/review'.length).trim();
  if (!rest) return { commentBody: '/review', tierOverride: '' };
  const tokens = rest.split(/[ \t]+/);
  let hasFull = false;
  let tierOverride = '';
  let idx = 0;
  while (idx < tokens.length && idx < 2) {
    const tok = tokens[idx].toLowerCase();
    if (!hasFull && tok === 'full') {
      hasFull = true;
      idx += 1;
    } else if (!tierOverride && tok === 'astra') {
      tierOverride = 'high';
      idx += 1;
    } else if (!tierOverride && tok === 'sol') {
      tierOverride = 'routine';
      idx += 1;
    } else {
      break;
    }
  }
  if (!tierOverride) return { commentBody: line1, tierOverride: '' };
  const remaining = tokens.slice(idx).join(' ').trim();
  const parts = ['/review'];
  if (hasFull) parts.push('full');
  if (remaining) parts.push(remaining);
  return { commentBody: parts.join(' '), tierOverride };
}

// A null result means the workflow needs to fetch the changed files.
function tierFromRequest(tierOverride, labels) {
  if (tierOverride === 'high') return { tier: 'high', reason: 'command:astra' };
  if (tierOverride === 'routine') return { tier: 'routine', reason: 'command:sol' };
  const highLabel = Array.isArray(labels)
    ? labels.find((l) => ['risk:high', 'security'].includes(String(l?.name || '').toLowerCase()))
    : null;
  return highLabel ? { tier: 'high', reason: `label:${highLabel.name}` } : null;
}

function tierFromFiles(files, lineThreshold, fileThreshold) {
  if (files.length >= 3000) return { tier: 'high', reason: 'files>=3000' };
  const isProdPath = (p) => Boolean(p) && !NOISE_FILE_RE.test(p) &&
    !TEST_DIRECTORY_RE.test(p) && !TEST_FILE_RE.test(p);
  const prodFiles = files.filter((f) => {
    const cur = String(f?.filename || '');
    const prev = String(f?.previous_filename || '');
    return isProdPath(cur) || isProdPath(prev);
  });
  const strictRisk = prodFiles.some((f) => {
    const cur = String(f?.filename || '');
    const prev = String(f?.previous_filename || '');
    return (isProdPath(cur) && STRICT_RISK_RE.test(cur)) ||
      (isProdPath(prev) && STRICT_RISK_RE.test(prev));
  });
  if (strictRisk) return { tier: 'high', reason: 'strict_risk_path' };
  const prodLines = prodFiles.reduce(
    (acc, f) => acc + Number(f.additions || 0) + Number(f.deletions || 0),
    0,
  );
  if (prodLines >= lineThreshold) {
    return { tier: 'high', reason: `prod_lines=${prodLines}>=${lineThreshold}` };
  }
  if (prodFiles.length >= fileThreshold) {
    return { tier: 'high', reason: `prod_files=${prodFiles.length}>=${fileThreshold}` };
  }
  return { tier: 'routine', reason: `prod_lines=${prodLines},prod_files=${prodFiles.length}` };
}

function orderModels(slug, prNumber, primary, fallback) {
  const offset = primary.length > 1
    ? createHash('sha256').update(`${slug}#${prNumber}`).digest().readUInt32BE(0) % primary.length
    : 0;
  return {
    models: dedupJoin([rotateArray(primary, offset), rotateArray(fallback, offset)]),
    delta_models: dedupJoin([rotateArray(primary, offset + 1), rotateArray(fallback, offset + 1)]),
  };
}

function parseRepoList(raw, ownerLower) {
  return new Set(
    String(raw || '')
      .split(/[,\n]/)
      .map((s) => s.trim())
      .filter(Boolean)
      .map((s) => (s.includes('/') ? s.toLowerCase() : `${ownerLower}/${s.toLowerCase()}`)),
  );
}

function isEligibleRepo(repo, { ownerLower, allowPrivate, allowSet, excludeSet, requestedRepo }) {
  if (!repo || repo.archived || repo.fork) return false;
  if (repo.private && !allowPrivate) return false;
  if (String(repo.owner?.login || '').toLowerCase() !== ownerLower) return false;
  const slug = String(repo.full_name || '').toLowerCase();
  if (allowSet.size > 0 && !allowSet.has(slug)) return false;
  if (excludeSet.has(slug)) return false;
  if (requestedRepo) return repo.name.toLowerCase() === requestedRepo.toLowerCase();
  return true;
}

module.exports = {
  isBenchmarkPr,
  isEligibleRepo,
  orderModels,
  parseBenchmarkPercent,
  parseModelList,
  parseRepoList,
  parseReviewCommand,
  parseThreshold,
  rotateArray,
  tierFromFiles,
  tierFromRequest,
};
