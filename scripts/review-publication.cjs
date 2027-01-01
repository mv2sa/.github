function parseReviewResponse(raw, { expectedHead, baseRef }) {
  const lines = raw.replace(/\r\n/g, "\n").split("\n");
  const finalLine = lines.at(-1) || "";
  const metaMatch = /^\s*<!-- pr-review-meta (\{[^{}\n]*\}) -->\s*$/.exec(finalLine);
  if (!metaMatch) {
    throw new Error("Review output missing valid final <!-- pr-review-meta {...} --> line.");
  }

  const meta = JSON.parse(metaMatch[1]);
  if (meta.head !== expectedHead) {
    throw new Error(`Review metadata head '${meta.head}' does not match expected '${expectedHead}'.`);
  }
  if (meta.base !== undefined && meta.base !== baseRef) {
    throw new Error(`Review metadata base '${meta.base}' does not match expected '${baseRef}'.`);
  }
  if (!["approved", "needs-changes", "incomplete"].includes(meta.verdict)) {
    throw new Error(`Unsupported review verdict: ${JSON.stringify(meta.verdict)}`);
  }
  let coverage;
  if (meta.coverage === undefined) {
    if (meta.verdict === "approved") {
      throw new Error("Approved review verdict requires explicit coverage: 'COMPLETE'.");
    }
    coverage = "INCOMPLETE";
  } else if (typeof meta.coverage === "string" && ["COMPLETE", "INCOMPLETE"].includes(meta.coverage.toUpperCase())) {
    coverage = meta.coverage.toUpperCase();
  } else {
    throw new Error(`Unsupported review coverage: ${JSON.stringify(meta.coverage)}`);
  }
  if (meta.verdict === "approved" && coverage !== "COMPLETE") {
    throw new Error("Cannot issue 'approved' verdict when review coverage is INCOMPLETE.");
  }
  if (coverage === "INCOMPLETE" && meta.verdict !== "needs-changes") {
    meta.verdict = "incomplete";
  }
  if (typeof meta.tradeoff !== "boolean") {
    throw new Error(`Review metadata must include boolean 'tradeoff' (got ${JSON.stringify(meta.tradeoff)}).`);
  }
  if (typeof meta.needsEvidence !== "boolean") {
    throw new Error(`Review metadata must include boolean 'needsEvidence' (got ${JSON.stringify(meta.needsEvidence)}).`);
  }

  const displayVerdict = meta.verdict === "approved"
    ? "APPROVED"
    : meta.verdict === "needs-changes"
      ? "NEEDS_CHANGES"
      : "INCOMPLETE";
  if (!raw.includes(`**Verdict:** ${displayVerdict}`) && !raw.includes(`**Verdict: ${displayVerdict}**`)) {
    throw new Error(`Human-readable verdict does not match metadata '${displayVerdict}'.`);
  }
  const displayTradeoff = meta.tradeoff ? "REQUIRED" : "NONE";
  if (
    !raw.includes(`**Trade-off check:** ${displayTradeoff}`) &&
    !raw.includes(`**Trade-off check: ${displayTradeoff}**`)
  ) {
    throw new Error(`Human-readable Trade-off check does not match metadata '${displayTradeoff}'.`);
  }
  if (!raw.includes(`Reviewed HEAD: \`${expectedHead}\``)) {
    throw new Error(`Review comment does not identify Reviewed HEAD '${expectedHead}'.`);
  }
  return { meta, coverage, bodyWithoutMarker: lines.slice(0, -1).join("\n") };
}

function formatReviewedModelLine(prov) {
  const s = prov?.succeeded;
  if (!s || typeof s.provider !== "string" || typeof s.model !== "string") {
    throw new Error("Workflow review provenance missing succeeded model identity.");
  }
  const effort = typeof s.effort === "string" && s.effort ? s.effort : "unknown";
  const modelLabel = `\`${s.provider}/${s.model}\``;
  const attempts = Array.isArray(prov.attempts) ? prov.attempts : [];
  const succIdx = attempts.findIndex((a) => a && a.outcome === "succeeded");
  const preceding = succIdx >= 0 ? attempts.slice(0, succIdx) : attempts;
  const failedOrSkipped = preceding
    .filter((a) => a && a.outcome !== "succeeded")
    .map((a) => `\`${a.provider}/${a.model}\` [\`${a.failure_category || "unknown"}\`]`);
  if (failedOrSkipped.length > 0) {
    return `Reviewer model: ${modelLabel} (effort: \`${effort}\`; fallback after ${failedOrSkipped.join(", ")})`;
  }
  return `Reviewer model: ${modelLabel} (effort: \`${effort}\`)`;
}

function attachReviewProvenance({
  bodyWithoutMarker,
  findingStatus = "missing",
  reviewFindings = [],
  provenance,
  expectedHead,
  expectedBaseSha,
  baseRef,
  reviewRound,
  reviewMode,
  verdict,
  coverage = verdict === "incomplete" ? "INCOMPLETE" : "COMPLETE",
  tradeoff,
  sensitive = false,
  designTradeoff = undefined,
  needsEvidence,
  changedPathCount = null,
  sensitivePathCount = 0,
  copilotFallback = false,
  benchmarkMode = false,
  rotationMode = false,
  handledCommentId = 0,
  reviewedPaths = null,
  reviewedPathsStatus = "unknown_inspection_attestation",
}) {
  const s = provenance?.succeeded;
  if (!s || typeof s.provider !== "string" || typeof s.model !== "string") {
    throw new Error("Workflow review provenance missing succeeded model identity.");
  }
  // Disarm any LLM-emitted pr-review-provenance or pr-review-meta markers (prevents nested
  // reassembly and spoofing) and escape every unclosed `<!--` so an unterminated HTML
  // comment cannot swallow the workflow's trailing markers.
  const disarmed = bodyWithoutMarker
    .replace(/pr-review-(provenance|meta)/gi, "pr-review-$1-untrusted")
    .trimEnd();
  let stripped = "";
  let scanIdx = 0;
  while (scanIdx < disarmed.length) {
    const openIdx = disarmed.indexOf("<!--", scanIdx);
    if (openIdx < 0) {
      stripped += disarmed.slice(scanIdx);
      break;
    }
    const closeIdx = disarmed.indexOf("-->", openIdx + 4);
    if (closeIdx < 0) {
      stripped += `${disarmed.slice(scanIdx, openIdx)}&lt;!--`;
      scanIdx = openIdx + 4;
    } else {
      stripped += disarmed.slice(scanIdx, closeIdx + 3);
      scanIdx = closeIdx + 3;
    }
  }

  const modelLine = formatReviewedModelLine(provenance);
  const extraHeader = [];
  if (baseRef && expectedBaseSha) {
    extraHeader.push(`Reviewed base: \`${baseRef}\` (\`${expectedBaseSha}\`)`);
  }
  if (typeof changedPathCount === "number" && Number.isFinite(changedPathCount)) {
    const sensitiveNote = sensitivePathCount > 0 ? `, including ${sensitivePathCount} sensitive path(s)` : "";
    extraHeader.push(`Coverage: \`${coverage}\` (${changedPathCount} changed path(s)${sensitiveNote})`);
  } else if (coverage) {
    extraHeader.push(`Coverage: \`${coverage}\``);
  }
  extraHeader.push(modelLine);
  if (copilotFallback) {
    extraHeader.push("Trigger: automated fallback (GitHub Copilot was unable to review this revision)");
  } else if (benchmarkMode) {
    extraHeader.push("Trigger: blind benchmark (head-to-head vs GitHub Copilot)");
  }
  const headerLines = extraHeader.join("\n");
  const headAnchor = `Reviewed HEAD: \`${expectedHead}\``;
  const detailsIdx = stripped.indexOf("<details>");
  const searchEnd = detailsIdx >= 0 ? detailsIdx : stripped.length;
  const headIdx = stripped.slice(0, searchEnd).indexOf(headAnchor);
  let decorated = stripped;
  if (headIdx >= 0) {
    const lineEnd = stripped.indexOf("\n", headIdx);
    if (lineEnd >= 0) {
      decorated = `${stripped.slice(0, lineEnd)}\n${headerLines}${stripped.slice(lineEnd)}`;
    } else {
      decorated = `${stripped}\n${headerLines}`;
    }
  }

  const safeJson = (obj) => {
    const json = JSON.stringify(obj).replace(/-->/g, "--\\u003e");
    let out = "";
    let inString = false;
    let escaped = false;
    for (const char of json) {
      if (inString) {
        if (escaped) {
          out += char;
          escaped = false;
        } else if (char === "\\") {
          out += char;
          escaped = true;
        } else if (char === '"') {
          out += char;
          inString = false;
        } else if (char === "{") {
          out += "\\u007b";
        } else if (char === "}") {
          out += "\\u007d";
        } else {
          out += char;
        }
      } else {
        out += char;
        if (char === '"') inString = true;
      }
    }
    return out;
  };
  const provenancePayload = {
    schema_version: 1,
    trust: "platform_verified",
    head_sha: expectedHead,
    base_ref: baseRef,
    base_sha: expectedBaseSha,
    round: reviewRound,
    mode: reviewMode,
    verdict,
    coverage,
    ...(sensitive ? { sensitive: true } : {}),
    ...(copilotFallback
      ? { trigger: "copilot_fallback" }
      : benchmarkMode
        ? { trigger: "benchmark" }
        : rotationMode
          ? { trigger: "rotation" }
          : {}),
    ...(Number(handledCommentId) > 0 ? { handled_comment_id: Number(handledCommentId) } : {}),
    configured: Array.isArray(provenance.configured) ? provenance.configured : [],
    attempts: Array.isArray(provenance.attempts) ? provenance.attempts : [],
    succeeded: {
      provider: s.provider,
      model: s.model,
      effort: typeof s.effort === "string" && s.effort ? s.effort : "unknown",
    },
  };
  const provenanceMarker = `<!-- pr-review-provenance:v1 ${safeJson(provenancePayload)} -->`;
  const canonicalMetaFor = (includeReviewedPaths) => ({
    schemaVersion: 2,
    head: expectedHead,
    base: baseRef,
    baseSha: expectedBaseSha,
    verdict,
    coverage,
    tradeoff,
    ...(sensitive ? { sensitive: true, designTradeoff: Boolean(designTradeoff) } : {}),
    needsEvidence,
    ...(benchmarkMode ? { benchmark: true } : {}),
    round: reviewRound,
    mode: reviewMode,
    ...(includeReviewedPaths && reviewMode === "full" && Array.isArray(reviewedPaths)
      ? {
          reviewedPaths,
          reviewedPathsSource: "reviewer_inspection_attestation_v1",
        }
      : {}),
    ...(reviewMode === "full" && !includeReviewedPaths
      ? { reviewedPathsStatus: "unknown_size_limit" }
      : {}),
    ...(reviewMode === "full" && includeReviewedPaths && !Array.isArray(reviewedPaths)
      ? { reviewedPathsStatus }
      : {}),
    succeededModel: `${s.provider}/${s.model}`,
  });
  const canonicalMarkerFor = (includeReviewedPaths) =>
    `<!-- pr-review-meta ${safeJson(canonicalMetaFor(includeReviewedPaths))} -->`;
  const findingsMarkerFor = (status, findings) => `<!-- pr-review-findings:v1 ${safeJson({
    schema_version: 1,
    status,
    findings,
  })} -->`;
  const hasBlockingFinding = reviewFindings.some((finding) => ["P0", "P1"].includes(finding.severity));
  if (
    findingStatus === "present" &&
    ((verdict === "approved" && hasBlockingFinding) ||
      (verdict === "needs-changes" && !hasBlockingFinding))
  ) {
    findingStatus = "invalid";
    reviewFindings = [];
  }
  let canonicalMarker = canonicalMarkerFor(true);
  let suffix = `\n${provenanceMarker}\n${canonicalMarker}`;
  let findingsMarker = findingsMarkerFor(findingStatus, reviewFindings);
  let result = `${decorated}\n${findingsMarker}${suffix}`;
  if (Buffer.byteLength(result, "utf8") > 65_000) {
    // Preserve the verdict but omit bulky scope evidence and record unknown scope.
    canonicalMarker = canonicalMarkerFor(false);
    suffix = `\n${provenanceMarker}\n${canonicalMarker}`;
    result = `${decorated}\n${findingsMarker}${suffix}`;
  }
  if (Buffer.byteLength(result, "utf8") > 65_000) {
    // Keep the human-readable review and canonical verdict, but make oversized
    // structured evidence explicitly incomplete instead of exceeding GitHub's limit.
    findingsMarker = findingsMarkerFor("invalid", []);
    result = `${decorated}\n${findingsMarker}${suffix}`;
  }
  if (Buffer.byteLength(result, "utf8") > 65_000) {
    throw new Error("Review body exceeds the safe GitHub comment size after compacting finding evidence.");
  }
  return result;
}

module.exports = { attachReviewProvenance, parseReviewResponse };
