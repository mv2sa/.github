const COPILOT_LOGIN = 'copilot-pull-request-reviewer[bot]';

function isCopilotUser(user) {
  return user?.login === COPILOT_LOGIN || user?.login === 'Copilot';
}

// Classify submitted evidence for this head. No submitted result alone says
// nothing about eligibility: callers still need the ready/request history.
function copilotReviewState(reviews, head) {
  let result = 'unsubmitted';
  for (const review of reviews) {
    if (review?.user?.login !== COPILOT_LOGIN || review.commit_id !== head) continue;
    const state = String(review.state || '').toUpperCase();
    if (state === 'PENDING' || state === 'DISMISSED') continue;
    if (state !== 'COMMENTED' || !/^Copilot was unable to review this pull request\b/i.test(String(review.body || '').trim())) {
      return 'reviewed';
    }
    result = 'failed';
  }
  return result;
}

// This only fences automated requests. Historical records without baseSha
// can prevent another dispatch but cannot establish approval or coverage.
function hasLegacyReviewRecord(comments, trustedBots, pr) {
  return comments.some(comment => {
    if (!trustedBots.has(comment.user?.login)) return false;
    const text = String(comment.body || '').replace(/\r\n/g, '\n');
    const marker = text.match(/<!-- pr-review-(?:meta|advisory|attempt) (\{[^{}\n]*\}) -->\s*$/);
    if (!marker) return false;
    try {
      const record = JSON.parse(marker[1]);
      return record.head === pr.head.sha && record.base === pr.base.ref &&
        (!record.baseSha || record.baseSha === pr.base.sha);
    } catch {
      return false;
    }
  });
}

module.exports = { copilotReviewState, hasLegacyReviewRecord, isCopilotUser };
