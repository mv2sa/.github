// GitHub API fixture for one invocation of an embedded workflow script.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { state, script, context, fault, change, publisher } = JSON.parse(fs.readFileSync(0, 'utf8'));
const { pr, repository } = state;
const effects = [], outputs = {}, notices = [], calls = {};
let targetError = null;

const SystemDate = Date;
global.Date = class extends SystemDate {
  constructor(...args) { super(...(args.length ? args : [state.now])); }
  static now() { return state.now; }
};
const stamp = () => {
  state.now += 1000;
  return { id: ++state.nextId, created_at: new Date().toISOString() };
};
const bot = { login: publisher, type: 'Bot' };
const checkTarget = (method, args, numberField) => {
  if (`${args.owner}/${args.repo}` !== repository.full_name) {
    targetError ??= `Unexpected repository for ${method}: ${args.owner}/${args.repo}`;
  } else if (numberField && args[numberField] !== pr.number) {
    targetError ??= `Unexpected PR number for ${method}: ${args[numberField]}`;
  }
  if (targetError) throw new Error(targetError);
};
const api = (name, handle, numberField) => async (args) => {
  checkTarget(name, args, numberField);
  const count = calls[name] = (calls[name] || 0) + 1;
  if (change?.method === name && change.at === count) {
    Object.assign(pr, change.pr);
    if (change.label) {
      pr.labels.push({ name: change.label });
      state.timeline.push({ ...stamp(), event: 'labeled', label: { name: change.label },
        actor: { login: 'mv2sa', type: 'User' } });
    }
  }
  if (fault?.method === name && (fault.at == null || fault.at === count)) {
    throw Object.assign(new Error(`simulated ${name} HTTP ${fault.status}`), { status: fault.status });
  }
  // Network responses are copies. Changing a previously read object cannot
  // mutate GitHub state, and only state crosses the next process boundary.
  return structuredClone(await handle(args));
};
const labelEvent = (event, name) => {
  state.timeline.push({ ...stamp(), event, label: { name }, actor: bot });
};
const github = {
  paginate: async (endpoint, args) => {
    if (typeof endpoint === 'function') return endpoint(args);
    assert.equal(endpoint, 'GET /repos/{owner}/{repo}/rules/branches/{branch}');
    checkTarget(endpoint, args);
    return state.rules;
  },
  graphql: async (_query, args) => {
    checkTarget('graphql', args, 'number');
    return { repository: { pullRequest: { closingIssuesReferences: { totalCount: 0 } } } };
  },
  rest: {
    pulls: {
      get: api('pulls.get', () => ({ data: pr }), 'pull_number'),
      list: api('pulls.list', () => pr.state === 'open' ? [pr] : []),
      listFiles: api('pulls.listFiles', () => state.files, 'pull_number'),
      listReviews: api('pulls.listReviews', () => state.reviews, 'pull_number'),
      createReview: api('pulls.createReview', ({ event, commit_id, body }) => {
        const { id, created_at } = stamp();
        state.reviews.push({ id, user: bot, commit_id, body, state: 'COMMENTED', submitted_at: created_at });
        effects.push(['review', event, commit_id]);
      }, 'pull_number'),
    },
    issues: {
      getLabel: api('issues.getLabel', () => ({ data: {} })),
      listEvents: api('issues.listEvents', () => state.timeline, 'issue_number'),
      listEventsForTimeline: api('issues.listEventsForTimeline', () => state.timeline, 'issue_number'),
      listComments: api('issues.listComments', () => state.comments, 'issue_number'),
      getComment: api('issues.getComment', ({ comment_id }) => {
        const data = state.comments.find(c => c.id === comment_id);
        if (!data) throw Object.assign(new Error('comment unavailable'), { status: 404 });
        return { data };
      }),
      createComment: api('issues.createComment', ({ body }) => {
        const entry = stamp();
        const data = { ...entry, updated_at: entry.created_at, body, user: bot };
        state.comments.push(data);
        state.timeline.push({ ...entry, event: 'commented', actor: bot });
        effects.push(['comment', data.id]);
        return { data };
      }, 'issue_number'),
      updateComment: api('issues.updateComment', ({ comment_id, body }) => {
        const comment = state.comments.find(c => c.id === comment_id);
        assert.ok(comment, 'updates require an existing comment');
        comment.body = body;
        comment.updated_at = new Date().toISOString();
        effects.push(['edit', comment_id]);
      }),
      deleteComment: api('issues.deleteComment', ({ comment_id }) => {
        state.comments = state.comments.filter(c => c.id !== comment_id);
        effects.push(['delete', comment_id]);
      }),
      addLabels: api('issues.addLabels', ({ labels }) => {
        for (const name of labels) {
          effects.push(['label+', name]);
          if (pr.labels.some(label => label.name === name)) continue;
          pr.labels.push({ name });
          labelEvent('labeled', name);
        }
      }, 'issue_number'),
      removeLabel: api('issues.removeLabel', ({ name }) => {
        effects.push(['label-', name]);
        if (!pr.labels.some(label => label.name === name)) return;
        pr.labels = pr.labels.filter(label => label.name !== name);
        labelEvent('unlabeled', name);
      }, 'issue_number'),
    },
    repos: {
      get: api('repos.get', () => ({ data: repository })),
      getBranch: api('repos.getBranch', () => ({ data: {
        protected: true, commit: { sha: pr.base.sha }, protection: { required_status_checks: { contexts: [] } },
      } })),
      getContent: api('repos.getContent', () => ({ data: [
        { path: '.github/workflows', type: 'dir', sha: state.workflowTree },
      ] })),
      getCollaboratorPermissionLevel: api('repos.getCollaboratorPermissionLevel', ({ username }) => ({ data: {
        permission: state.permissions[username] || 'none',
      } })),
      compareCommitsWithBasehead: api('repos.compareCommitsWithBasehead', ({ basehead }) => {
        assert.equal(basehead, `${pr.base.sha}...${pr.head.sha}`);
        return { data: { base_commit: { sha: pr.base.sha }, merge_base_commit: { sha: pr.base.sha }, files: state.files } };
      }),
      listCommitStatusesForRef: api('repos.listCommitStatusesForRef', ({ ref }) => state.statuses.filter(s => s.sha === ref)),
      createCommitStatus: api('repos.createCommitStatus', (args) => {
        state.statuses.push({ ...stamp(), ...args, creator: bot });
        effects.push(['status', args.context, args.sha, args.state]);
      }),
    },
    actions: {
      createWorkflowDispatch: api('actions.createWorkflowDispatch', ({ workflow_id, ref, inputs, ...target }) => {
        checkTarget('actions.createWorkflowDispatch inputs', { ...target, number: Number(inputs['pr-number']) }, 'number');
        effects.push(['dispatch', workflow_id, ref, inputs]);
      }),
    },
  },
};

const core = {
  setOutput: (key, value) => { outputs[key] = value; },
  info: message => notices.push(message),
  notice: message => notices.push(message),
  warning: message => notices.push(message),
  setFailed: message => { throw new Error(message); },
};
const fetchChecks = async (url) => {
  assert.equal(url, `https://api.github.com/repos/${repository.full_name}/commits/${pr.head.sha}/check-runs?filter=all&per_page=100`);
  return { ok: true, json: async () => ({ check_runs: state.checks, total_count: state.checks.length }) };
};
const advanceClock = (callback, milliseconds) => {
  effects.push(['wait', milliseconds]);
  state.now += milliseconds;
  callback();
};
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
const step = new AsyncFunction('github', 'context', 'core', 'require', 'fetch', 'setTimeout', script);
step(github, context, core, require, fetchChecks, advanceClock).then(
  () => ({ error: null }),
  error => ({ error: error.message }),
).then(result => console.log(JSON.stringify({ ...result, error: targetError ?? result.error, state, effects, outputs, notices, calls })));
