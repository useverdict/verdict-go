import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  buildConformanceReport, shouldFailConformance, formatWorkflowAnnotation,
  renderJobSummary, renderConformanceComment, compareConformanceReports,
  parseConformanceReport, resolvePullRequest, upsertConformanceComment,
  findBaseline, readArtifact, COMMENT_MARKER, MAX_COMMENT_LENGTH,
} from './conformance-report.mjs';

test('partial results complete a target and appear in CI output', () => {
  const report = buildConformanceReport({mode:'smoke', elapsedMs:1000, suites:[{id:'level2-pg', label:'Postgres', requested:2, completed:2, targets:[{target:'go-sqlgen-inline', suiteId:'level2-pg', suiteLabel:'Postgres', requested:2, completed:2, passed:1, partial:1, failed:0, skipped:0}]}]});
  assert.equal(shouldFailConformance(report), false);
  assert.equal(report.totalPartial, 1);
  assert.match(formatWorkflowAnnotation(report), /^::notice/);
  assert.match(renderJobSummary(report, {}), /Partial/);
});

test('a passing seed becoming partial is a regression within its suite', async () => {
  const { compareConformanceReports } = await import('./conformance-report.mjs');
  const make = (passed, partial) => buildConformanceReport({mode:'smoke', suites:[{id:'level2-pg', label:'Postgres', requested:2, completed:2, targets:[{target:'inline', suiteId:'level2-pg', suiteLabel:'Postgres', requested:2, completed:2, passed, partial, failed:0, skipped:0}]}]});
  assert.equal(compareConformanceReports(make(1, 1), make(2, 0)).status, 'regressed');
});

test('workflow commands escape control characters and property punctuation', () => {
  const hostile = '%\n::error, a:b';
  const report = makeReport({ passed: 11, failed: 1, signatures: { [hostile]: 1 } });
  // Exercise title escaping independently of the parser's fixed mode enum.
  report.mode = hostile;
  assert.equal(formatWorkflowAnnotation(report),
    '::error title=Conformance (%25-%3A%3Aerror%2C a%3Ab)%3A Regressed (+1 new failed)::11 passed, 0 partial, 0 known failed, 1 new failed, 0 skipped in 0.0s; signatures: %25-::error, a:b (1).');
});

test('signatures distinguish targets with the same name in different suites', () => {
  const suite = (id) => ({id, label:id, requested:1, completed:1, targets:[{target:'shared', suiteId:id, suiteLabel:id, requested:1, completed:1, passed:0, partial:0, failed:1, skipped:0, signatures:{failure:1}}]});
  const report = buildConformanceReport({mode:'smoke', suites:[suite('one'), suite('two')]});
  assert.deepEqual(report.signatures.failure.targets, ['one/shared', 'two/shared']);
});

test('trusted workflow pull requests are resolved without listing open pulls', async () => {
  const { resolvePullRequest } = await import('./conformance-report.mjs');
  const pull = {number:42, state:'open', head:{sha:'abc', ref:'branch', repo:{id:7}}};
  const run = {head_sha:'abc', head_branch:'branch', head_repository:{id:7}, pull_requests:[{number:42}]};
  const calls = [];
  assert.equal(await resolvePullRequest(async path => { calls.push(path); return path === '/pulls/42' ? pull : []; }, run, {}), pull);
  assert.deepEqual(calls, ['/pulls/42']);
});

test('fatal dynamic scores survive missing AOT scores', async () => {
  const { normalizeSuiteSummary } = await import('./run-conformance.mjs');
  const names = [['dynamic', 2], ['go-l1-aot-specialized', 1, true], ['go-l1-aot-shared', 1, true]];
  const result = {status:1, stdout:JSON.stringify({requested:2, completed:1, fatal:true, scores:{dynamic:{passed:0, failed:1, signatures:{boom:1}}}})};
  const suite = normalizeSuiteSummary('level1','Level 1',2,names,result,1);
  assert.equal(suite.targets[0].signatures.boom, 1);
  assert.equal(suite.targets[1].completed, 0);
});

test('smoke counts replayed ordinary and AOT seeds', async () => {
  const { normalizeSuiteSummary } = await import('./run-conformance.mjs');
  const names = [['dynamic', 25], ['aot', 3, true]];
  const score = passed => ({passed, failed: 0, skipped: 0});
  const result = {status: 0, stdout: JSON.stringify({
    requested: 26, completed: 26, aotRequested: 4, fatal: false,
    scores: {dynamic: score(26), aot: score(4)},
  })};
  const suite = normalizeSuiteSummary('level1', 'Level 1', 25, names, result, 1);
  assert.equal(suite.fatal, false);
  assert.equal(suite.requested, 26);
  assert.deepEqual(suite.targets.map(t => t.requested), [26, 4]);
  assert.deepEqual(suite.targets.map(t => t.configuredRequested), [25, 3]);
});

test('missing and corrupt suite JSON record execution failure', async () => {
  const { normalizeSuiteSummary } = await import('./run-conformance.mjs');
  for (const stdout of ['', '{']) {
    const suite = normalizeSuiteSummary('level1','Level 1',2,[['dynamic',2]],{status:1,stdout},1);
    assert.equal(suite.targets[0].signatures['suite-execution-failed'], 1);
  }
});

test('bounded inconsistent target counts are retained as fatal', () => {
  const report = makeReport({ requested: 2, completed: 2, passed: 1 });
  assert.equal(report.fatal, true);
  assert.equal(shouldFailConformance(report), true);
});

function makeReport(overrides = {}, suiteOverrides = {}) {
  const target = {
    target: 'dynamic', suiteId: 'level1', suiteLabel: 'Level 1',
    requested: 12, completed: 12, passed: 12, partial: 0, failed: 0, skipped: 0,
    ...overrides,
  };
  return buildConformanceReport({
    mode: 'smoke',
    suites: [{
      id: target.suiteId, label: target.suiteLabel, requested: target.requested,
      completed: target.completed, targets: [target], ...suiteOverrides,
    }],
  });
}

test('new failures take precedence over a larger simultaneous resolution', () => {
  const baseline = makeReport({ passed: 1, failed: 11, signatures: { old: 11 } });
  const current = makeReport({ passed: 11, failed: 1, signatures: { new: 1 } });
  const delta = compareConformanceReports(current, baseline);
  assert.equal(delta.status, 'regressed');
  assert.equal(delta.regressedFailureCount, 1);
  assert.equal(delta.resolvedFailureCount, 11);
  assert.match(renderConformanceComment(current, baseline), /Regressed \(\+1 new failed\)/);
});

test('partial promotion increases passed counts without a regression', () => {
  for (const failed of [0, 1]) {
    const baseline = makeReport({ passed: 9 - failed, partial: 3, failed });
    const current = makeReport({ passed: 12 - failed, failed });
    assert.equal(compareConformanceReports(current, baseline).status, failed ? 'regressed' : 'all-passing');
    assert.match(renderConformanceComment(current, baseline),
      failed ? /Regressed \(\+1 new failed\)/ : /All passing/);
  }
});

test('invalid counts are rejected at the artifact boundary', () => {
  for (const overrides of [{ failed: -1 }, { completed: 13 }, { passed: 13 }]) {
    const raw = structuredClone(makeReport());
    Object.assign(raw.suites[0].targets[0], overrides);
    assert.throws(() => parseConformanceReport(raw), /Invalid conformance report/);
  }
});

test('artifact totals and signatures are recomputed from targets', () => {
  const raw = makeReport({ passed: 8, partial: 2, failed: 1, skipped: 1, signatures: { actual: 1 } });
  Object.assign(raw, {
    totalPassed: 99, totalPartial: 99, totalFailed: 99, totalSkipped: 99,
    signatures: { forged: { count: 99, targets: ['fake'] } },
  });
  const parsed = parseConformanceReport(JSON.stringify(raw));
  assert.deepEqual([parsed.totalPassed, parsed.totalPartial, parsed.totalFailed, parsed.totalSkipped], [8, 2, 1, 1]);
  assert.deepEqual({ ...parsed.signatures }, { actual: { count: 1, targets: ['dynamic'] } });
});

for (const render of [renderConformanceComment, renderJobSummary]) {
  test(`${render.name} sanitizes cells and bounds diagnostics with complete closing markup`, () => {
    const hostile = '<script>@everyone|x';
    const diagnostics = [hostile + ' ```', ...Array(49).fill('x'.repeat(1000))];
    const suites = ['one', 'two'].map(suiteId =>
      makeReport({ suiteId, target: hostile, suiteLabel: hostile }, { diagnostics }).suites[0]);
    const report = buildConformanceReport({ mode: 'smoke', suites });
    const markdown = render(report);
    assert.match(markdown, /&#60;script&#62;&#64;everyone&#124;x/);
    assert.match(markdown, /‹script›＠everyone\|x '''/);
    assert.doesNotMatch(markdown, /<script>|@everyone/);
    assert.ok(markdown.length <= MAX_COMMENT_LENGTH);
    assert.match(markdown, /\[truncated\]\n```\n[\s\S]*<\/details>\n$/);
  });
}

const forkPull = { number: 42, state: 'open', head: { sha: 'abc', ref: 'feature', repo: { id: 7 } } };
const forkRun = { head_sha: 'abc', head_branch: 'feature', head_repository: { id: 7 }, pull_requests: [] };

test('fork PR fallback confirms the listed candidate by number', async () => {
  const calls = [];
  const result = await resolvePullRequest(async path => {
    calls.push(path);
    return path === '/pulls/42' ? forkPull : [forkPull];
  }, forkRun, { prNumber: 42 });
  assert.equal(result, forkPull);
  assert.deepEqual(calls, ['/pulls?state=open&per_page=100&page=1', '/pulls/42']);
});

for (const [name, head] of [
  ['cross-repository', { ...forkPull.head, repo: { id: 8 } }],
  ['cross-branch', { ...forkPull.head, ref: 'other' }],
]) {
  test(`shared SHA cannot authorize a ${name} PR`, async () => {
    const spoof = { ...forkPull, head };
    const result = await resolvePullRequest(async path =>
      path === '/pulls/42' ? spoof : [spoof],
    { ...forkRun, pull_requests: [{ number: 42 }] }, { prNumber: 42 });
    assert.equal(result, null);
  });
}

test('deleted fork identity cannot authorize a PR', async () => {
  const result = await resolvePullRequest(async () => assert.fail('unexpected API call'),
    { ...forkRun, head_repository: null }, { prNumber: 42 });
  assert.equal(result, null);
});

test('ambiguous open PRs cannot be selected by artifact prNumber', async () => {
  const result = await resolvePullRequest(async path => {
    assert.match(path, /^\/pulls\?/);
    return [forkPull, { ...forkPull, number: 43 }];
  }, forkRun, { prNumber: 42 });
  assert.equal(result, null);
});

test('comment upsert creates once, then updates only the workflow-owned comment', async () => {
  const body = COMMENT_MARKER + '\nreport';
  const comments = [{ id: 9, user: { login: 'human' }, body }];
  const mutations = [];
  const api = async (path, options) => {
    if (options) {
      mutations.push([path, options]);
      if (options.method === 'POST') comments.push({ id: 10, user: { login: 'github-actions[bot]' }, body });
      return;
    }
    return path === '/pulls/42' ? forkPull : comments;
  };
  assert.equal(await upsertConformanceComment(api, forkPull, forkRun, body), true);
  assert.equal(await upsertConformanceComment(api, forkPull, forkRun, body + ' updated'), true);
  assert.deepEqual(mutations, [
    ['/issues/42/comments', { method: 'POST', body }],
    ['/issues/comments/10', { method: 'PATCH', body: body + ' updated' }],
  ]);
});

test('comment upsert rejects a head that changed after comment lookup', async () => {
  const calls = [];
  const result = await upsertConformanceComment(async (path, options) => {
    assert.equal(options, undefined);
    calls.push(path);
    return path === '/pulls/42' ? { ...forkPull, head: { ...forkPull.head, sha: 'def' } } : [];
  }, forkPull, forkRun, COMMENT_MARKER);
  assert.equal(result, false);
  assert.deepEqual(calls, ['/issues/42/comments?per_page=100&page=1', '/pulls/42']);
});

test('baseline lookup checks at most ten non-cancelled runs', async () => {
  const runs = Array.from({ length: 15 }, (_, id) => ({
    id, conclusion: id % 5 === 0 ? 'cancelled' : 'failure',
  }));
  const checked = [];
  const result = await findBaseline(async path => {
    if (path.startsWith('/actions/workflows/')) return { workflow_runs: runs };
    checked.push(Number(path.split('/')[3]));
    return { artifacts: [] };
  }, 'main', 1);
  assert.equal(result, null);
  assert.deepEqual(checked, [1, 2, 3, 4, 6, 7, 8, 9, 11, 12]);
});

test('artifact reader requires the complete smoke suite and target shape', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'go-report-test-'));
  try {
    const shapes = [
      ['reproducers', 2, [['go-reproducers', 2]]],
      ['level1', 25, [['go-dynamic', 25], ['go-l1-aot-specialized', 3], ['go-l1-aot-shared', 3]]],
      ['level2-pg', 25, [['go-pgx', 25], ['go-stdsql', 25], ['go-sqlgen-inline', 25], ['go-l2-aot-specialized', 3], ['go-l2-aot-shared', 3]]],
      ['fanout', 1, [['go-pgx', 1]]],
      ['prove-fanout-pg-1', 1, [['go-pgx', 1]]],
      ['prove-fanout-pg-2', 1, [['go-pgx', 1]]],
      ['prove-fanout-sqlite-1', 1, [['go-sqlite', 1]]],
      ['prove-fanout-sqlite-2', 1, [['go-sqlite', 1]]],
      ['negative', 150, [['go-negative', 150]]],
      ['sqlite-reproducers', 2, [['go-sqlite-reproducers', 2]]],
      ['level1-sqlite', 25, [['go-sqlite', 25]]],
      ['level2-sqlite', 25, [['go-sqlite', 25]]],
      ['scenarios-sqlite', 19, [['go-sqlite', 19]]],
    ];
    const suites = shapes.map(([id, requested, names]) => ({
      id, label: id, requested, completed: requested,
      targets: names.map(([target, count]) => ({
        target, suiteId: id, suiteLabel: id, requested: count, completed: count,
        passed: count, failed: 0, skipped: 0,
      })),
    }));
    const api = async (path, options) => {
      if (options?.binary) return readFileSync(join(directory, 'report.zip'));
      return { artifacts: [{ id: 1, name: 'conformance-report', size_in_bytes: 1000 }] };
    };
    const scenarios = {
      ...suites[2], id: 'scenarios-pg', requested: 19, completed: 19,
      targets: suites[2].targets.map(t => ({...t, suiteId: 'scenarios-pg', requested: 19, completed: 19, passed: 19})),
    };
    const frontend = (id, target = 'go-frontend', requested = 289) => ({
      id, label: id, requested, completed: requested,
      targets: [{target, suiteId: id, suiteLabel: id, requested, completed: requested,
        passed: requested, failed: 0, skipped: 0}],
    });
    const pg = frontend('frontend-pg');
    const sqlite = frontend('frontend-sqlite');
    const historical = [...suites, scenarios];
    for (const [input, valid] of [
      [historical, true],
      [[...historical, pg, sqlite], true],
      [[...historical, pg], false],
      [[...historical, sqlite], false],
      [[...historical, pg, pg], false],
      [[...historical, pg, sqlite, frontend('extra')], false],
      [[...historical, pg, frontend('frontend-sqlite', 'go-sqlite')], false],
      [[...historical, frontend('frontend-pg', 'go-frontend', 288), sqlite], false],
      [[...historical, pg, {...sqlite, targets: [{...sqlite.targets[0], requested: 290}]}], false],
      [[...suites.filter(s => !s.id.includes("sqlite")), scenarios], false],
      [suites, false],
      [[...suites.filter(s => s.id !== "scenarios-sqlite"), scenarios], false],
      [[...suites, {...scenarios, targets: scenarios.targets.slice(1)}], false],
    ]) {
      const raw = { schemaVersion: 1, mode: 'smoke', suites: input };
      writeFileSync(join(directory, 'conformance-smoke.json'), JSON.stringify(raw));
      execFileSync('zip', ['-q', 'report.zip', 'conformance-smoke.json'], { cwd: directory });
      const report = await readArtifact(api, 1);
      if (valid) assert.equal(report.suites.length, input.length);
      else assert.equal(report, null);
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

function replayReport(l1, l2, counts) {
  const suites = [['level1', 'l1', l1], ['level2-pg', 'l2', l2]].map(([id, level, requested]) => ({
    id, label: id, requested: 25, completed: 25,
    targets: ['shared', 'specialized'].map(mode => ({
      target: `go-${level}-aot-${mode}`, suiteId: id, suiteLabel: id,
      requested, completed: requested, passed: requested, failed: 0, skipped: 0,
      configuredRequested: 3,
    })),
  }));
  return buildConformanceReport({
    mode: 'smoke', suites,
    totalKnownCheckFailures: counts && Object.values(counts).flatMap(Object.values).reduce((a, b) => a + b, 0),
  });
}

const expanded = replayReport(15, 23, {
  l1: {shared: 414, specialized: 0}, l2: {shared: 474, specialized: 52},
});
const cleared = replayReport(3, 3, {
  l1: {shared: 0, specialized: 0}, l2: {shared: 0, specialized: 0},
});

test('removing 940 entries retires 64 replay evaluations without losing passes', () => {
  const delta = compareConformanceReports(cleared, expanded);
  assert.equal(delta.status, 'all-passing');
  assert.equal(delta.regressedFailureCount, 0);
  const markdown = renderConformanceComment(cleared, expanded);
  assert.match(markdown, /All passing \(940 known check failures fixed\)/);
  assert.match(markdown, /940 \| 0 \| -940 fixed/);
  assert.match(markdown, /-20 replay seeds/);
  assert.doesNotMatch(markdown, /-\d+ passed/);
});

test('partial baseline reduction reports the remaining entries', () => {
  const current = replayReport(8, 12, {
    l1: {shared: 200, specialized: 0}, l2: {shared: 180, specialized: 20},
  });
  assert.equal(compareConformanceReports(current, expanded).status, 'improved');
  assert.match(renderConformanceComment(current, expanded), /Improved \(540 known check failures fixed, 400 remaining\)/);
});

test('five new baseline entries regress even when every seed passes', () => {
  const current = replayReport(3, 3, {
    l1: {shared: 5, specialized: 0}, l2: {shared: 0, specialized: 0},
  });
  assert.equal(compareConformanceReports(current, cleared).status, 'regressed');
  assert.match(renderConformanceComment(current, cleared), /Regressed \(\+5 known check failures added\)/);
});

test('a fixed sample losing a pass to a skip regresses', () => {
  assert.equal(compareConformanceReports(makeReport({passed: 11, skipped: 1}), makeReport()).status, 'regressed');
});

test('legacy artifacts preserve unknown counts and recognize expanded smoke samples', () => {
  const legacy = replayReport(15, 23);
  for (const t of legacy.targets) delete t.configuredRequested;
  const parsed = parseConformanceReport(JSON.stringify(legacy));
  assert.equal(parsed.totalKnownCheckFailures, undefined);
  assert.equal(compareConformanceReports(cleared, parsed).status, 'all-passing');
  assert.doesNotMatch(renderConformanceComment(cleared, parsed), /-940 baseline/);
});

test('invalid baseline telemetry is rejected', () => {
  for (const fields of [{totalKnownCheckFailures: -1}, {knownCheckFailures: {native: {count: 1, targets: [42]}}}]) {
    assert.throws(() => parseConformanceReport({...cleared, ...fields}), /Invalid conformance report/);
  }
  for (const fields of [{knownFailed: -1}, {configuredRequested: 4}]) {
    const raw = structuredClone(cleared);
    Object.assign(raw.suites[0].targets[0], fields);
    assert.throws(() => parseConformanceReport(raw), /Invalid conformance report/);
  }
});

test('baseline categories follow suite dialects and preserve error codes', async () => {
  const { summarizeBaseline } = await import('./run-conformance.mjs');
  const targets = [
    ['level1', 'go-dynamic', 'req_0/qry_1/native'],
    ['level2-pg', 'go-pgx', 'request/authorize/binds'],
    ['level2-sqlite', 'go-sqlite', 'request/cte'],
    ['scenarios-pg', 'go-pgx', 'request/explain'],
    ['scenarios-sqlite', 'go-sqlite', 'request/telemetry'],
    ['negative', 'go-negative', 'error/invalid'],
  ];
  const suites = targets.map(([id, target]) => makeReport({suiteId: id, target}).suites[0]);
  const entries = targets.map(([id, target, check_id]) => ({suite: id, target, check_id}));
  const report = buildConformanceReport({mode: 'full', suites, ...summarizeBaseline(entries, suites)});
  assert.equal(report.totalKnownCheckFailures, 6);
  assert.deepEqual(Object.keys(report.knownCheckFailures), ['native', 'binds', 'cte', 'explain', 'telemetry', 'error/invalid']);
  assert.match(renderConformanceComment(report), /Known check failures/);
  assert.match(renderJobSummary(report), /Evaluated \| Passed \| Partial \| Known Failed \| New Failed/);
});

test('smaller samples still regress when coverage, completion or outcomes deteriorate', () => {
  for (const fields of [
    {configuredRequested: 2},
    {passed: 2, skipped: 1},
    {passed: 2, failed: 1},
    {passed: 2, completed: 2},

  ]) {
    const raw = structuredClone(cleared);
    Object.assign(raw.suites[0].targets[1], fields);

    assert.equal(compareConformanceReports(parseConformanceReport(raw), expanded).status, 'regressed');
  }
});

test('waived checks count once per evaluated seed and preserve new failures', async () => {
  const { summarizeBaseline } = await import('./run-conformance.mjs');
  const suite = makeReport({passed: 1, partial: 1, skipped: 2, failed: 1, requested: 5, completed: 5}).suites[0];
  suite.issues = ['dynamic level1-4 req/cte stale baseline'];
  const entries = [
    [0, 'req/cte'], [0, 'req/native'], [1, 'req/binds'], [2, 'error/invalid'],
    [3, 'skip-budget'], [4, 'req/cte'], [5, 'telemetry'],
  ].map(([id, check_id]) => ({suite: 'level1', target: 'dynamic', seed_or_scenario: 'level1-' + id, check_id}));
  const counts = summarizeBaseline(entries, [suite]);
  const report = buildConformanceReport({mode: 'smoke', suites: [suite], ...counts});
  const {passed, partial, knownFailed, failed, skipped, completed} = report.targets[0];
  assert.deepEqual([passed, partial, knownFailed, failed, skipped], [0, 0, 3, 1, 1]);
  assert.equal(passed + partial + knownFailed + failed + skipped, completed);
  assert.equal(report.totalKnownCheckFailures, 6);
  assert.equal(shouldFailConformance(report), true);
  assert.match(renderConformanceComment(report), /Regressed \(\+1 new failed\)/);
});

test('smoke reports separate seed movements from all 940 known checks', async () => {
  const { summarizeBaseline } = await import('./run-conformance.mjs');
  const entries = [];
  const add = (suite, target, seed, category, count) => {
    for (let i = 0; i < count; i++)
      entries.push({suite, target, seed_or_scenario: seed, check_id: 'req_' + i + '/' + category});
  };
  add('level1', 'go-l1-aot-shared', 'level1-aot-0', 'recursion', 450);
  add('level1', 'go-l1-aot-shared', 'level1-aot-1', 'binds', 41);
  add('level2-pg', 'go-l2-aot-specialized', 'level2-aot-8', 'native', 108);
  const suites = structuredClone(cleared.suites);
  const scenarios = makeReport({suiteId: 'scenarios-pg', target: 'go-l2-aot-shared',
    requested: 19, completed: 19, passed: 19}).suites[0];
  const cleanScenarios = structuredClone(scenarios);
  suites.push(scenarios);
  const ids = ['invoice-approval', 'permission-delegation', 'project-roles', 'todo-lists'];
  for (const seed of ids) add('scenarios-pg', 'go-l2-aot-shared', seed, 'cte', 1);
  for (const i of [0, 1, 2]) add('level2-pg', 'go-l2-aot-shared', 'level2-aot-' + i, 'cte', 1);
  for (const i of [0, 2]) add('level2-pg', 'go-l2-aot-specialized', 'level2-aot-' + i, 'cte', 1);
  add('level2-pg', 'go-l2-aot-shared', 'level2-aot-4', 'cte', 332);
  const main = buildConformanceReport({mode: 'smoke', suites, ...summarizeBaseline(entries, suites)});
  const current = buildConformanceReport({mode: 'smoke', suites: [...cleared.suites, cleanScenarios],
    totalKnownCheckFailures: 0, knownCheckFailures: {}});
  assert.equal(shouldFailConformance(main), false);
  assert.equal(main.totalKnownFailed, 11);
  const partialSuites = structuredClone(current.suites);
  const partial = buildConformanceReport({mode: 'smoke', suites: partialSuites,
    ...summarizeBaseline(entries.slice(450), partialSuites)});
  assert.match(renderConformanceComment(partial, main),
    /Improved \(\+1 passed, -1 known failed; 450 known check failures fixed, 490 remaining\)/);
  const markdown = renderConformanceComment(current, main);
  assert.match(markdown, /All passing \(\+11 passed, -11 known failed; 940 known check failures fixed\)/);
  assert.match(markdown, /\+2 passed, -2 known failed/);
  assert.match(markdown, /450 \| 0 \| -450 fixed/);
  assert.doesNotMatch(markdown, /baseline/i);
  assert.doesNotMatch(renderJobSummary(main), /baseline/i);
});

test('frontend scores count cases once and fail stale waivers', async () => {
  const { normalizeSuiteSummary, summarizeBaseline } = await import('./run-conformance.mjs');
  const entry = {target:'go-frontend', suite:'frontend-pg', seed_or_scenario:'bad', check_id:'frontend'};
  const run = issues => {
    const result = {status:issues.length ? 1 : 0, stdout:JSON.stringify({completed:3, skipped:[], issues, fatal:issues.length > 0})};
    const suite = normalizeSuiteSummary(entry.suite, 'Frontend', 3, [[entry.target, 3]], result, 1);
    const counts = summarizeBaseline([entry], [suite]);
    return buildConformanceReport({...counts, mode:'smoke', suites:[suite]});
  };
  const known = run(['go-frontend bad: first', 'go-frontend bad: second']);
  assert.equal(known.totalPassed, 2);
  assert.equal(known.totalKnownFailed, 1);
  assert.equal(known.totalFailed, 0);
  assert.equal(shouldFailConformance(known), false);
  assert.equal(run(['go-frontend bad: first', 'go-frontend new: failure']).totalFailed, 1);
  assert.equal(run([]).fatal, true);
  assert.equal(run(['oracle fixture: error']).fatal, true);
});

test('invariant waivers cover only distinct failures from the configured worker', async () => {
  const { normalizeSuiteSummary, summarizeBaseline } = await import('./run-conformance.mjs');
  const entry = {target:'go-sqlite', suite:'invariants-sqlite', seed_or_scenario:'bad', check_id:'invariants/active/true/Invalid result decision'};
  const run = failures => {
    const summary = {cases:3, passed:3 - failures.length, failures, fatal:failures.length > 0};
    const result = {status:Number(summary.fatal), stdout:JSON.stringify(summary)};
    const suite = normalizeSuiteSummary(entry.suite, 'Invariants', 3, [[entry.target, 3]], result, 1);
    const counts = summarizeBaseline([entry], [suite]);
    return buildConformanceReport({...counts, mode:'smoke', suites:[suite]});
  };
  const bad = {worker:entry.target, seed:'bad', failure:{request:'active', holds:true, reason:'Invalid result decision'}};
  const known = run([bad]);
  assert.equal(known.totalKnownFailed, 1);
  assert.equal(shouldFailConformance(known), false);
  assert.equal(run([bad, {...bad, seed:'new'}]).totalFailed, 1);
  assert.equal(run([{...bad, failure:{...bad.failure, reason:'Missing proof decision'}}]).fatal, true);
  assert.equal(run([bad, bad]).fatal, true);
  assert.equal(run([{...bad, worker:'other'}]).fatal, true);
  assert.equal(run([]).fatal, true);
});
