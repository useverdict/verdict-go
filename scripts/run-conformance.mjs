import { spawnSync } from 'node:child_process';
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL } from 'node:url';
import { buildConformanceReport, shouldFailConformance, formatWorkflowAnnotation, renderJobSummary } from './conformance-report.mjs';

const invariantCases = 2 * (5 + 50 * 2); // Both levels, five showcase cases and two cases per seed.
const worker = process.env.CONFORMANCE_WORKER_BIN;
const outDir = process.env.CONFORMANCE_OUT_DIR ?? join(tmpdir(), 'verdict-go-conformance-reproducers');
const dynamic = (name, flags = '--stdio') => ['--worker', `${name}="${worker}" ${flags}`];
const aot = (suite) => ['--aot-worker', `go-${suite}-aot="${worker}" --aot-batch --aot-mode both --aot-driver pgx`];
const cli = process.env.VERDICT_CONFORMANCE_BIN;
function runCli(args) {
  const script = cli.endsWith('.js') || cli.endsWith('.mjs');
  return spawnSync(script ? process.execPath : cli, script ? [cli, ...args] : args, {
    encoding: 'utf8', maxBuffer: 64 * 1024 * 1024,
  });
}

/** Group corpus checks and move each evaluated, fully waived seed exactly once. */
export function summarizeBaseline(entries, suites) {
  const knownCheckFailures = Object.create(null);
  let totalKnownCheckFailures = 0;
  for (const {target, check_id} of entries) {
    if (check_id === 'skip-budget') continue;
    const category = check_id.startsWith('invariants/') ? 'invariants' : check_id.startsWith('error/') ? check_id : check_id.split('/').at(-1);
    const check = knownCheckFailures[category] ??= {count: 0, targets: []};
    check.count++;
    totalKnownCheckFailures++;
    if (!check.targets.includes(target)) check.targets.push(target);
  }
  for (const suite of suites) {
    if (suite.id.startsWith('frontend-') || suite.id.startsWith('invariants-')) {
      const check = suite.id.split('-')[0];
      for (const row of suite.targets) {
        const failures = new Set(row.failedCases);
        row.knownFailed = 0;
        for (const entry of entries) {
          if (entry.suite !== suite.id || entry.target !== row.target) continue;
          const expected = check === 'invariants' ? row.failureChecks?.get(entry.seed_or_scenario) : check;
          if (entry.check_id !== expected || !failures.delete(entry.seed_or_scenario)) {
            suite.fatal = true;
            continue;
          }
          row.knownFailed++;
        }
        row.failed = failures.size;
        row.signatures = row.failed ? {[check]: row.failed} : {};
      }
      continue;
    }
    const issues = new Set((suite.issues ?? []).map(issue => issue.split(' ', 2).join(' ')));
    for (const row of suite.targets) {
      const gateSuite = suite.id === 'level1-sqlite' ? 'level1' : suite.id;
      const matches = entries.filter(e => e.target === row.target && e.suite === gateSuite);
      const evaluated = evaluatedSeeds(row, suite.targets, entries, matches);
      const waived = new Map();
      for (const {seed_or_scenario: seed, check_id} of matches) {
        if (check_id === 'skip-budget' || !evaluated.has(seed) || issues.has(`${row.target} ${seed}`)) continue;
        const topLevel = check_id === 'telemetry' || check_id.startsWith('error/');
        waived.set(seed, topLevel || waived.get(seed));
      }
      row.knownFailed = 0;
      for (const topLevel of waived.values()) {
        const bucket = topLevel ? 'skipped' : row.passed ? 'passed' : 'partial';
        if (!row[bucket]) {
          suite.fatal = true;
          continue;
        }
        row[bucket]--;
        row.knownFailed++;
      }
    }
  }
  return {totalKnownCheckFailures, knownCheckFailures};
}

/** Replay appends seeds shared by all workers in the same ordinary or AOT campaign. */
function evaluatedSeeds(row, targets, entries, matches) {
  // Scenarios always run the entire directory corpus. Only IDs with checks can move.
  if (row.suiteId.startsWith('scenarios-')) {
    if (row.completed !== row.requested) return new Set();
    return new Set(matches.map(entry => entry.seed_or_scenario));
  }
  if (!row.suiteId.startsWith('level')) return new Set();
  const aot = row.target.includes('-aot-');
  const prefix = row.suiteId.split('-')[0] + (aot ? '-aot' : '');
  const ids = new Set(Array.from({length: row.configuredRequested ?? row.requested}, (_, i) => `${prefix}-${i}`));
  if (ids.size < row.requested) {
    const peers = new Set(targets.filter(t => t.target.includes('-aot-') === aot).map(t => t.target));
    for (const entry of entries) {
      if (entry.suite === (row.suiteId === 'level1-sqlite' ? 'level1' : row.suiteId) && peers.has(entry.target) && /-aot-\d+$/.test(entry.seed_or_scenario) === aot)
        ids.add(entry.seed_or_scenario);
    }
  }
  return new Set([...ids].slice(0, row.completed));
}

function runPass(pass) {
  const start = performance.now();
  const level = pass === 'full' ? 250 : 25, aotCount = pass === 'full' ? 25 : 3, negative = pass === 'full' ? 500 : 150;
  const aotNames = (suite) => [[`go-${suite}-aot-specialized`, aotCount, true], [`go-${suite}-aot-shared`, aotCount, true]];
  const campaign = (args, count) => [...args, '--seeds', String(count), '--out-dir', outDir];
  const specs = [
    ['reproducers', 'Go reproducers', 2, ['reproducers', '--suite', 'go', ...dynamic('go-sqlgen-inline', '--stdio --adapter pgx --sqlgen-inline'), '--negative-worker', `go-negative="${worker}" --negative-stdio`], [['go-reproducers', 2]]],
    ['level1', 'Level 1', level, campaign(['level1', ...dynamic('go-dynamic'), ...aot('l1'), '--aot-seeds', String(aotCount)], level), [['go-dynamic', level], ...aotNames('l1')]],
    ['level2-pg', 'Level 2 PostgreSQL', level, campaign(['level2', '--dialect', 'pg', ...dynamic('go-pgx', '--stdio --adapter pgx'), ...dynamic('go-stdsql', '--stdio --adapter stdsql'), ...dynamic('go-sqlgen-inline', '--stdio --adapter pgx --sqlgen-inline'), ...aot('l2'), '--aot-seeds', String(aotCount)], level), [['go-pgx', level], ['go-stdsql', level], ['go-sqlgen-inline', level], ...aotNames('l2')]],
    ['negative', 'Negative strict', negative, campaign(['negative', '--strict', ...dynamic('go-negative', '--negative-stdio')], negative), [['go-negative', negative]]],
  ];
  const root = process.env.VERDICT_GO_MODULE_DIR ?? process.cwd();
  const sqlOracle = ['--sql-oracle', 'blood', '--sql-oracle-release', resolve(root, 'scripts/verdict-blood-v0.0.10.json')];
  const gates = ['--quality-gates', '--max-union-branches', '10', '--max-repeated-table-refs', '4', '--max-sql-bytes', '12000','--require-telemetry', '--manifest', resolve(root, 'conformance-manifest.json'),
    '--baseline', resolve(root, 'conformance-baseline.json')];
  if (pass === 'full') gates.push('--replay-baseline');
  specs[1][3].push(...gates, '--include-prove');
  specs[2][3].push(...gates, ...sqlOracle, '--include-prove');
  const pg = specs[2];
  const args = pg[3].slice(0, pg[3].indexOf('--aot-seeds'));
  args[0] = 'scenarios';
  specs.push(['scenarios-pg', 'PostgreSQL scenarios', 19, [...args, ...gates, ...sqlOracle],
    pg[4].map(([name, , isAot]) => [name, 19, isAot])]);
  const sqlite = (name = 'go-sqlite') => dynamic(name, '--stdio --adapter sqlite');
  specs.push(['sqlite-reproducers', 'SQLite reproducers', 2,
    ['reproducers', '--suite', 'ts', ...sqlite('sqlite-split'), ...sqlite('sqlite-mapped')],
    [['go-sqlite-reproducers', 2]]]);
  for (const [mode, count] of [['level1', level], ['level2', level], ['scenarios', 19]]) {
    const args = [mode, '--dialect', 'sqlite', ...sqlite(), ...gates];
    if (mode !== 'level1') args.push(...sqlOracle);
    if (mode !== 'scenarios') args.push('--include-prove');
    specs.push([mode + '-sqlite', mode + ' SQLite', count,
      mode === 'scenarios' ? args : campaign(args, count), [['go-sqlite', count]]]);
  }
  specs.push(['fanout', 'PostgreSQL fanout', 1,
    ['fanout', ...dynamic('go-pgx'), '--rows', '5000', '--max-actual-rows', '50'], [['go-pgx', 1]]]);
  for (const dialect of ['pg', 'sqlite']) {
    const target = dialect === 'pg' ? 'go-pgx' : 'go-sqlite';
    for (const level of ['1', '2']) {
      const args = ['prove-fanout', '--dialect', dialect, '--level', level,
        ...(dialect === 'pg' ? dynamic(target) : sqlite())];
      if (dialect === 'pg') args.push('--max-actual-rows', '5000');
      specs.push([`prove-fanout-${dialect}-${level}`, `Proof fanout ${dialect} level ${level}`, 1, args, [[target, 1]]]);
    }
  }
  for (const dialect of ['pg', 'sqlite']) {
    const target = dialect === 'pg' ? 'go-pgx' : 'go-sqlite';
    specs.push(['invariants-' + dialect, 'Invariants ' + dialect, invariantCases,
      ['invariants', '--dialect', dialect, '--seeds', '50', ...(dialect === 'pg' ? dynamic(target) : sqlite())],
      [[target, invariantCases]]]);
    specs.push(['frontend-' + dialect, 'Frontend ' + dialect, 289,
      ['frontend', '--dialect', dialect, '--seeds', '200', ...dynamic('go-frontend', '--frontend-stdio')],
      [['go-frontend', 289]]]);
  }
  const suites = specs.map(([id, label, requested, args, names]) => {
    const started = performance.now();
    console.log(`==> ${label} (${requested} requested)`);
    const result = runCli([...args, '--json']);
    const suite = normalizeSuiteSummary(id, label, requested, names, result, performance.now()-started);
    if (suite.diagnostics.length) console.error(suite.diagnostics.join("\n"));
    console.log(`${label}: ${suite.completed}/${suite.requested} completed`);
    return suite;
  });
  const entries = JSON.parse(readFileSync(resolve(root, 'conformance-baseline.json'), 'utf8'));
  const counts = summarizeBaseline(entries, suites);
  for (const suite of suites)
    for (const t of suite.targets)
      console.log(`${t.target}: ${t.passed} passed / ${t.partial} partial / ${t.knownFailed} known failed / ${t.failed} new failed / ${t.skipped} skipped / ${JSON.stringify(t.signatures)} signatures`);
  const report = buildConformanceReport({...counts, mode:pass, headSha:process.env.GITHUB_SHA, prNumber:prNumber(), elapsedMs:performance.now()-start, suites});
  if (process.env.CONFORMANCE_REPORT_DIR) { mkdirSync(process.env.CONFORMANCE_REPORT_DIR, {recursive:true}); writeFileSync(join(process.env.CONFORMANCE_REPORT_DIR, `conformance-${pass}.json`), JSON.stringify(report, null, 2)+'\n'); }
  return report;
}
function prNumber() {
  let eventNumber;
  try { if (process.env.GITHUB_EVENT_PATH) eventNumber = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8')).pull_request?.number; } catch {}
  return Number(process.env.CONFORMANCE_PR_NUMBER || eventNumber || /^refs\/pull\/(\d+)\//.exec(process.env.GITHUB_REF ?? '')?.[1]) || null;
}

export function normalizeSuiteSummary(id, label, requested, names, result, elapsedMs) {
  const configured = new Map(names);
  const diagnostics = [result.stderr, result.error?.message].filter(Boolean);
  let summary;
  try {
    if (result.error || result.signal) throw new Error('process failed');
    summary = JSON.parse(result.stdout);
    if (id.startsWith('invariants-')) {
      const {cases, passed, failures, fatal} = summary;
      const target = names[0][0];
      if (cases !== requested || !Array.isArray(failures) || passed !== cases - failures.length ||
          fatal !== (failures.length > 0) || result.status !== Number(fatal)) {
        throw new Error('invalid invariant summary');
      }
      const failedCases = new Set();
      const failureChecks = new Map();
      for (const {worker, seed, failure} of failures) {
        if (worker !== target || typeof seed !== 'string' || !seed || failedCases.has(seed) ||
            typeof failure?.reason !== 'string' || !failure.reason) {
          throw new Error('invalid invariant failure');
        }
        failedCases.add(seed);
        // A seed may fail on a different request or operation after a compiler change.
        failureChecks.set(seed, ['invariants', failure.request, failure.holds, failure.reason].join('/'));
        if (diagnostics.length < 10) diagnostics.push(seed + ': ' + failure.reason);
      }
      summary = {requested, completed:cases, fatal:false,
        scores:{[target]:{passed, failed:failures.length, failedCases:[...failedCases], failureChecks}}};
      result = {...result, status:0};
    }
    if (id.startsWith('frontend-')) {
      const cases = new Map(names.map(([target]) => [target, new Set()]));
      if (!Array.isArray(summary.issues) || !Array.isArray(summary.skipped) || summary.skipped.length ||
          summary.fatal !== (summary.issues.length > 0) || result.status !== Number(summary.fatal)) {
        throw new Error('invalid frontend summary');
      }
      for (const issue of summary.issues) {
        const match = /^(\S+) (\S+): /.exec(issue);
        if (!match || !cases.has(match[1])) throw new Error('unexpected frontend issue: ' + issue);
        cases.get(match[1]).add(match[2]);
      }
      summary.requested = requested;
      summary.scores = Object.fromEntries([...cases].map(([name, failures]) => {
        if (failures.size > summary.completed) throw new Error('invalid frontend case count');
        return [name, {passed: summary.completed - failures.size, failed: failures.size, failedCases: [...failures]}];
      }));
      // The CLI exits 1 for case failures. The baseline decides which are fatal.
      summary.fatal = false;
      result = {...result, status: 0};
    }
    if (id.includes('fanout')) {
      if (typeof summary.fatal !== 'boolean' || !Array.isArray(summary.issues)) throw new Error('invalid fanout summary');
      const failed = summary.fatal || summary.issues.length > 0;
      summary.requested = summary.completed = 1;
      summary.scores = {[names[0][0]]: {passed: failed ? 0 : 1, failed: failed ? 1 : 0}};
      diagnostics.push(JSON.stringify({actualRows: summary.actualRows, steps: summary.steps}));
    }
    if (summary.issues?.length && !id.startsWith('frontend-')) {
      summary.fatal = true;
      diagnostics.push(...summary.issues.slice(0, 10), String(summary.issues.length));
    }
    if (summary.aotRequested !== undefined && ['level1', 'level2-pg', 'level1-sqlite', 'level2-sqlite'].includes(id)) {
      const minimumAot = names.find(([, , isAot]) => isAot)?.[1] ?? 0;
      if (!Number.isSafeInteger(summary.requested) || summary.requested < requested ||
          !Number.isSafeInteger(summary.aotRequested) || summary.aotRequested < minimumAot) {
        throw new Error('invalid replay counts');
      }
      requested = summary.requested;
      names = names.map(([name, , isAot]) => [name, isAot ? summary.aotRequested : requested, isAot]);
    }
    if (!Number.isSafeInteger(summary.completed) || summary.completed < 0 || summary.completed > requested || typeof summary.fatal !== 'boolean' || (result.status !== 0 && !summary.fatal)) throw new Error('invalid summary');
    if (!id.includes('reproducers') && (summary.requested !== requested || !names.every(([name, , isAot]) => { const score = summary.scores?.[name]; return score === undefined && isAot && summary.fatal || score && [score.passed, score.partial ?? 0, score.failed, score.skipped ?? 0].every(n => Number.isSafeInteger(n) && n >= 0); }))) throw new Error('invalid scores');
  } catch (error) {
    diagnostics.push(`Invalid or missing suite JSON: ${error.message}`);
    summary = {completed:0, fatal:true, scores:Object.fromEntries(names.map(([name]) => [name, {passed:0, partial:0, failed:1, skipped:0, signatures:{'suite-execution-failed':1}}]))};
  }
  const targets = names.map(([target, count]) => {
    const score = summary.scores?.[target] ?? (id.includes('reproducers') ? {passed:summary.completed} : {});
    const completed = Math.min(count, (score.passed ?? 0) + (score.partial ?? 0) + (score.failed ?? 0) + (score.skipped ?? 0));
    return {failureChecks:score.failureChecks, failedCases:score.failedCases, target, suiteId:id, suiteLabel:label, configuredRequested:configured.get(target), requested:count, completed, passed:score.passed ?? 0, partial:score.partial ?? 0, failed:score.failed ?? 0, skipped:score.skipped ?? 0, signatures:score.signatures ?? {}};
  });
  return {id, label, requested, issues:summary.issues, completed:summary.completed, elapsedMs, fatal:summary.fatal, exitCode:result.status ?? 1, diagnostics, targets};
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
const mode = process.argv[2] ?? 'smoke';
if (!['smoke', 'full'].includes(mode)) throw new Error('Expected smoke or full');
const passes = (mode === 'full' && process.env.CONFORMANCE_REPORT_DIR ? ['smoke', 'full'] : [mode]).map(runPass);
const primary = passes.at(-1);
console.log(`${primary.totalPassed} passed / ${primary.totalPartial} partial / ${primary.totalKnownFailed} known failed / ${primary.totalFailed} new failed / ${primary.totalSkipped} skipped`);
if (process.env.GITHUB_ACTIONS === 'true' || process.env.CONFORMANCE_EMIT_ANNOTATIONS === '1') console.log(formatWorkflowAnnotation(primary));
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, renderJobSummary(primary, {headSha:process.env.GITHUB_SHA}));
if (passes.some(shouldFailConformance)) process.exitCode = 1;

}
