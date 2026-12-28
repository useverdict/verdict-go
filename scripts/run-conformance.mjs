import { spawnSync } from 'node:child_process';
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL } from 'node:url';
import { buildConformanceReport, shouldFailConformance, formatWorkflowAnnotation, renderJobSummary } from './conformance-report.mjs';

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

/** Count checks by category and match each entry to its dialect-specific suite. */
export function summarizeBaseline(entries, suites) {
  const targets = suites.flatMap(s => s.targets);
  const byTarget = new Map(targets.map(t => {
    t.baselineEntries = 0;
    return [JSON.stringify([t.suiteId, t.target]), t];
  }));
  const baselineChecks = Object.create(null);
  for (const {suite, target, check_id} of entries) {
    const dialect = target.startsWith('go-sqlite') ? 'sqlite' : 'pg';
    const id = ['level2', 'scenarios'].includes(suite) ? `${suite}-${dialect}` : suite;
    const row = byTarget.get(JSON.stringify([id, target]));
    if (row) row.baselineEntries++;
    const category = check_id.startsWith('error/') ? check_id : check_id.split('/').at(-1);
    const check = baselineChecks[category] ??= {count: 0, targets: []};
    check.count++;
    if (!check.targets.includes(target)) check.targets.push(target);
  }
  return {totalBaselineEntries: entries.length, baselineChecks};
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
  const gates = ['--require-telemetry', '--manifest', resolve(root, 'conformance-manifest.json'),
    '--baseline', resolve(root, 'conformance-baseline.json')];
  if (pass === 'full') gates.push('--replay-baseline');
  specs[1][3].push(...gates);
  specs[2][3].push(...gates);
  const pg = specs[2];
  const args = pg[3].slice(0, pg[3].indexOf('--aot-seeds'));
  args[0] = 'scenarios';
  specs.push(['scenarios-pg', 'PostgreSQL scenarios', 19, [...args, ...gates],
    pg[4].map(([name, , isAot]) => [name, 19, isAot])]);
  const suites = specs.map(([id, label, requested, args, names]) => {
    const started = performance.now();
    console.log(`==> ${label} (${requested} requested)`);
    const result = runCli([...args, '--json']);
    const suite = normalizeSuiteSummary(id, label, requested, names, result, performance.now()-started);
    if (suite.diagnostics.length) console.error(suite.diagnostics.join("\n"));
    console.log(`${label}: ${suite.completed}/${suite.requested} completed`);
    for (const t of suite.targets) console.log(`${t.target}: ${t.passed} passed / ${t.partial} partial / ${t.failed} failed / ${t.skipped} skipped / ${JSON.stringify(t.signatures)} signatures`);
    return suite;
  });
  const entries = JSON.parse(readFileSync(resolve(root, 'conformance-baseline.json'), 'utf8'));
  const report = buildConformanceReport({...summarizeBaseline(entries, suites), mode:pass, headSha:process.env.GITHUB_SHA, prNumber:prNumber(), elapsedMs:performance.now()-start, suites});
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
    if (summary.issues?.length) {
      summary.fatal = true;
      diagnostics.push(...summary.issues.slice(0, 10), String(summary.issues.length));
    }
    if (summary.aotRequested !== undefined && ['level1', 'level2-pg'].includes(id)) {
      const minimumAot = names.find(([, , isAot]) => isAot)[1];
      if (!Number.isSafeInteger(summary.requested) || summary.requested < requested ||
          !Number.isSafeInteger(summary.aotRequested) || summary.aotRequested < minimumAot) {
        throw new Error('invalid replay counts');
      }
      requested = summary.requested;
      names = names.map(([name, , isAot]) => [name, isAot ? summary.aotRequested : requested, isAot]);
    }
    if (!Number.isSafeInteger(summary.completed) || summary.completed < 0 || summary.completed > requested || typeof summary.fatal !== 'boolean' || (result.status !== 0 && !summary.fatal)) throw new Error('invalid summary');
    if (id !== 'reproducers' && (summary.requested !== requested || !names.every(([name, , isAot]) => { const score = summary.scores?.[name]; return score === undefined && isAot && summary.fatal || score && [score.passed, score.partial ?? 0, score.failed, score.skipped ?? 0].every(n => Number.isSafeInteger(n) && n >= 0); }))) throw new Error('invalid scores');
  } catch (error) {
    diagnostics.push(`Invalid or missing suite JSON: ${error.message}`);
    summary = {completed:0, fatal:true, scores:Object.fromEntries(names.map(([name]) => [name, {passed:0, partial:0, failed:1, skipped:0, signatures:{'suite-execution-failed':1}}]))};
  }
  const targets = names.map(([target, count]) => {
    const score = summary.scores?.[target] ?? (id === 'reproducers' ? {passed:summary.completed} : {});
    const completed = Math.min(count, (score.passed ?? 0) + (score.partial ?? 0) + (score.failed ?? 0) + (score.skipped ?? 0));
    return {target, suiteId:id, suiteLabel:label, configuredRequested:configured.get(target), requested:count, completed, passed:score.passed ?? 0, partial:score.partial ?? 0, failed:score.failed ?? 0, skipped:score.skipped ?? 0, signatures:score.signatures ?? {}};
  });
  return {id, label, requested, completed:summary.completed, elapsedMs, fatal:summary.fatal, exitCode:result.status ?? 1, diagnostics, targets};
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
const mode = process.argv[2] ?? 'smoke';
if (!['smoke', 'full'].includes(mode)) throw new Error('Expected smoke or full');
const passes = (mode === 'full' && process.env.CONFORMANCE_REPORT_DIR ? ['smoke', 'full'] : [mode]).map(runPass);
const primary = passes.at(-1);
console.log(`${primary.totalPassed} passed / ${primary.totalPartial} partial / ${primary.totalFailed} failed / ${primary.totalSkipped} skipped`);
if (process.env.GITHUB_ACTIONS === 'true' || process.env.CONFORMANCE_EMIT_ANNOTATIONS === '1') console.log(formatWorkflowAnnotation(primary));
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, renderJobSummary(primary, {headSha:process.env.GITHUB_SHA}));
if (passes.some(shouldFailConformance)) process.exitCode = 1;

}
