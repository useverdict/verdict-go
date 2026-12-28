import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

export const COMMENT_MARKER = "<!-- verdict-conformance-report -->";
export const MAX_COMMENT_LENGTH = 60000;

/** Normalize an untrusted conformance artifact and recompute its totals. */
export function parseConformanceReport(raw) {
  const value = typeof raw === "string" ? JSON.parse(raw) : raw;
  if (
    !value ||
    value.schemaVersion !== 1 ||
    !["smoke", "full"].includes(value.mode) ||
    !Array.isArray(value.suites) ||
    !value.suites.length
  )
    throw new Error("Invalid conformance report");
  const number = (n) => {
    if (!Number.isSafeInteger(n) || n < 0 || n > 1000000)
      throw new Error("Invalid conformance report");
    return n;
  };
  for (const s of value.suites) {
    if (
      number(s?.requested) < 1 ||
      number(s?.completed) > s.requested ||
      (s?.exitCode !== undefined && !Number.isSafeInteger(s.exitCode)) ||
      !Array.isArray(s?.targets) ||
      !s.targets.length
    )
      throw new Error("Invalid conformance report");
    for (const t of s.targets) {
      if (
        typeof t?.target !== "string" ||
        !t.target.trim() ||
        number(t.requested) < 1 ||
        (t.configuredRequested !== undefined &&
          (number(t.configuredRequested) < 1 || t.configuredRequested > t.requested)) ||
        (t.baselineEntries !== undefined && number(t.baselineEntries) > number(value.totalBaselineEntries)) ||
        number(t.completed) > t.requested ||
        number(t.passed) + number(t.partial ?? 0) + number(t.failed) + number(t.skipped) > t.requested
      )
        throw new Error("Invalid conformance report");
      if (
        t.signatures !== undefined &&
        (!t.signatures ||
          typeof t.signatures !== "object" ||
          Array.isArray(t.signatures) ||
          ![Object.prototype, null].includes(Object.getPrototypeOf(t.signatures)))
      )
        throw new Error("Invalid conformance report");
      for (const [k, v] of Object.entries(t.signatures ?? {}))
        if (!k.trim() || !Number.isSafeInteger(v) || v <= 0 || v > 1000000)
          throw new Error("Invalid conformance report");
    }
  }
  const suites = (Array.isArray(value.suites) ? value.suites : []).map((s) => ({
    id: String(s?.id ?? ""),
    label: String(s?.label ?? ""),
    requested: number(s?.requested),
    completed: number(s?.completed),
    elapsedMs: Number.isFinite(s?.elapsedMs) && s.elapsedMs >= 0 ? s.elapsedMs : 0,
    fatal: Boolean(s?.fatal),
    exitCode: Number.isSafeInteger(s?.exitCode) ? s.exitCode : 0,
    diagnostics: (Array.isArray(s?.diagnostics) ? s.diagnostics : [])
      .filter((x) => typeof x === "string")
      .flatMap((x) => x.split("\n"))
      .map((x) => x.trim().slice(0, 1000))
      .filter(Boolean)
      .slice(0, 50),
    targets: (Array.isArray(s?.targets) ? s.targets : []).map((t) => ({
      target: String(t?.target ?? ""),
      suiteId: String(t?.suiteId ?? ""),
      suiteLabel: String(t?.suiteLabel ?? ""),
      requested: number(t?.requested),
      configuredRequested: t.configuredRequested,
      baselineEntries: t.baselineEntries,
      completed: number(t?.completed),
      passed: number(t?.passed),
      partial: number(t?.partial ?? 0),
      failed: number(t?.failed),
      skipped: number(t?.skipped),
      signatures: Object.fromEntries(
        Object.entries(
          t?.signatures && typeof t.signatures === "object" ? t.signatures : {},
        ).filter(([k, v]) => k.trim() && Number.isSafeInteger(v) && v > 0),
      ),
    })),
  }));
  const targets = suites.flatMap((s) => s.targets);
  const totalBaselineEntries = value.totalBaselineEntries === undefined
    ? undefined : number(value.totalBaselineEntries);
  const baselineChecks = value.baselineChecks;
  if (baselineChecks !== undefined) {
    if (!baselineChecks || typeof baselineChecks !== "object" || Array.isArray(baselineChecks))
      throw new Error("Invalid conformance report");
    let total = 0;
    for (const [category, check] of Object.entries(baselineChecks)) {
      if (!category.trim() || !number(check?.count) || !Array.isArray(check.targets) ||
          !check.targets.length || check.targets.some(t => typeof t !== "string" || !t.trim()))
        throw new Error("Invalid conformance report");
      total += check.count;
    }
    if (total !== totalBaselineEntries) throw new Error("Invalid conformance report");
  }
  if (targets.reduce((sum, t) => sum + (t.baselineEntries ?? 0), 0) > totalBaselineEntries)
    throw new Error("Invalid conformance report");
  const signatures = Object.create(null);
  const targetSuites = new Map();
  for (const t of targets) {
    if (!targetSuites.has(t.target)) targetSuites.set(t.target, new Set());
    targetSuites.get(t.target).add(t.suiteId);
  }
  for (const t of targets)
    for (const [key, count] of Object.entries(t.signatures)) {
      signatures[key] ??= { count: 0, targets: [] };
      signatures[key].count += count;
      const name = targetSuites.get(t.target).size > 1 ? `${t.suiteId}/${t.target}` : t.target;
      if (!signatures[key].targets.includes(name)) signatures[key].targets.push(name);
    }
  return {
    schemaVersion: 1,
    mode: value.mode,
    totalBaselineEntries,
    baselineChecks,
    headSha:
      typeof value.headSha === "string" && /^[a-f\d]{1,40}$/i.test(value.headSha)
        ? value.headSha
        : null,
    prNumber: Number.isSafeInteger(value.prNumber) && value.prNumber > 0 ? value.prNumber : null,
    elapsedMs: Number.isFinite(value.elapsedMs) && value.elapsedMs >= 0 ? value.elapsedMs : 0,
    fatal:
      Boolean(value.fatal) ||
      suites.some(
        (s) =>
          s.fatal ||
          s.exitCode !== 0 ||
          s.completed < s.requested ||
          !s.targets.length ||
          s.targets.some(
            (t) => t.completed < t.requested || t.passed + t.partial + t.failed + t.skipped !== t.completed,
          ),
      ),
    suites,
    targets,
    totalPassed: targets.reduce((n, t) => n + t.passed, 0),
    totalPartial: targets.reduce((n, t) => n + t.partial, 0),
    totalFailed: targets.reduce((n, t) => n + t.failed, 0),
    totalSkipped: targets.reduce((n, t) => n + t.skipped, 0),
    signatures,
  };
}
/** Construct a normalized report. */
export function buildConformanceReport({
  mode,
  headSha = null,
  prNumber = null,
  elapsedMs,
  totalBaselineEntries,
  baselineChecks,
  suites,
}) {
  return parseConformanceReport({
    schemaVersion: 1,
    mode,
    headSha,
    prNumber,
    elapsedMs,
    totalBaselineEntries,
    baselineChecks,
    fatal: false,
    suites,
  });
}
/** Determine whether a report must fail CI. */
export function shouldFailConformance(report) {
  return (
    report.fatal ||
    report.totalFailed > 0 ||
    report.suites.some((s) => s.exitCode !== 0 || s.fatal || s.completed < s.requested)
  );
}
/** Compare targets and failure signatures against a baseline. */
export function compareConformanceReports(current, baseline) {
  const baselineEntriesDelta = current.totalBaselineEntries !== undefined && baseline?.totalBaselineEntries !== undefined
    ? current.totalBaselineEntries - baseline.totalBaselineEntries : null;
  const names = [
    ...new Set([
      ...current.targets.map((t) => JSON.stringify([t.suiteId, t.target])),
      ...(baseline?.targets ?? []).map((t) => JSON.stringify([t.suiteId, t.target])),
    ]),
  ];
  const targetDeltas = names.map((key) => {
    const [suiteId, target] = JSON.parse(key);
    const c = current.targets.find((t) => t.suiteId === suiteId && t.target === target) ?? null;
    const b = baseline?.targets.find((t) => t.suiteId === suiteId && t.target === target) ?? null;
    const entriesDelta = c?.baselineEntries !== undefined && b?.baselineEntries !== undefined
      ? c.baselineEntries - b.baselineEntries : null;
    // Both AOT modes share the replay set, even when only one has baseline entries.
    // Older smoke artifacts omit the configured counts.
    const smokeCount = target.includes("-aot-") ? 3 : 25;
    const configured = c?.configuredRequested ?? smokeCount;
    const replay = current.mode === "smoke" && baseline?.mode === "smoke" &&
      c && b && c.requested < b.requested && c.completed === c.requested &&
      ["level1", "level2-pg", "level2-sqlite"].includes(suiteId) &&
      configured === (b.configuredRequested ?? smokeCount) && c.requested >= configured &&
      c.requested - c.passed - c.partial <= b.requested - b.passed - b.partial &&
      c.failed <= b.failed && (entriesDelta ?? 0) <= 0 && (baselineEntriesDelta ?? 0) <= 0;
    return {
      target,
      baselineEntriesDelta: entriesDelta,
      replayDelta: replay ? c.requested - b.requested : 0,
      suiteLabel: c?.suiteLabel ?? b?.suiteLabel,
      current: c,
      baseline: b,
      passedDelta: baseline ? (c?.passed ?? 0) - (b?.passed ?? 0) : null,
      partialDelta: baseline ? (c?.partial ?? 0) - (b?.partial ?? 0) : null,
      failedDelta: baseline ? (c?.failed ?? 0) - (b?.failed ?? 0) : null,
      skippedDelta: baseline ? (c?.skipped ?? 0) - (b?.skipped ?? 0) : null,
    };
  });
  const keys = new Set([
    ...Object.keys(current.signatures),
    ...Object.keys(baseline?.signatures ?? {}),
  ]);
  const signatureDeltas = [...keys]
    .map((signature) => {
      const c = current.signatures[signature]?.count ?? 0;
      const b = baseline?.signatures[signature]?.count ?? 0;
      return {
        signature,
        targets: [
          ...new Set([
            ...(current.signatures[signature]?.targets ?? []),
            ...(baseline?.signatures[signature]?.targets ?? []),
          ]),
        ],
        baselineCount: baseline ? b : null,
        currentCount: c,
        delta: baseline ? c - b : null,
        state: !baseline
          ? "active"
          : !b
            ? "new"
            : !c
              ? "resolved"
              : c > b
                ? "regressed"
                : c < b
                  ? "improved"
                  : "unchanged",
      };
    })
    .sort(
      (a, b) =>
        b.currentCount - a.currentCount ||
        (b.baselineCount ?? 0) - (a.baselineCount ?? 0) ||
        a.signature.localeCompare(b.signature),
    );
  const targetSignatureDeltas = targetDeltas.flatMap(({ current, baseline: previous }) => {
    const before = new Map(Object.entries(previous?.signatures ?? {}));
    const after = new Map(Object.entries(current?.signatures ?? {}));
    return [...new Set([...before.keys(), ...after.keys()])].map(
      (key) => (after.get(key) ?? 0) - (before.get(key) ?? 0),
    );
  });
  const regressedFailureCount = baseline
    ? Math.max(
        targetSignatureDeltas.reduce((n, delta) => n + Math.max(0, delta), 0),
        targetDeltas.reduce((n, t) => n + Math.max(0, t.failedDelta ?? 0), 0),
      )
    : 0;
  const resolvedFailureCount = baseline
    ? Math.max(
        targetSignatureDeltas.reduce((n, delta) => n + Math.max(0, -delta), 0),
        targetDeltas.reduce((n, t) => n + Math.max(0, -(t.failedDelta ?? 0)), 0),
      )
    : 0;
  const regressed =
    baseline &&
    (baselineEntriesDelta > 0 || regressedFailureCount > 0 ||
      targetDeltas.some(({current: c, baseline: b, passedDelta, replayDelta}) =>
        !c || c.completed < c.requested ||
        (!replayDelta && (passedDelta < 0 ||
          (b && (c.passed + c.partial < b.passed + b.partial || c.completed < b.completed))))
      ) ||
      current.fatal ||
      current.suites.some((s) => s.completed < s.requested || s.exitCode !== 0 || s.fatal) ||
      baseline.suites.some((s) => !current.suites.some((c) => c.id === s.id)) ||
      (!shouldFailConformance(baseline) && shouldFailConformance(current)));
  const remaining = baselineEntriesDelta < 0 && current.totalBaselineEntries > 0;
  const status = regressed
    ? "regressed"
    : !shouldFailConformance(current)
      ? (remaining ? "improved" : "all-passing")
      : baseline &&
          (current.totalFailed < baseline.totalFailed ||
            resolvedFailureCount > 0 ||
            (baseline.fatal && !current.fatal) ||
            current.totalPassed + current.totalPartial > baseline.totalPassed + baseline.totalPartial ||
            current.totalPassed > baseline.totalPassed)
        ? "improved"
        : baseline
          ? "unchanged-failing"
          : "failing-no-baseline";
  return { baselineEntriesDelta, targetDeltas, signatureDeltas, regressedFailureCount, resolvedFailureCount, status };
}
/** Render bounded Markdown from normalized scores and diagnostic text. */
export function renderConformanceComment(current, baseline = null, context = {}) {
  const d = compareConformanceReports(current, baseline);
  const ref = String(context.baseRef ?? "main")
    .slice(0, 1000)
    .replaceAll("`", "'")
    .replaceAll("<", "‹")
    .replaceAll(">", "›")
    .replaceAll("@", "＠")
    .replaceAll("\u2014", "-")
    .replace(/\s/g, " ");
  const failDiff = current.totalFailed - (baseline?.totalFailed ?? 0);
  let title = {
    regressed:
      d.regressedFailureCount > 0 && d.resolvedFailureCount > 0
        ? `Regressed (+${d.regressedFailureCount} regressed, -${d.resolvedFailureCount} resolved)`
        : d.regressedFailureCount > 0
          ? `Regressed (+${d.regressedFailureCount} failures)`
          : baseline && current.totalPassed < baseline.totalPassed
            ? `Regressed (${current.totalPassed - baseline.totalPassed} passed)`
            : "Regressed (incomplete or fatal suite)",
    improved:
      failDiff < 0
        ? `Improved (${failDiff} failures)`
        : baseline && current.totalPassed > baseline.totalPassed
          ? `Improved (+${current.totalPassed - baseline.totalPassed} passed, ${current.totalFailed} failing)`
          : `Improved (${current.totalFailed} failures)`,
    "all-passing":
      baseline && baseline.totalFailed > 0
        ? `All passing (-${baseline.totalFailed} failures)`
        : baseline && current.totalPassed > baseline.totalPassed
          ? `All passing (+${current.totalPassed - baseline.totalPassed} passed)`
          : baseline && current.totalPartial > baseline.totalPartial
            ? `All passing (+${current.totalPartial - baseline.totalPartial} partial)`
            : "All passing",
    "unchanged-failing": `Unchanged (${current.totalFailed} failures)`,
    "failing-no-baseline": `Failing (${current.totalFailed} failures)`,
  }[d.status];
  if (d.baselineEntriesDelta > 0) {
    title = `Regressed (+${d.baselineEntriesDelta} baseline entries)`;
  } else if (d.baselineEntriesDelta < 0 && !shouldFailConformance(current) && d.status !== "regressed") {
    const change = `${d.baselineEntriesDelta} baseline entries`;
    title = current.totalBaselineEntries === 0
      ? `All passing (${change})`
      : `Improved (${change}, ${current.totalBaselineEntries} remaining)`;
  }
  const short = (sha) => (/^[a-f0-9]{7,40}$/i.test(sha ?? "") ? sha.slice(0, 7) : "unknown");
  const runLink = /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/actions\/runs\/\d+$/.test(
    context.runUrl ?? "",
  )
    ? ` [CI run](${context.runUrl})`
    : "";
  let out = `${COMMENT_MARKER}\n### Conformance Report: ${title}\n\n`;
  out += baseline
    ? `Compared \`${short(context.headSha ?? current.headSha)}\` against \`${ref}\` (\`${short(baseline.headSha)}\`).${runLink}\n`
    : `No baseline available for \`${ref}\`.${runLink}\n`;
  const append = (line) => {
    if (out.length + line.length < 40000) out += line;
  };
  const signed = (n) => (n > 0 ? `+${n}` : String(n));
  out +=
    "\n| Target | Suite | Evaluated | Baseline | Passed | Partial | Failed | Skipped | Delta |\n| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |\n";
  for (const t of d.targetDeltas) {
    const changes = [
      ["baseline", t.baselineEntriesDelta],
      ["replay seeds", t.replayDelta],
      ["passed", t.replayDelta ? 0 : t.passedDelta],
      ["partial", t.replayDelta ? 0 : t.partialDelta],
      ["failed", t.failedDelta],
      ["skipped", t.skippedDelta],
    ]
      .filter(([, n]) => n)
      .map(([label, n]) => `${signed(n)} ${label}`);
    const delta = !baseline ? "n/a" : changes.length ? `**${changes.join(", ")}**` : "unchanged";
    append(
      `| ${escapeCell(t.target)} | ${escapeCell(t.suiteLabel)} | ${t.current ? `${t.current.completed}/${t.current.requested}` : "n/a"} | ${t.current?.baselineEntries ?? "n/a"} | ${t.current?.passed ?? 0} | ${t.current?.partial ?? 0} | ${t.current?.failed ?? 0} | ${t.current?.skipped ?? 0} | ${delta} |\n`,
    );
  }
  appendBaselineBreakdown(append, current, baseline);
  if (d.signatureDeltas.length) {
    append(
      "\n| Failure signature | Target(s) | Baseline | This PR | Change |\n| --- | --- | ---: | ---: | --- |\n",
    );
    for (const s of d.signatureDeltas) {
      const change = !baseline
        ? "n/a"
        : s.delta
          ? `**${signed(s.delta)} (${s.state})**`
          : "unchanged";
      append(
        `| ${escapeCell(s.signature)} | ${s.targets.map(escapeCell).join(", ")} | ${s.baselineCount ?? "n/a"} | ${s.currentCount} | ${change} |\n`,
      );
    }
  }
  out += `\n<details>\n<summary>Full conformance breakdown and diagnostics (${(current.elapsedMs / 1000).toFixed(1)}s)</summary>\n\n`;
  for (const s of current.suites) {
    append(
      `- ${escapeCell(s.label)}: ${s.completed}/${s.requested} completed, ${(s.elapsedMs / 1000).toFixed(1)}s, exit ${s.exitCode}${s.fatal ? ", fatal" : ""}\n`,
    );
  }
  const diagnostics = current.suites
    .flatMap((s) => s.diagnostics)
    .join("\n")
    // oxlint-disable-next-line no-control-regex -- Strip control characters from untrusted Markdown.
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, " ")
    .replaceAll("\u2014", "-")
    .replaceAll("`", "'")
    .replaceAll("<", "‹")
    .replaceAll(">", "›")
    .replaceAll("@", "＠");
  const closing =
    "\n```\n\nRun locally with `bash scripts/run-conformance.sh smoke` (requires \`VERDICT_PG_TEST_URL\`).\n</details>\n";
  out += "\n```text\n";
  const budget = MAX_COMMENT_LENGTH - out.length - closing.length;
  return (
    out +
    (diagnostics.length > budget
      ? diagnostics.slice(0, budget - 20) + "\n[truncated]"
      : diagnostics) +
    closing
  );
}

/** Encode punctuation so artifact text cannot introduce Markdown or mentions. */
function escapeCell(value) {
  return (
    String(value ?? "")
      .slice(0, 1000)
      // oxlint-disable-next-line no-control-regex -- Strip control characters from untrusted Markdown.
      .replace(/[\u0000-\u001f\u007f]/g, " ")
      .replaceAll("\u2014", "-")
      .replace(/[&<>|\\`*_[\]()!@~:#/]/g, (c) => `&#${c.charCodeAt(0)};`)
  );
}

/** Format a single safe GitHub Actions workflow command. */
export function formatWorkflowAnnotation(report) {
  const failed = shouldFailConformance(report);
  const elapsed = (report.elapsedMs / 1000).toFixed(1) + "s";
  const title = `Conformance (${report.mode}): ${failed ? (report.totalFailed > 0 ? `${report.totalFailed} failed` : "Incomplete or fatal suite") : "All passing"}`;
  const signatures = Object.entries(report.signatures ?? {})
    .sort(([a, x], [b, y]) => y.count - x.count || a.localeCompare(b))
    .slice(0, 6)
    .map(([name, entry]) => `${name} (${entry.count})`)
    .join(", ");
  const message = `${report.totalPassed} passed, ${report.totalPartial} partial, ${report.totalFailed} failed, ${report.totalSkipped} skipped in ${elapsed}${failed && signatures ? `; signatures: ${signatures}` : ""}.`;
  // oxlint-disable-next-line no-control-regex -- Prevent workflow command injection.
  const clean = (value) =>
    String(value)
      // oxlint-disable-next-line no-control-regex -- Prevent workflow command injection.
      .replace(/[\u0000-\u001f\u007f\u2014]/g, "-")
      .replaceAll("%", "%25");
  return `::${failed ? "error" : "notice"} title=${clean(title).replaceAll(":", "%3A").replaceAll(",", "%2C")}::${clean(message)}`;
}

/** Render a bounded GitHub Actions job summary. */
export function renderJobSummary(report, context = {}) {
  const elapsed = (report.elapsedMs / 1000).toFixed(1);
  const status = shouldFailConformance(report)
    ? report.totalFailed > 0
      ? `Failing (${report.totalFailed} failures)`
      : "Incomplete or fatal suite"
    : "All passing";
  const sha = context.headSha ?? report.headSha;
  const shortSha = /^[a-f0-9]{7,40}$/i.test(sha ?? "") ? ` \`${escapeCell(sha.slice(0, 7))}\`` : "";
  let out = `### Conformance Summary (${escapeCell(report.mode)}): ${status}\n\nEvaluated${shortSha} in \`${elapsed}s\` (\`${report.totalPassed}\` passed, \`${report.totalPartial}\` partial, \`${report.totalFailed}\` failed, \`${report.totalSkipped}\` skipped).\n\n| Target | Suite | Evaluated | Baseline | Passed | Partial | Failed | Skipped |\n| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |\n`;
  const append = (line) => {
    if (out.length + line.length < 40000) out += line;
  };
  for (const t of report.targets)
    append(
      `| ${escapeCell(t.target)} | ${escapeCell(t.suiteLabel)} | ${t.completed}/${t.requested} | ${t.baselineEntries ?? "n/a"} | ${t.passed} | ${t.partial} | ${t.failed} | ${t.skipped} |\n`,
    );
  appendBaselineBreakdown(append, report);
  const signatures = Object.entries(report.signatures ?? {}).sort(
    ([a, x], [b, y]) => y.count - x.count || a.localeCompare(b),
  );
  if (signatures.length) {
    append("\n| Failure signature | Target(s) | Failures |\n| --- | --- | ---: |\n");
    for (const [name, entry] of signatures)
      append(
        `| ${escapeCell(name)} | ${entry.targets.map(escapeCell).join(", ")} | ${entry.count} |\n`,
      );
  }
  out += `\n<details>\n<summary>Full conformance breakdown and diagnostics (${elapsed}s)</summary>\n\n`;
  for (const s of report.suites)
    append(
      `- ${escapeCell(s.label)}: ${s.completed}/${s.requested} completed, ${(s.elapsedMs / 1000).toFixed(1)}s, exit ${s.exitCode}${s.fatal ? ", fatal" : ""}\n`,
    );
  const diagnostics = report.suites
    .flatMap((s) => s.diagnostics)
    .join("\n")
    // oxlint-disable-next-line no-control-regex -- Sanitize untrusted diagnostics.
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, " ")
    .replaceAll("\u2014", "-")
    .replaceAll("`", "'")
    .replaceAll("<", "‹")
    .replaceAll(">", "›")
    .replaceAll("@", "＠");
  const closing = `\n\`\`\`\n\nRun locally with \`bash scripts/run-conformance.sh ${report.mode}\` (requires \`VERDICT_PG_TEST_URL\`).\n</details>\n`;
  out += "\n```text\n";
  const budget = Math.max(0, MAX_COMMENT_LENGTH - out.length - closing.length);
  return (
    out +
    (diagnostics.length > budget
      ? diagnostics.slice(0, Math.max(0, budget - 12)) + "\n[truncated]"
      : diagnostics) +
    closing
  );
}

function appendBaselineBreakdown(append, current, baseline) {
  if (!current.totalBaselineEntries && !baseline?.totalBaselineEntries) return;
  append("\n**Known-failure baseline breakdown**\n\n| Check category | Target(s) | Baseline | This PR | Change |\n| --- | --- | ---: | ---: | ---: |\n");
  const categories = new Set([...Object.keys(baseline?.baselineChecks ?? {}), ...Object.keys(current.baselineChecks ?? {})]);
  if (!categories.size) {
    const before = baseline?.totalBaselineEntries;
    const after = current.totalBaselineEntries;
    const change = before === undefined || after === undefined ? "n/a" : after - before;
    append(`| All checks | n/a | ${before ?? "n/a"} | ${after ?? "n/a"} | ${change} |\n`);
  }
  for (const category of [...categories].sort()) {
    const before = Object.hasOwn(baseline?.baselineChecks ?? {}, category) ? baseline.baselineChecks[category] : null;
    const after = Object.hasOwn(current.baselineChecks ?? {}, category) ? current.baselineChecks[category] : null;
    const targets = new Set([...(before?.targets ?? []), ...(after?.targets ?? [])]);
    const oldCount = before?.count ?? (baseline?.baselineChecks || baseline?.totalBaselineEntries === 0 ? 0 : null);
    const newCount = after?.count ?? (current.baselineChecks || current.totalBaselineEntries === 0 ? 0 : null);
    const change = oldCount === null || newCount === null ? "n/a" : newCount - oldCount;
    append(`| ${escapeCell(category)} | ${[...targets].map(escapeCell).join(", ")} | ${oldCount ?? "n/a"} | ${newCount ?? "n/a"} | ${change > 0 ? "+" : ""}${change} |\n`);
  }
}

const MAX_ARTIFACT_BYTES = 5 * 1024 * 1024;

function matchesWorkflowRunPull(pull, run) {
  return (
    pull?.state === "open" &&
    Number.isSafeInteger(run?.head_repository?.id) &&
    run.head_repository.id > 0 &&
    typeof run?.head_branch === "string" &&
    run.head_branch.length > 0 &&
    pull.head?.sha === run.head_sha &&
    pull.head?.ref === run.head_branch &&
    pull.head?.repo?.id === run.head_repository.id
  );
}

/** Validate the current pull request before allowing a comment mutation. */
export async function resolvePullRequest(api, run, report) {
  if (
    !Number.isSafeInteger(run?.head_repository?.id) ||
    run.head_repository.id <= 0 ||
    !run?.head_branch
  )
    return null;
  for (const number of new Set((run.pull_requests ?? []).map((p) => p.number))) {
    const pull = await api(`/pulls/${number}`);
    if (matchesWorkflowRunPull(pull, run)) return pull;
  }
  const matches = new Map();
  for (let page = 1; page <= 5; page++) {
    const pulls = await api(`/pulls?state=open&per_page=100&page=${page}`);
    if (!Array.isArray(pulls)) return null;
    for (const pull of pulls) if (matchesWorkflowRunPull(pull, run)) matches.set(pull.number, pull);
    if (pulls.length < 100) break;
    if (page === 5) return null;
  }
  if (matches.size !== 1) return null;
  const candidate = matches.get(report.prNumber) ?? [...matches.values()][0];
  const pull = await api(`/pulls/${candidate.number}`);
  return matchesWorkflowRunPull(pull, run) ? pull : null;
}

/** Update only a comment owned by the workflow bot. Recheck the head immediately before writing. */
export async function upsertConformanceComment(api, pull, run, body) {
  let existing;
  for (let page = 1; ; page++) {
    const comments = await api(`/issues/${pull.number}/comments?per_page=100&page=${page}`);
    existing = comments.find(
      (c) => c.user?.login === "github-actions[bot]" && c.body?.startsWith(COMMENT_MARKER),
    );
    if (existing || comments.length < 100) break;
  }
  const latest = await api(`/pulls/${pull.number}`);
  if (!matchesWorkflowRunPull(latest, run)) return false;
  if (existing) await api(`/issues/comments/${existing.id}`, { method: "PATCH", body });
  else await api(`/issues/${pull.number}/comments`, { method: "POST", body });
  return true;
}

/** Extract only the named report, with bounded compressed and expanded sizes. */
export async function readArtifact(api, runId) {
  const { artifacts = [] } =
    (await api(`/actions/runs/${runId}/artifacts?name=conformance-report&per_page=100`)) ?? {};
  const artifact = artifacts.find(
    (a) => !a.expired && a.name === "conformance-report" && a.size_in_bytes <= MAX_ARTIFACT_BYTES,
  );
  if (!artifact) return null;
  const directory = mkdtempSync(join(tmpdir(), "conformance-report-"));
  try {
    const bytes = await api(`/actions/artifacts/${artifact.id}/zip`, { binary: true });
    const zip = join(directory, "report.zip");
    writeFileSync(zip, bytes);
    const raw = execFileSync("unzip", ["-p", zip, "conformance-smoke.json"], {
      encoding: "utf8",
      maxBuffer: MAX_ARTIFACT_BYTES,
      timeout: 10000,
    });
    const report = parseConformanceReport(raw);
    const expected = {
      reproducers: [2, [["go-reproducers", 2]]],
      level1: [25, [["go-dynamic", 25], ["go-l1-aot-specialized", 3], ["go-l1-aot-shared", 3]]],
      "level2-pg": [25, [["go-pgx", 25], ["go-stdsql", 25], ["go-sqlgen-inline", 25], ["go-l2-aot-specialized", 3], ["go-l2-aot-shared", 3]]],
      negative: [150, [["go-negative", 150]]],
    };
    expected["scenarios-pg"] = [19, expected["level2-pg"][1].map(([name]) => [name, 19])];
    // The default-branch reporter also reads PR artifacts that add SQLite.
    if (report.suites.some(s => s.id.endsWith("-sqlite"))) {
      expected["reproducers-sqlite"] = [2, [["go-sqlite-reproducers", 2]]];
      expected["level1-sqlite"] = [25, [["go-sqlite", 25]]];
      expected["level2-sqlite"] = [25, [["go-sqlite", 25]]];
      expected["scenarios-sqlite"] = [19, [["go-sqlite", 19]]];
    }
    const valid = Object.entries(expected).every(([id, [count, names]]) => {
      const suite = report.suites.find(s => s.id === id);
      const replay = ["level1", "level2-pg"].includes(id);
      if (!suite || suite.targets.length !== names.length ||
          (replay ? suite.requested < count : suite.requested !== count)) return false;
      const aotCount = suite.targets.find(t => t.target.endsWith("-aot-specialized"))?.requested;
      return names.every(([name, requested]) => {
        const target = suite.targets.find(t => t.target === name);
        if (!target || target.requested < requested) return false;
        if (!replay) return target.requested === requested;
        return target.requested === (name.includes("-aot-") ? aotCount : suite.requested);
      });
    });
    return report.mode === "smoke" && report.suites.length === Object.keys(expected).length && valid ? report : null;
  } catch (error) {
    console.warn("Invalid conformance artifact:", error.message);
    return null;
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

/** Use the newest completed base run with an available smoke report, including failed CI runs. */
export async function findBaseline(api, ref, workflowId) {
  const { workflow_runs: runs = [] } =
    (await api(
      `/actions/workflows/${workflowId}/runs?event=push&status=completed&branch=${encodeURIComponent(ref)}&per_page=15&page=1`,
    )) ?? {};
  let checked = 0;
  for (const run of runs) {
    if (run.conclusion === "cancelled") continue;
    if (++checked > 10) break;
    const report = await readArtifact(api, run.id);
    if (report) return { ...report, headSha: run.head_sha };
  }
  return null;
}

async function main() {
  const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, "utf8"));
  const run = event.workflow_run;
  if (run.event !== "pull_request" || run.conclusion === "cancelled") return;
  const repo = event.repository.full_name;
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo)) throw new Error("Invalid repository");
  const api = async (path, options = {}) => {
    const response = await fetch(`https://api.github.com/repos/${repo}${path}`, {
      method: options.method ?? "GET",
      headers: {
        Authorization: `Bearer ${process.env.GITHUB_TOKEN}`,
        Accept: "application/vnd.github+json",
        "Content-Type": "application/json",
        "X-GitHub-Api-Version": "2022-11-28",
      },
      body: options.body === undefined ? undefined : JSON.stringify({ body: options.body }),
    });
    if (response.status === 404 && !options.method) return null;
    if (!response.ok) throw new Error(`GitHub API: ${response.status} ${path}`);
    if (!options.binary) return response.json();
    const chunks = [];
    let length = 0;
    for await (const chunk of response.body) {
      length += chunk.length;
      if (length > MAX_ARTIFACT_BYTES) throw new Error("Artifact exceeds size limit");
      chunks.push(chunk);
    }
    return Buffer.concat(chunks);
  };
  const report = await readArtifact(api, run.id);
  if (!report) return;
  const pull = await resolvePullRequest(api, run, report);
  if (!pull) return;
  const baseline = await findBaseline(api, pull.base.ref, run.workflow_id);
  await upsertConformanceComment(
    api,
    pull,
    run,
    renderConformanceComment(report, baseline, {
      headSha: run.head_sha,
      baseRef: pull.base.ref,
      runUrl: `https://github.com/${repo}/actions/runs/${run.id}`,
    }),
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
