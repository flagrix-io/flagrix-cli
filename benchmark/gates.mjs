/**
 * Turning a benchmark report into a pass/fail verdict for CI.
 *
 * Kept apart from run.mjs, which performs a run on import, so the decision can
 * be tested against recorded reports — including the one where scanner-core
 * 0.7.0 called evanw/esbuild high-risk and unsafe to clone.
 *
 * The contract is the six `gates`, the run having actually finished, and every
 * completed sample landing inside its expected verdict. A sample that misses
 * its verdict fails the run unless reference-review.json accepts that miss
 * (see `acceptedMiss`).
 *
 * Misses used to be a warning only. Commit 94391cb made them one because
 * failing would have blocked the release that fixed esbuild while two
 * Docusaurus false alarms were still open. The cost showed on CLI v0.14.0:
 * engine 0.16.0 took noisy-oven-sh-bun, noisy-electron and noisy-vscode from
 * low to medium on the snapshot reader, the release run logged "3 completed
 * sample(s) missed their expected verdict", then "all gates passed", and
 * published. An aggregate gate cannot see that: three medium verdicts move no
 * threshold. Recording an accepted miss is what the warning used to ask for;
 * now it is what lets a known miss through, and nothing else does.
 */

const VERDICT_RANK = { low: 0, medium: 1, high: 2 }
export const READERS = ["tarball", "per-file"]

/**
 * A completed sample whose verdict fell outside its expected min/max.
 * Rows from reports older than `verdictPass` fall back to `testPassed`.
 */
function missedVerdict(row) {
  if (row.status !== "completed") return false
  if (typeof row.verdictPass === "boolean") return !row.verdictPass
  return row.testPassed === false
}

function isVerdict(value) {
  return typeof value === "string" && Object.hasOwn(VERDICT_RANK, value)
}

/**
 * The reader that produced a row's verdict. A fixture is always read file by
 * file, even in a tarball run (it has no archive to offer), so the run's
 * reader would misdescribe it. Rows from before `readMode` take the run's.
 */
export function readerOf(row, runReader) {
  return READERS.includes(row.readMode) ? row.readMode : runReader
}

/** The direction a verdict can be worse in, from what the sample expects. */
function noWorseThan(row, verdict) {
  const actual = VERDICT_RANK[row.actualVerdict]
  const limit = VERDICT_RANK[verdict]
  if (actual === undefined || limit === undefined) return false
  // A malicious sample is expected at or above a verdict: lower is worse.
  if (row.minimumExpectedVerdict) return actual >= limit
  // A clean sample is expected at or below one: higher is worse.
  return actual <= limit
}

/**
 * Entries in reference-review.json `acceptedMisses` that cannot be applied:
 * each names the reader(s), the verdict it accepts, the ref it was reviewed
 * at and a reason. One missing any of them matches nothing, so the miss it
 * was written for still fails — but say why, or the fix looks unexplained.
 */
export function invalidAcceptedMisses(acceptedMisses) {
  const problems = []
  if (acceptedMisses === undefined) return problems
  if (acceptedMisses === null || typeof acceptedMisses !== "object" || Array.isArray(acceptedMisses)) {
    return ["reference-review.json acceptedMisses must be an object keyed by sample id"]
  }
  for (const [sampleId, entries] of Object.entries(acceptedMisses)) {
    if (!Array.isArray(entries)) {
      problems.push(`reference-review.json acceptedMisses.${sampleId} must be a list`)
      continue
    }
    entries.forEach((entry, index) => {
      const where = `reference-review.json acceptedMisses.${sampleId}[${index}]`
      const missing = []
      if (
        !Array.isArray(entry?.readers) ||
        entry.readers.length === 0 ||
        !entry.readers.every((reader) => READERS.includes(reader))
      ) {
        missing.push(`readers (a non-empty list of ${READERS.join(" / ")})`)
      }
      if (!isVerdict(entry?.verdict)) missing.push("verdict (low / medium / high)")
      if (typeof entry?.ref !== "string" || entry.ref === "") missing.push("ref")
      if (typeof entry?.reason !== "string" || entry.reason.trim() === "") missing.push("reason")
      if (missing.length) problems.push(`${where} is missing ${missing.join(", ")}`)
    })
  }
  return problems
}

/**
 * The reference-review.json entry that accepts this row's miss on this
 * reader, or null.
 *
 * It has to name the sample, the reader the run used, and the ref the row was
 * read at, and the row's verdict must be no worse than the one it accepts: an
 * entry accepting medium on a clean repository does not cover high. A pin
 * bump re-opens the question, as it does for accepted findings.
 */
export function acceptedMiss(acceptedMisses, row, reader) {
  const entries = acceptedMisses?.[row.sampleId]
  if (!Array.isArray(entries) || invalidAcceptedMisses({ [row.sampleId]: entries }).length) {
    return null
  }
  return (
    entries.find(
      (entry) =>
        entry.readers.includes(reader) &&
        entry.ref === row.immutableRef &&
        noWorseThan(row, entry.verdict)
    ) ?? null
  )
}

function expectation(row) {
  if (row.minimumExpectedVerdict) return `at least ${row.minimumExpectedVerdict}`
  if (row.maximumExpectedVerdict) return `at most ${row.maximumExpectedVerdict}`
  return "no verdict"
}

function describeMiss(row) {
  const score = typeof row.actualScore === "number" ? `, score ${+row.actualScore.toFixed(3)}` : ""
  return `${row.sampleId} → ${row.actualVerdict}${score}, expected ${expectation(row)}`
}

/**
 * `{ problems, warnings }` — a non-empty `problems` means the run failed.
 *
 * `report` is a run's `{ metrics, results }`. A miss is matched against the
 * reader that produced its row (`readerOf`), which for a GitHub sample is the
 * one the run asked for — `everyGitHubSampleReadAsRequested` fails the run
 * otherwise. `requireEveryGate` is false for a `--corpus` /
 * `--sample` / `--limit` run, which cannot evaluate the gates belonging to
 * the corpora it left out. `acceptedMisses` is reference-review.json's
 * `acceptedMisses`.
 */
export function gateReport(report, { requireEveryGate = true, acceptedMisses = {} } = {}) {
  const { metrics, results } = report
  const problems = []
  const warnings = []

  // Completeness is half the check, and the half that is easy to lose. A run
  // that dies partway — usually an exhausted GitHub quota, which run.mjs
  // breaks out of rather than throwing — leaves every sample it never reached
  // out of the metrics, so the gates it does report are computed from
  // whatever it managed to read. One such run has been observed reporting
  // four green gates without ever reaching the repository whose regression
  // prompted all of this.
  if (metrics.samplesCompleted < metrics.samplesDefined) {
    // Say which kind of shortfall it is. A sample that errored was reached
    // and failed; one that was never attempted means the run abandoned the
    // rest of the corpus, which is what an exhausted GitHub quota looks like
    // — and the corpora at the end of the list never get a gate at all.
    const attempted = metrics.samplesAttempted ?? metrics.samplesCompleted
    const unattempted = metrics.samplesDefined - attempted
    const errored = attempted - metrics.samplesCompleted
    const detail = [
      errored > 0 ? `${errored} errored` : null,
      unattempted > 0 ? `${unattempted} never attempted` : null,
    ]
      .filter(Boolean)
      .join(", ")
    problems.push(
      `only ${metrics.samplesCompleted} of ${metrics.samplesDefined} samples completed` +
        ` (${detail}) — the gates below were computed from a partial run`
    )
  }

  for (const [name, value] of Object.entries(metrics.gates ?? {})) {
    if (value === false) problems.push(`gate failed: ${name}`)
    // A gate that could not be evaluated is a skipped check, not a passed one.
    else if (value === null && requireEveryGate) {
      problems.push(`gate not evaluated: ${name}`)
    }
  }

  problems.push(...invalidAcceptedMisses(acceptedMisses))

  // Per-sample verdicts. Without the rows there is nothing to hold an
  // acceptance against, so a report that has misses and no rows fails.
  if (!Array.isArray(results)) {
    if (metrics.samplesPassed < metrics.samplesCompleted) {
      problems.push(
        `${metrics.samplesCompleted - metrics.samplesPassed} completed sample(s) missed` +
          " and the report has no per-sample results to check them against reference-review.json"
      )
    }
    return { problems, warnings }
  }

  const runReader = metrics.requestedReadMode
  const missed = new Set()
  for (const row of results) {
    if (!missedVerdict(row)) continue
    missed.add(row.sampleId)
    const reader = readerOf(row, runReader)
    const entry = acceptedMiss(acceptedMisses, row, reader)
    if (entry) {
      warnings.push(`accepted miss on the ${reader} reader: ${describeMiss(row)} — ${entry.reason}`)
      continue
    }
    // Say when an entry exists but stops short, so "worse than accepted"
    // does not read as "never reviewed".
    const entries = acceptedMisses?.[row.sampleId]
    const near = (Array.isArray(entries) ? entries : []).find(
      (e) => Array.isArray(e?.readers) && e.readers.includes(reader) && e.ref === row.immutableRef
    )
    problems.push(
      `sample missed its expected verdict on the ${reader} reader: ${describeMiss(row)}` +
        (near
          ? ` (reference-review.json accepts no ${row.minimumExpectedVerdict ? "lower" : "higher"} than ${near.verdict})`
          : "")
    )
  }

  // A sample can also pass its verdict and miss an expected detection
  // category. The category gates (criticalFixtures100Percent and the 90%
  // ones) are the contract for those, so this only reports.
  const categoryOnly = results.filter(
    (row) => row.status === "completed" && !missedVerdict(row) && row.categoryDetected === false
  )
  if (categoryOnly.length) {
    warnings.push(
      `${categoryOnly.length} completed sample(s) missed an expected detection category: ` +
        categoryOnly.map((row) => row.sampleId).join(", ")
    )
  }

  // An acceptance for this reader that no longer matches a miss: the sample
  // is back inside its verdict, or its ref moved. Either way it should go.
  const completed = new Map(
    results.filter((row) => row.status === "completed").map((row) => [row.sampleId, row])
  )
  const accepted = acceptedMisses && typeof acceptedMisses === "object" ? acceptedMisses : {}
  for (const [sampleId, entries] of Object.entries(accepted)) {
    const row = completed.get(sampleId)
    if (!row || missed.has(sampleId) || !Array.isArray(entries)) continue
    const reader = readerOf(row, runReader)
    if (entries.some((e) => Array.isArray(e?.readers) && e.readers.includes(reader))) {
      warnings.push(
        `${sampleId} is accepted as a miss on the ${reader} reader but met its expected verdict` +
          ` (${row.actualVerdict}) — remove the entry from reference-review.json`
      )
    }
  }

  return { problems, warnings }
}

/**
 * Today's report-only summary, for a run without `--enforce-gates`: the same
 * line it always printed, then one line per sample it counts. That count is
 * every completed sample that did not pass, so a sample that met its verdict
 * and missed an expected detection category is in it, and listed as such.
 * Nothing here fails.
 */
export function missWarnings(report) {
  const { metrics, results = [] } = report
  if (!(metrics.samplesPassed < metrics.samplesCompleted)) return []
  const missed = metrics.samplesCompleted - metrics.samplesPassed
  const rows = results.filter((row) => row.status === "completed" && row.testPassed === false)
  return [
    `${missed} completed sample(s) missed their expected verdict` +
      " — review them, and record any accepted false alarm in reference-review.json",
    ...rows.map((row) =>
      missedVerdict(row)
        ? `  ${describeMiss(row)}`
        : `  ${row.sampleId} → ${row.actualVerdict} as expected, but missed an expected detection category`
    ),
  ]
}
