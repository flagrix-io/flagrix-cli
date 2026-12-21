/**
 * The benchmark's pass/fail decision, driven by real recorded runs.
 *
 * Context: `npm run benchmark` used to exit 0 whatever the gates said, so the
 * benchmark could not be wired into CI as a gate — and scanner-core 0.7.0 was
 * published calling evanw/esbuild high-risk and unsafe to clone, with every
 * unit test green. The 0.7.x fixtures are the actual reports from that
 * episode. The 0.14.0 ones are the CLI v0.14.0 release run, which published
 * three clean repositories at medium because a missed verdict only warned.
 */

import { readFileSync } from "node:fs"
import { join } from "node:path"
import { describe, expect, it } from "vitest"
// @ts-expect-error — plain ESM helper shared with benchmark/run.mjs
import { acceptedMiss, gateReport, invalidAcceptedMisses, missWarnings } from "../benchmark/gates.mjs"

/** Read with fs rather than import, which would need a JSON import attribute. */
interface Row {
  sampleId: string
  immutableRef: string
  minimumExpectedVerdict: string
  maximumExpectedVerdict: string
  status: string
  testPassed: boolean
  verdictPass: boolean
  categoryDetected: boolean
  actualVerdict: string
  actualScore: number
  readMode: string
}

function fixture(name: string) {
  const path = join(import.meta.dirname, "fixtures", name)
  return JSON.parse(readFileSync(path, "utf8")) as {
    metrics: {
      samplesDefined: number
      samplesCompleted: number
      samplesPassed: number
      requestedReadMode?: string
      gates: Record<string, boolean | null>
    }
    results?: Row[]
  }
}

const green = fixture("benchmark-green-0.7.1.json")
const partial = fixture("benchmark-partial-run.json")
const regression = fixture("benchmark-regression-0.7.0.json")

const full = { requireEveryGate: true }
const scoped = { requireEveryGate: false }

describe("benchmark gate decision", () => {
  it("no longer passes the 0.7.1 run's two unreviewed misses", () => {
    // Every gate was green, and 112 of 114 samples passed: the two
    // Docusaurus samples still missed their expected verdict. That used to
    // be a warning, so the release went out. Now a miss blocks unless it is
    // recorded as accepted — and this fixture keeps only the metrics, so
    // there are no rows to hold an acceptance against.
    expect(Object.values(green.metrics.gates).every((gate) => gate === true)).toBe(true)
    const { problems } = gateReport({ metrics: green.metrics }, full)
    expect(problems).toEqual([
      "2 completed sample(s) missed and the report has no per-sample results" +
        " to check them against reference-review.json",
    ])
  })

  it("fails the published 0.7.0 regression", () => {
    const { problems, warnings } = gateReport({ metrics: regression.metrics }, full)
    expect(problems).toContain("gate failed: zeroCriticalReferenceFindings")
    // 111 of 114 passed: esbuild plus the two Docusaurus samples.
    expect(problems).toContain(
      "3 completed sample(s) missed and the report has no per-sample results" +
        " to check them against reference-review.json"
    )
    expect(warnings).toEqual([])
  })

  it("fails a run that stopped early, even with every evaluated gate green", () => {
    // This is the trap the completeness check exists for. The run below was
    // cut short by an exhausted GitHub quota; it never reached esbuild, so
    // the gate that should have caught 0.7.0 reported green.
    expect(partial.metrics.gates.zeroCriticalReferenceFindings).toBe(true)
    expect(
      Object.values(partial.metrics.gates).every((gate) => gate === true || gate === null)
    ).toBe(true)

    const { problems } = gateReport({ metrics: partial.metrics }, full)
    expect(problems.some((p: string) => /samples completed/.test(p))).toBe(true)
  })

  it("fails a run whose samples were read by a reader the release does not use", () => {
    // The corpus is only evidence about the code that ships. The offline mock
    // answered the one-request reader's requests with a 404, so every sample
    // fell back to the per-file path and the five gates came back green,
    // measuring a reader that was not the one under test.
    const { problems } = gateReport(
      {
        metrics: {
          samplesDefined: 114,
          samplesCompleted: 114,
          samplesPassed: 114,
          requestedReadMode: "tarball",
          githubSamplesTotal: 50,
          githubSamplesReadAsRequested: 0,
          readModes: { "per-file": 50 },
          readFallbacks: { unavailable: 50 },
          gates: { zeroCriticalReferenceFindings: true, everyGitHubSampleReadAsRequested: false },
        },
      },
      full
    )
    expect(problems).toContain("gate failed: everyGitHubSampleReadAsRequested")
  })

  it("treats an unevaluated gate as skipped on a scoped run, failed on a full one", () => {
    const oneCorpus = {
      samplesDefined: 10,
      samplesCompleted: 10,
      samplesPassed: 10,
      gates: { criticalFixtures100Percent: true, maliciousDetectionAtLeast90Percent: null },
    }
    // `--corpus critical-fixture` cannot evaluate the malicious-package gate.
    expect(gateReport({ metrics: oneCorpus }, scoped).problems).toEqual([])
    expect(gateReport({ metrics: oneCorpus }, full).problems).toContain(
      "gate not evaluated: maliciousDetectionAtLeast90Percent"
    )
  })

  it("reports samples the run never reached, not just the one that errored", () => {
    // The shape of the v0.6.1 release failure. The run stopped on an
    // exhausted GitHub quota at sample 59 of 114, so the malicious-package
    // corpus — last in the list — was never reached and its gate came back
    // null. Reporting results.length as samplesDefined turned a 55-sample
    // shortfall into "58 of 59 completed".
    const { problems } = gateReport(
      {
        metrics: {
          samplesDefined: 114,
          samplesAttempted: 59,
          samplesCompleted: 58,
          samplesPassed: 58,
          gates: { zeroCriticalReferenceFindings: true, maliciousDetectionAtLeast90Percent: null },
        },
      },
      full
    )
    expect(problems[0]).toBe(
      "only 58 of 114 samples completed (1 errored, 55 never attempted)" +
        " — the gates below were computed from a partial run"
    )
    expect(problems).toContain("gate not evaluated: maliciousDetectionAtLeast90Percent")
  })

  it("names every reason rather than stopping at the first", () => {
    const { problems } = gateReport(
      {
        metrics: {
          samplesDefined: 114,
          samplesAttempted: 100,
          samplesCompleted: 100,
          samplesPassed: 90,
          gates: { a: false, b: null, c: true },
        },
      },
      full
    )
    expect(problems).toEqual([
      "only 100 of 114 samples completed (14 never attempted)" +
        " — the gates below were computed from a partial run",
      "gate failed: a",
      "gate not evaluated: b",
      "10 completed sample(s) missed and the report has no per-sample results" +
        " to check them against reference-review.json",
    ])
  })
})

describe("per-sample verdicts", () => {
  // The CLI v0.14.0 release run (Actions run 50380340387), both readers.
  const tarball = fixture("benchmark-release-0.14.0-tarball.json")
  const perFile = fixture("benchmark-release-0.14.0-per-file.json")
  const rows = tarball.results!
  const row = (id: string) => rows.find((r) => r.sampleId === id)!

  /** The tarball run with its three misses accepted at medium, as an owner might have. */
  const acceptAtMedium = (readers: string[]) =>
    Object.fromEntries(
      ["noisy-oven-sh-bun", "noisy-electron", "noisy-vscode"].map((id) => [
        id,
        [{ readers, verdict: "medium", ref: row(id).immutableRef, reason: "reviewed: test data and build tooling" }],
      ])
    )

  /** A copy of `report` with one row replaced. */
  function withRow(report: typeof tarball, id: string, patch: Partial<Row>) {
    return {
      ...report,
      results: report.results!.map((r) => (r.sampleId === id ? { ...r, ...patch } : r)),
    }
  }

  it("would have failed the v0.14.0 release: three clean repositories at medium", () => {
    // What the release log said, then published anyway: every gate green.
    expect(Object.values(tarball.metrics.gates).every((gate) => gate === true)).toBe(true)
    expect(tarball.metrics.samplesPassed).toBe(111)

    const { problems } = gateReport(tarball, full)
    expect(problems).toEqual([
      "sample missed its expected verdict on the tarball reader:" +
        " noisy-vscode → medium, score 0.315, expected at most low",
      "sample missed its expected verdict on the tarball reader:" +
        " noisy-electron → medium, score 0.33, expected at most low",
      "sample missed its expected verdict on the tarball reader:" +
        " noisy-oven-sh-bun → medium, score 0.345, expected at most low",
    ])
  })

  it("passes the v0.14.0 per-file run, which had no misses", () => {
    expect(perFile.metrics.requestedReadMode).toBe("per-file")
    expect(gateReport(perFile, full)).toEqual({ problems: [], warnings: [] })
  })

  it("fails a miss on the per-file reader too", () => {
    const report = withRow(perFile, "noisy-electron", {
      actualVerdict: "medium",
      actualScore: 0.33,
      verdictPass: false,
      testPassed: false,
    })
    expect(gateReport(report, full).problems).toEqual([
      "sample missed its expected verdict on the per-file reader:" +
        " noisy-electron → medium, score 0.33, expected at most low",
    ])
  })

  it("passes a miss that reference-review.json accepts on that reader", () => {
    const { problems, warnings } = gateReport(tarball, {
      ...full,
      acceptedMisses: acceptAtMedium(["tarball"]),
    })
    expect(problems).toEqual([])
    expect(warnings).toHaveLength(3)
    expect(warnings[0]).toBe(
      "accepted miss on the tarball reader: noisy-vscode → medium, score 0.315," +
        " expected at most low — reviewed: test data and build tooling"
    )
  })

  it("does not carry an acceptance from one reader to the other", () => {
    const report = withRow(perFile, "noisy-electron", {
      actualVerdict: "medium",
      verdictPass: false,
      testPassed: false,
    })
    const acceptedMisses = acceptAtMedium(["tarball"])
    expect(gateReport(report, { ...full, acceptedMisses }).problems).toHaveLength(1)
    // Named for both, it covers both.
    expect(
      gateReport(report, { ...full, acceptedMisses: acceptAtMedium(["tarball", "per-file"]) }).problems
    ).toEqual([])
  })

  it("fails a sample accepted at medium that goes to high", () => {
    const report = withRow(tarball, "noisy-electron", { actualVerdict: "high", actualScore: 0.64 })
    const { problems } = gateReport(report, { ...full, acceptedMisses: acceptAtMedium(["tarball"]) })
    expect(problems).toEqual([
      "sample missed its expected verdict on the tarball reader:" +
        " noisy-electron → high, score 0.64, expected at most low (reference-review.json accepts no higher than medium)",
    ])
  })

  it("fails a per-file sample accepted at medium that goes to high", () => {
    const ref = row("noisy-electron").immutableRef
    const acceptedMisses = {
      "noisy-electron": [{ readers: ["per-file"], verdict: "medium", ref, reason: "reviewed" }],
    }
    const missed = { verdictPass: false, testPassed: false }
    const atMedium = withRow(perFile, "noisy-electron", { actualVerdict: "medium", actualScore: 0.33, ...missed })
    const atHigh = withRow(perFile, "noisy-electron", { actualVerdict: "high", actualScore: 0.64, ...missed })
    expect(gateReport(atMedium, { ...full, acceptedMisses }).problems).toEqual([])
    expect(gateReport(atHigh, { ...full, acceptedMisses }).problems).toEqual([
      "sample missed its expected verdict on the per-file reader:" +
        " noisy-electron → high, score 0.64, expected at most low (reference-review.json accepts no higher than medium)",
    ])
  })

  it("fails a miss accepted at another ref, so a pin bump re-opens it", () => {
    const acceptedMisses = acceptAtMedium(["tarball"])
    acceptedMisses["noisy-electron"]![0]!.ref = "f".repeat(40)
    const { problems } = gateReport(tarball, { ...full, acceptedMisses })
    expect(problems).toHaveLength(1)
    expect(problems[0]).toMatch(/noisy-electron → medium/)
  })

  it("reads 'worse' downwards for a sample expected at or above a verdict", () => {
    // A fixture: read file by file even in this tarball run, so that is the
    // reader its acceptance has to name.
    const id = "malicious-osv-mal-2025-15287"
    expect(row(id).minimumExpectedVerdict).toBe("high")
    expect(row(id).readMode).toBe("per-file")
    const acceptedMisses = {
      [id]: [{ readers: ["per-file"], verdict: "medium", ref: row(id).immutableRef, reason: "known gap" }],
    }
    const missed = { verdictPass: false, testPassed: false }
    const atMedium = withRow(tarball, id, { actualVerdict: "medium", ...missed })
    const atLow = withRow(tarball, id, { actualVerdict: "low", actualScore: 0.25, ...missed })
    const options = { ...full, acceptedMisses: { ...acceptAtMedium(["tarball"]), ...acceptedMisses } }
    expect(gateReport(atMedium, options).problems).toEqual([])
    expect(gateReport(atLow, options).problems).toEqual([
      `sample missed its expected verdict on the per-file reader: ${id} → low, score 0.25,` +
        " expected at least high (reference-review.json accepts no lower than medium)",
    ])
  })

  it("rejects an acceptance that leaves out the reader, verdict, ref or reason", () => {
    const acceptedMisses = { "noisy-electron": [{ verdict: "medium", ref: row("noisy-electron").immutableRef }] }
    expect(invalidAcceptedMisses(acceptedMisses)).toEqual([
      "reference-review.json acceptedMisses.noisy-electron[0] is missing" +
        " readers (a non-empty list of tarball / per-file), reason",
    ])
    expect(acceptedMiss(acceptedMisses, row("noisy-electron"), "tarball")).toBeNull()
    // A malformed entry fails the run on its own, and covers nothing.
    const { problems } = gateReport(tarball, { ...full, acceptedMisses })
    expect(problems[0]).toMatch(/acceptedMisses\.noisy-electron\[0\] is missing/)
    expect(problems.filter((p: string) => p.startsWith("sample missed"))).toHaveLength(3)
  })

  it("matches a fixture against the reader that read it, not the run's", () => {
    const id = "malicious-osv-mal-2025-15287"
    const report = withRow(tarball, id, { actualVerdict: "medium", verdictPass: false, testPassed: false })
    const entry = (readers: string[]) => ({
      ...acceptAtMedium(["tarball"]),
      [id]: [{ readers, verdict: "medium", ref: row(id).immutableRef, reason: "known gap" }],
    })
    expect(gateReport(report, { ...full, acceptedMisses: entry(["per-file"]) }).problems).toEqual([])
    expect(gateReport(report, { ...full, acceptedMisses: entry(["tarball"]) }).problems).toEqual([
      `sample missed its expected verdict on the per-file reader: ${id} → medium, score 0.25, expected at least high`,
    ])
  })

  it("reports malformed acceptance shapes instead of throwing", () => {
    const ref = row("noisy-electron").immutableRef
    const shapes: Record<string, unknown>[] = [
      { "noisy-electron": { readers: ["tarball"], verdict: "medium", ref, reason: "not a list" } },
      { "noisy-electron": [{ readers: ["tarball"], verdict: ["medium"], ref, reason: "array verdict" }] },
      { "noisy-electron": [{ readers: ["tarball"], verdict: "constructor", ref, reason: "inherited key" }] },
      { "noisy-electron": [null] },
    ]
    for (const acceptedMisses of shapes) {
      const { problems } = gateReport(tarball, { ...full, acceptedMisses })
      expect(problems[0]).toMatch(/^reference-review\.json acceptedMisses\.noisy-electron/)
      expect(problems.filter((p: string) => p.startsWith("sample missed"))).toHaveLength(3)
    }
    expect(gateReport(tarball, { ...full, acceptedMisses: [] as unknown as Record<string, unknown> }).problems[0])
      .toBe("reference-review.json acceptedMisses must be an object keyed by sample id")
  })

  it("asks for an acceptance to be removed once the sample is back in bounds", () => {
    const { problems, warnings } = gateReport(perFile, { ...full, acceptedMisses: acceptAtMedium(["per-file"]) })
    expect(problems).toEqual([])
    expect(warnings).toContain(
      "noisy-electron is accepted as a miss on the per-file reader but met its expected verdict (low)" +
        " — remove the entry from reference-review.json"
    )
  })

  it("reports, without failing, a sample that only missed a detection category", () => {
    const report = withRow(perFile, "noisy-electron", { categoryDetected: false, testPassed: false })
    const { problems, warnings } = gateReport(report, full)
    expect(problems).toEqual([])
    expect(warnings).toEqual(["1 completed sample(s) missed an expected detection category: noisy-electron"])
  })

  it("keeps today's warning, and only a warning, without --enforce-gates", () => {
    expect(missWarnings(tarball)).toEqual([
      "3 completed sample(s) missed their expected verdict" +
        " — review them, and record any accepted false alarm in reference-review.json",
      "  noisy-vscode → medium, score 0.315, expected at most low",
      "  noisy-electron → medium, score 0.33, expected at most low",
      "  noisy-oven-sh-bun → medium, score 0.345, expected at most low",
    ])
    expect(missWarnings(perFile)).toEqual([])
    // The count has always included category-only misses; each is listed as one.
    const categoryOnly = withRow(
      { ...perFile, metrics: { ...perFile.metrics, samplesPassed: 113 } },
      "noisy-electron",
      { categoryDetected: false, testPassed: false }
    )
    expect(missWarnings(categoryOnly)).toEqual([
      "1 completed sample(s) missed their expected verdict" +
        " — review them, and record any accepted false alarm in reference-review.json",
      "  noisy-electron → low as expected, but missed an expected detection category",
    ])
  })

  it("holds every real accepted miss to the same shape", () => {
    const review = JSON.parse(
      readFileSync(join(import.meta.dirname, "..", "benchmark", "reference-review.json"), "utf8")
    )
    expect(invalidAcceptedMisses(review.acceptedMisses)).toEqual([])
  })
})
