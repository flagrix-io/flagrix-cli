import type {
  FileTreeScanResult,
  GitHubScanResult,
  RiskLevel,
  ScanReadMode,
} from "@flagrix/scanner-core"

import { executedConfigFloor, type ExecutedConfigFloor } from "./verdict-floor.js"

export type ScanResultLike = GitHubScanResult | FileTreeScanResult

/**
 * What a scan actually managed to read.
 *
 * A file that was never read cannot clear a repository, so a scan that ran
 * short of its own file list has not earned a verdict of "low risk" — that
 * would be the absence of looking, dressed up as the absence of malware.
 * Findings are the other way round: evidence found is evidence, however
 * little else was read, so a medium/high verdict still stands on its own.
 */
export interface Coverage {
  /** False only when the engine itself reported partial coverage. */
  complete: boolean
  /** A "low" that rests on files which were never read — not a clean bill of health. */
  unreliableClear: boolean
  filesRead: number
  filesUnread: number
  /**
   * `"tree-truncated"`: a local folder or archive listing stopped before the
   * end (entry or depth cap, or a folder that couldn't be opened), so some
   * files were never even listed.
   */
  reason?: "rate-limit" | "fetch-errors" | "tree-truncated"
  /**
   * Which reader produced the evidence. `"tarball"` read the whole commit in
   * one request under a byte budget; `"per-file"` spent one request per file
   * under a file cap; `"local"` read a local directory; `"archive"` read a
   * local `.zip`/`.tar.gz` archive; `"tree"` read a generic file tree;
   * `"unknown"` is an engine that predates the field.
   */
  readMode: ScanReadMode | "unknown"
  /** Why a requested whole-snapshot read did not happen. */
  readFallbackReason?: "too-large" | "unavailable" | "unreadable"
}

export function isFileTreeScanResult(result: ScanResultLike): result is FileTreeScanResult {
  return "source" in result && !("repo" in result)
}

export function coverageOf(result: ScanResultLike): Coverage {
  const summary = result.scanSummary
  // `!== false`, not `=== true`: scanner-core < 0.6.0 has no such field, and a
  // missing field is "unknown", never "incomplete".
  const readMode = summary.readMode ?? "unknown"
  // For a local folder or archive, a listing that stopped early leaves files
  // nobody looked at. GitHub tree truncation is reported by the engine and
  // keeps its own handling.
  const listingCut =
    summary.treeTruncated === true &&
    (readMode === "local" || readMode === "archive" || readMode === "tree")
  const complete = summary.complete !== false && !listingCut
  const filesUnread = (summary.skippedFiles ?? []).filter(
    (file) => file.reason === "rate-limited" || file.reason === "fetch-failed"
  ).length

  return {
    complete,
    unreliableClear: !complete && result.riskLevel === "low",
    filesRead: summary.filesScanned,
    filesUnread,
    reason: summary.incompleteReason ?? (listingCut ? "tree-truncated" : undefined),
    // Same reasoning as `complete` above: scanner-core < 0.8.0 reports no read
    // mode, and a missing field is "unknown" rather than an assumed path.
    readMode,
    readFallbackReason: summary.readFallbackReason
  }
}

/**
 * The decision a gate should act on: the risk level, or "incomplete" when a
 * low verdict rests on files that were never read (the case that exits 4).
 */
export type Verdict = RiskLevel | "incomplete"

/**
 * A scan result as `--json` and the MCP tools emit it: the engine's result
 * plus the CLI's own coverage verdict (`verdict`, `coverage`, `rulesVersion`,
 * `executedConfigFloor`, and coverage-aware `safeToClone`).
 */
export type ScanReport<T extends ScanResultLike = ScanResultLike> = Omit<T, "executedConfigFloor"> & {
  verdict: Verdict
  coverage: Coverage
  rulesVersion?: string
  executedConfigFloor?: ExecutedConfigFloor
}

/**
 * Every engine field is kept so existing consumers don't break, with one
 * correction: `safeToClone` is forced to false when the clear is unreliable.
 */
export function scanReport<T extends ScanResultLike>(
  result: T,
  rulesVersion?: string
): ScanReport<T> {
  const coverage = coverageOf(result)
  const floor = coverage.unreliableClear ? null : executedConfigFloor(result)
  const { executedConfigFloor: _engineFloor, ...rest } = result
  return {
    verdict: coverage.unreliableClear ? "incomplete" : result.riskLevel,
    coverage,
    ...(rulesVersion ? { rulesVersion } : {}),
    ...rest,
    ...(floor ? { executedConfigFloor: floor } : {}),
    safeToClone: result.safeToClone && !coverage.unreliableClear
  }
}

/**
 * One or two sentences naming what was missed and why — empty when coverage
 * is whole. Written for human output, Markdown, SARIF, and MCP tool text.
 */
export function describeCoverage(coverage: Coverage, findingCount: number): string {
  if (coverage.complete) return ""

  const read = `${coverage.filesRead} ${coverage.filesRead === 1 ? "file" : "files"} read`
  const counts = coverage.filesUnread > 0 ? `${read}, ${coverage.filesUnread} left unread` : read
  const consequence = !coverage.unreliableClear
    ? "There may be more than what is reported here."
    : findingCount > 0
      ? "What was read turned up only low-weight findings — that says nothing about the files left unread."
      : "Nothing was found in what was read — that is not the same as nothing being there."

  if (coverage.reason === "rate-limit") {
    return (
      `Stopped early — GitHub rate limit: ${counts}. Unauthenticated scans share ` +
      `60 API requests an hour and one scan can need up to 200, so the rest of ` +
      `the repository was never looked at. A token raises the limit to 5,000/hour ` +
      `(--token, or GITHUB_TOKEN / FLAGRIX_GITHUB_TOKEN). ${consequence}`
    )
  }

  if (coverage.reason === "tree-truncated") {
    return (
      `Scan incomplete — the file list was cut short: ${counts}. The folder or ` +
      `archive has more entries or deeper folders than a scan walks, or a folder ` +
      `could not be opened, so some files were never looked at. ${consequence}`
    )
  }

  if (coverage.readMode === "local" || coverage.readMode === "archive" || coverage.readMode === "tree") {
    return (
      `Scan incomplete — some files could not be read: ${counts}. Because not every ` +
      `selected file could be opened, this rests on partial evidence. ${consequence}`
    )
  }

  return (
    `Scan incomplete — some files could not be read: ${counts}. GitHub did not ` +
    `return the rest, so this rests on partial evidence; re-scanning usually ` +
    `clears it up. ${consequence}`
  )
}

/**
 * A short phrase for the counts line, naming where the files came from. Empty
 * for an engine that reports no read mode, so nothing is claimed about it.
 */
export function readModeLabel(coverage: Coverage): string {
  if (coverage.readMode === "tarball") return "read as one snapshot"
  if (coverage.readMode === "per-file") return "read file by file"
  if (coverage.readMode === "local") return "read from local directory"
  if (coverage.readMode === "archive") return "read from archive"
  if (coverage.readMode === "tree") return "read from file tree"
  return ""
}

const FALLBACK_CAUSE = {
  "too-large": "the repository is too large to download as one archive",
  unavailable: "GitHub would not serve the archive — refused, rate-limited, or unreachable",
  unreadable: "the archive did not parse as a gzipped tar"
} as const

/**
 * One sentence when a whole-snapshot read was asked for and did not happen —
 * empty otherwise, including when none was asked for.
 */
export function describeReadFallback(coverage: Coverage): string {
  if (!coverage.readFallbackReason) return ""
  return (
    `Read file by file: ${FALLBACK_CAUSE[coverage.readFallbackReason]}. A per-file ` +
    `read spends one request per file against a file cap, so on a large ` +
    `repository it covers less than the one-request snapshot would have.`
  )
}
