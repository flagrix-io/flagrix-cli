import type {
  FileTreeScanResult,
  GitHubScanResult,
  RiskLevel,
  ScanReadMode,
} from "@flagrix/scanner-core"

import { formatDisplayLabel } from "./display-safe.js"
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
   * files were never even listed. `"executed-file-too-large"`: a file that
   * runs on its own (a Git hook or config, an install script, a config an
   * editor or agent runs) was over the 1 MB read limit, so it was never read.
   */
  reason?: "rate-limit" | "fetch-errors" | "tree-truncated" | "executed-file-too-large"
  /**
   * Files that run on clone, install, commit or agent start and were left
   * unread for their size (the engine lists at most 500). Present only when
   * there are some, whatever `reason` says: the engine gives one reason even
   * when several apply.
   */
  unreadExecutedFiles?: string[]
  /**
   * True when a local folder or archive listing stopped before the end. Only
   * present then. It is the `"tree-truncated"` reason when nothing else went
   * wrong; with another reason it is the only sign of it.
   */
  listingCut?: true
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
  // scanner-core < 0.14.0 has no such field.
  const unreadExecutedFiles = summary.unreadExecutedFiles ?? []
  // An executed file left unread for its size is skipped as "too-large", like
  // any big bundle, so it is counted from its own list rather than by reason.
  const filesUnread =
    (summary.skippedFiles ?? []).filter(
      (file) => file.reason === "rate-limited" || file.reason === "fetch-failed"
    ).length + unreadExecutedFiles.length

  return {
    complete,
    unreliableClear: !complete && result.riskLevel === "low",
    filesRead: summary.filesScanned,
    filesUnread,
    reason: summary.incompleteReason ?? (listingCut ? "tree-truncated" : undefined),
    ...(unreadExecutedFiles.length > 0 ? { unreadExecutedFiles: [...unreadExecutedFiles] } : {}),
    ...(listingCut ? { listingCut: true as const } : {}),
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

/** How many unread executed files a note names before saying how many more. */
const MAX_NAMED_UNREAD_FILES = 5
/** The engine lists at most this many unread executed files. */
const ENGINE_UNREAD_LIST_CAP = 500

/**
 * The unread executed files as a short list of quoted, escaped names. The
 * names come from the scanned repository, so each is JSON-quoted with control
 * and format characters written as `\uXXXX`, and cut to 80 characters.
 */
function namedUnreadFiles(files: readonly string[]): string {
  const shown = files.slice(0, MAX_NAMED_UNREAD_FILES).map((file) => formatDisplayLabel(file))
  const more = files.length - shown.length
  if (more <= 0) return shown.join(", ")
  const atLeast = files.length >= ENGINE_UNREAD_LIST_CAP ? "at least " : ""
  return `${shown.join(", ")} and ${atLeast}${more} more`
}

/**
 * One or two sentences naming what was missed and why — empty when coverage
 * is whole. Written for human output, Markdown, SARIF, and MCP tool text.
 */
export function describeCoverage(coverage: Coverage, findingCount: number): string {
  if (coverage.complete) return ""

  const isLocal =
    coverage.readMode === "local" || coverage.readMode === "archive" || coverage.readMode === "tree"
  const unreadExecuted = coverage.unreadExecutedFiles ?? []

  const read = `${coverage.filesRead} ${coverage.filesRead === 1 ? "file" : "files"} read`
  const counts = coverage.filesUnread > 0 ? `${read}, ${coverage.filesUnread} left unread` : read
  const consequence = !coverage.unreliableClear
    ? "There may be more than what is reported here."
    : findingCount > 0
      ? "What was read turned up only low-weight findings — that says nothing about the files left unread."
      : "Nothing was found in what was read — that is not the same as nothing being there."

  const one = unreadExecuted.length === 1
  // Git hooks and configs only reach a machine in a folder or archive, never
  // through `git clone`, so a GitHub scan names what runs from the tree.
  const runs = isLocal
    ? one ? "runs on its own" : "run on their own"
    : `${one ? "runs" : "run"} on install or when an editor or agent opens the repository`

  // The engine's reason wins over a cut-short listing, so say it too.
  const alsoCut =
    coverage.listingCut && coverage.reason !== "tree-truncated"
      ? " The file list was also cut short, so some files were never looked at."
      : ""

  if (coverage.reason === "executed-file-too-large") {
    const named = unreadExecuted.length > 0 ? ` Over the 1 MB read limit: ${namedUnreadFiles(unreadExecuted)}.` : ""
    // The size limit is fixed, so unlike a failed read a second scan reads no more.
    const why = isLocal
      ? " Git hooks and configs, install scripts and the files they load, and configs an editor or agent runs all count."
      : " Re-scanning won't change that."
    const where = isLocal ? "before opening or running this project" : "before cloning or installing"
    return (
      `Scan incomplete — ${one ? "a file that" : "files that"} ${runs} ` +
      `${one ? "was" : "were"} too large to read: ${counts}.${named}${why}${alsoCut} ` +
      `Check ${one ? "it" : "them"} yourself ${where}. ${consequence}`
    )
  }

  // The engine gives one reason even when several apply, so an executed file
  // left unread for its size is still named under a rate limit or fetch errors.
  const alsoExecuted =
    unreadExecuted.length > 0
      ? ` Also too large to read, though ${one ? "it" : "they"} ${runs}: ${namedUnreadFiles(unreadExecuted)}.`
      : ""

  if (coverage.reason === "rate-limit") {
    return (
      `Stopped early — GitHub rate limit: ${counts}. Unauthenticated scans share ` +
      `60 API requests an hour and one scan can need up to 200, so the rest of ` +
      `the repository was never looked at. A token raises the limit to 5,000/hour ` +
      `(--token, or GITHUB_TOKEN / FLAGRIX_GITHUB_TOKEN).${alsoExecuted} ${consequence}`
    )
  }

  if (coverage.reason === "tree-truncated") {
    return (
      `Scan incomplete — the file list was cut short: ${counts}. A folder could ` +
      `not be opened, or there were more than 100,000 entries or folders nested ` +
      `deeper than 64, so some files were never looked at.${alsoExecuted} ${consequence}`
    )
  }

  if (isLocal) {
    return (
      `Scan incomplete — some files could not be read: ${counts}. Because not every ` +
      `selected file could be opened, this rests on partial evidence.${alsoExecuted}${alsoCut} ${consequence}`
    )
  }

  return (
    `Scan incomplete — some files could not be read: ${counts}. GitHub did not ` +
    `return the rest, so this rests on partial evidence; re-scanning usually ` +
    `clears it up.${alsoExecuted} ${consequence}`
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
