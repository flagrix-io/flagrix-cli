import type {
  FileTreeScanResult,
  GitHubRateLimit,
  GitHubScanResult,
  RiskLevel,
  ScanReadMode,
  SkipReason,
} from "@flagrix/scanner-core"

import { formatDisplayLabel } from "./display-safe.js"
import { describeRateLimit } from "./rate-limit.js"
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
  filesListed?: number
  budgetSkipped?: number
  sampledSkips?: boolean
  skipCounts?: Partial<Record<SkipReason, number>>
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
  reason?: "rate-limit" | "fetch-errors" | "tree-truncated" | "executed-file-too-large" | "scan-budget" | "no-files"
  /** The GitHub limit behind `"rate-limit"`: which one, and when it ends. */
  rateLimit?: GitHubRateLimit
  /**
   * Files that run on clone, install, commit or agent start and were left
   * unread for their size (the engine lists at most 500). Present only when
   * there are some, whatever `reason` says: the engine gives one reason even
   * when several apply.
   */
  unreadExecutedFiles?: string[]
  unreadExecutedCount?: number
  /**
   * True when a repository, folder or archive listing stopped before the end. Only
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
  const listingCut = summary.treeTruncated === true
  const { skipCounts, unreadExecutedCount } = summary as typeof summary & {
    skipCounts?: Coverage["skipCounts"]
    unreadExecutedCount?: number
  }
  const count = (reason: SkipReason) => skipCounts
    ? skipCounts[reason] ?? 0
    : (summary.skippedFiles ?? []).filter(file => file.reason === reason).length
  const budgetSkipped = count("over-file-limit")
  const noFiles = summary.filesScanned === 0 && !summary.incompleteReason
  const complete = summary.complete !== false && !listingCut && !budgetSkipped && !noFiles
  const unreadExecutedFiles = summary.unreadExecutedFiles ?? []
  const filesUnread = count("rate-limited") + count("fetch-failed") +
    (unreadExecutedCount ?? unreadExecutedFiles.length)

  return {
    complete,
    unreliableClear: !complete && result.riskLevel === "low",
    filesRead: summary.filesScanned,
    filesUnread,
    reason: summary.incompleteReason ?? (listingCut ? "tree-truncated" :
      budgetSkipped ? "scan-budget" : noFiles ? "no-files" : undefined),
    ...("rateLimit" in result && result.rateLimit ? { rateLimit: result.rateLimit } : {}),
    ...(budgetSkipped ? { budgetSkipped } : {}),
    ...(!skipCounts && summary.skippedCount > (summary.skippedFiles?.length ?? 0)
      ? { sampledSkips: true } : {}),
    ...(unreadExecutedCount ? { unreadExecutedCount } : {}),
    ...(budgetSkipped || listingCut || noFiles ? {
      filesListed: summary.filesScanned + (summary.skippedCount ?? 0),
      ...(skipCounts ? { skipCounts } : {})
    } : {}),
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
export type ScanReport<T extends ScanResultLike = ScanResultLike> = Omit<T, "executedConfigFloor" | "rateLimit"> & {
  verdict: Verdict
  coverage: Coverage
  rulesVersion?: string
  executedConfigFloor?: ExecutedConfigFloor
}

/**
 * Every engine field is kept so existing consumers don't break, with one
 * correction: `safeToClone` is forced to false when the clear is unreliable.
 * The limit that cut a scan short is in `coverage.rateLimit` only.
 */
export function scanReport<T extends ScanResultLike>(
  result: T,
  rulesVersion?: string
): ScanReport<T> {
  const coverage = coverageOf(result)
  const floor = coverage.unreliableClear ? null : executedConfigFloor(result)
  const { executedConfigFloor: _engineFloor, rateLimit: _limit, ...rest } = result as T & {
    rateLimit?: GitHubRateLimit
  }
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
function namedUnreadFiles(files: readonly string[], total?: number): string {
  const shown = files.slice(0, MAX_NAMED_UNREAD_FILES).map((file) => formatDisplayLabel(file))
  const more = (total ?? files.length) - shown.length
  if (more <= 0) return shown.join(", ")
  const atLeast = total === undefined && files.length >= ENGINE_UNREAD_LIST_CAP ? "at least " : ""
  return `${shown.join(", ")} and ${atLeast}${more} more`
}

const format = (n: number) => n.toLocaleString("en-US")

export function coverageHeadline(coverage: Coverage): string {
  if (coverage.listingCut) return `Limited coverage · ${format(coverage.filesRead)} ${coverage.filesRead === 1 ? "file" : "files"} checked. Listing truncated, total unknown`
  if (coverage.budgetSkipped && coverage.filesListed !== undefined) {
    return `Limited coverage · ${format(coverage.filesRead)} of ${format(coverage.filesListed)} ${coverage.filesListed === 1 ? "file" : "files"} checked`
  }
  return ""
}

/** Explain the coverage gap. Omit the headline if the caller already printed it. */
export function describeCoverage(coverage: Coverage, findingCount: number, includeHeadline = true): string {
  if (coverage.complete) return ""
  const isLocal =
    coverage.readMode === "local" || coverage.readMode === "archive" || coverage.readMode === "tree"
  const notes: string[] = []
  const headline = coverageHeadline(coverage)
  if (includeHeadline && headline) notes.push(headline + ".")
  if (coverage.filesListed !== undefined) notes.push(limitedCoverage(coverage, findingCount))
  if (coverage.reason !== "scan-budget" && coverage.reason !== "no-files" &&
      (coverage.reason !== "tree-truncated" || isLocal)) {
    notes.push(describeReadGap(coverage, findingCount, isLocal))
  }
  return notes.join(" ")
}

function limitedCoverage(coverage: Coverage, findingCount: number): string {
  const counts = coverage.skipCounts
  const detail = [
    coverage.budgetSkipped && `${coverage.sampledSkips ? "at least " : ""}${format(coverage.budgetSkipped)} over the scan budget`,
    counts?.["unsupported-type"] && `${format(counts["unsupported-type"])} unsupported`,
    counts?.["too-large"] && `${format(counts["too-large"])} over the size limit`,
    counts?.["fetch-failed"] && `${format(counts["fetch-failed"])} read failures`,
    counts?.["rate-limited"] && `${format(counts["rate-limited"])} rate-limited`,
    counts?.["path-too-long"] && `${format(counts["path-too-long"])} paths too long`
  ].filter(Boolean).join(", ")
  const findings = findingCount ? "Review the findings. Unchecked files may contain more risks."
    : coverage.filesRead ? "No indicators found in the files checked." : "No file contents were checked."
  const scope = `${detail ? detail + ". " : ""}${findings}`
  if (coverage.reason === "no-files") return scope + " Check the file types and sizes."
  if (coverage.readMode === "archive") {
    return scope + " Archives are limited to 48 MB compressed, 256 MB expanded and 50,000 entries. Review unchecked files before extracting or running anything."
  }
  if (coverage.readMode === "local") {
    return scope + " Scan a smaller folder with flagrix scan ./subdirectory. Local folders have a 100,000-entry and 64-level limit. Main selection limits are 16 MB of source, 4 MB of configs and 1 MB per code file."
  }
  if (coverage.readMode === "per-file" || coverage.readMode === "tarball") {
    return scope + " Review unchecked files on GitHub before cloning or running any code."
  }
  return scope + " Review unchecked files before running any code."
}

function describeReadGap(coverage: Coverage, findingCount: number, isLocal: boolean): string {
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
    const named = unreadExecuted.length > 0 ? ` Over the 1 MB read limit: ${namedUnreadFiles(unreadExecuted, coverage.unreadExecutedCount)}.` : ""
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
      ? ` Also too large to read, though ${one ? "it" : "they"} ${runs}: ${namedUnreadFiles(unreadExecuted, coverage.unreadExecutedCount)}.`
      : ""

  if (coverage.reason === "rate-limit") {
    return (
      `Stopped early — GitHub rate limit: ${counts}, so the rest of the ` +
      `repository was never looked at. ${describeRateLimit(coverage.rateLimit)}${alsoExecuted} ${consequence}`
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
