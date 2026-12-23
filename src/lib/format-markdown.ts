/**
 * Markdown report renderer for Flagrix scan results.
 */

import type { GitHubFinding } from "@flagrix/scanner-core"

import {
  coverageOf,
  coverageHeadline,
  describeCoverage,
  describeReadFallback,
  isFileTreeScanResult,
  readModeLabel,
  type ScanResultLike,
} from "./coverage.js"
import { INSTALL_TIME_NOTE, verdictIsInstallTime } from "./install-time.js"
import { redactFindingSecrets } from "./redact.js"
import { securityScore, targetTitle, verdictActionText } from "./render.js"
import { executedConfigFloor } from "./verdict-floor.js"

const SEVERITY_ORDER: Record<GitHubFinding["severity"], number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
}

// Strip C0/C1 controls (except \t/\n/\r), Unicode line/paragraph separators,
// zero-width / BOM chars, bidi overrides/isolates, and Unicode Tags (U+E0000..U+E007F)
// so untrusted repo filenames or snippets cannot spoof rendered Markdown.
const UNSAFE_DISPLAY_CHARS =
  /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069\u061c\ufeff\u{e0000}-\u{e007f}]/gu

function sanitizeText(value: string): string {
  return value.replace(UNSAFE_DISPLAY_CHARS, "")
}

/** Escape untrusted text rendered as prose outside code spans/fences. */
function escapeMarkdownProse(value: string): string {
  return sanitizeText(value)
    .replace(/\r?\n/g, " ")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\[/g, "\\[")
    .replace(/\]/g, "\\]")
    .trim()
}

function escapeTableCell(value: string): string {
  return escapeMarkdownProse(value).replace(/\|/g, "\\|")
}

function inlineCode(value: string, inTable = false): string {
  let clean = sanitizeText(value).replace(/\r?\n/g, " ")
  // Per GFM §4.10, table cell splitting runs before code-span parsing, so
  // literal pipes inside table code spans must be backslash-escaped.
  if (inTable) clean = clean.replace(/\|/g, "\\|")
  const longest = Math.max(0, ...[...clean.matchAll(/`+/g)].map((m) => m[0].length))
  const ticks = "`".repeat(longest + 1)
  const pad = clean.startsWith("`") || clean.endsWith("`") ? " " : ""
  return `${ticks}${pad}${clean}${pad}${ticks}`
}

function codeFence(lines: readonly string[]): string {
  const body = lines.map((line) => sanitizeText(line).replace(/\r/g, "")).join("\n")
  const longest = Math.max(2, ...[...body.matchAll(/`+/g)].map((m) => m[0].length))
  const fence = "`".repeat(longest + 1)
  return `${fence}text\n${body}\n${fence}`
}

function sourceLabel(result: ScanResultLike): string {
  if (!isFileTreeScanResult(result)) return "GitHub repository"
  if (result.source.kind === "local") return "Local directory"
  if (result.source.kind === "archive") return "Local archive"
  if (result.source.kind === "github") return "GitHub repository"
  return "File tree"
}

function formatLocation(finding: GitHubFinding): string {
  const file = finding.file || finding.files?.[0]
  if (!file) return "repository"
  const line = finding.evidence?.[0]?.line ?? finding.line
  return line && line > 0 ? `${file}:${line}` : file
}

export function renderMarkdownReport(
  result: ScanResultLike,
  rulesVersion?: string,
  extraNote?: string | null
): string {
  const coverage = coverageOf(result)
  const floor = coverage.unreliableClear ? null : executedConfigFloor(result)
  const installTime = !coverage.unreliableClear && verdictIsInstallTime(result)
  const title = targetTitle(result)
  const readMode = readModeLabel(coverage)
  const scannedAt =
    result.scannedAt instanceof Date
      ? result.scannedAt.toISOString()
      : new Date(result.scannedAt).toISOString()

  const verdictLine = coverage.unreliableClear
    ? `**${coverageHeadline(coverage) || "SCAN INCOMPLETE — No verdict"}**`
    : `**${result.riskLevel.toUpperCase()} RISK — ${verdictActionText(result)}**`

  const scoreLine = coverage.unreliableClear
    ? "Withheld (incomplete scan)"
    : `${securityScore(result.riskScore)}/100`

  const lines: string[] = []
  lines.push(`# Flagrix Security Scan Report: ${escapeTableCell(title)}`)
  lines.push("")
  lines.push("## Summary")
  lines.push("")
  lines.push("| Field | Value |")
  lines.push("| --- | --- |")
  if (!isFileTreeScanResult(result) && result.repo.url) {
    lines.push(`| Target | [${escapeTableCell(title)}](${result.repo.url}) |`)
  } else {
    lines.push(`| Target | ${inlineCode(title, true)} |`)
  }
  lines.push(`| Source | ${sourceLabel(result)} |`)
  if (result.commitSha) {
    lines.push(`| Commit | ${inlineCode(result.commitSha, true)} |`)
  }
  lines.push(`| Verdict | ${verdictLine} |`)
  lines.push(`| Security score | ${scoreLine} |`)
  lines.push(
    `| Coverage | ${result.scanSummary.filesScanned} files scanned · ${result.scanSummary.dependenciesChecked} dependencies · ${result.findings.length} issue${result.findings.length === 1 ? "" : "s"}${readMode ? ` (${readMode})` : ""} |`
  )
  if (rulesVersion) {
    lines.push(`| Detection rules | ${inlineCode(`v${rulesVersion}`, true)} |`)
  }
  lines.push(`| Scanned at | ${inlineCode(scannedAt, true)} |`)

  const notes: string[] = []
  if (floor) notes.push(floor.reason)
  if (installTime) notes.push(INSTALL_TIME_NOTE)
  const fallback = describeReadFallback(coverage)
  if (fallback) notes.push(fallback)
  if (!coverage.complete) notes.push(describeCoverage(coverage, result.findings.length, !coverage.unreliableClear))
  if (extraNote) notes.push(extraNote)

  if (notes.length > 0) {
    lines.push("")
    for (const note of notes) {
      lines.push(`> ${escapeMarkdownProse(note)}`)
    }
  }

  lines.push("")
  lines.push("## Findings")
  lines.push("")

  if (result.findings.length === 0) {
    lines.push(
      !coverage.filesRead
        ? "No file contents were checked."
        : coverage.unreliableClear && !coverageHeadline(coverage)
        ? "No indicators were flagged in the subset of files read, but the scan did not complete."
        : "No known indicators flagged in the scanned files."
    )
  } else {
    const sorted = [...result.findings]
      .map(redactFindingSecrets)
      .sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9))

    lines.push("| Severity | Confidence | Rule / Type | Location | Summary |")
    lines.push("| --- | --- | --- | --- | --- |")
    for (const finding of sorted) {
      const ruleId = finding.pattern ?? finding.type
      lines.push(
        `| ${finding.severity.toUpperCase()} | ${finding.confidence ?? "high"} | ${inlineCode(ruleId, true)} | ${inlineCode(formatLocation(finding), true)} | ${escapeTableCell(finding.description)} |`
      )
    }

    lines.push("")
    lines.push("### Details")

    for (let i = 0; i < sorted.length; i++) {
      const finding = sorted[i]!
      const ruleId = finding.pattern ?? finding.type
      lines.push("")
      lines.push(
        `#### ${i + 1}. [${finding.severity.toUpperCase()}] ${escapeMarkdownProse(ruleId)} — ${inlineCode(formatLocation(finding))}`
      )
      lines.push("")
      lines.push(escapeMarkdownProse(finding.description))
      if (finding.package) {
        lines.push("")
        lines.push(`- **Package:** ${inlineCode(finding.package)}`)
      }
      if (finding.files && finding.files.length > 1) {
        lines.push("")
        lines.push(`- **Related files:** ${finding.files.map((f) => inlineCode(f)).join(", ")}`)
      }
      if (finding.codeExplanation) {
        lines.push("")
        lines.push(`- **Why it matters:** ${escapeMarkdownProse(finding.codeExplanation)}`)
      }
      if (finding.evidence && finding.evidence.length > 0) {
        lines.push("")
        lines.push(
          codeFence(finding.evidence.map((e) => `${String(e.line).padStart(4)}  ${e.code}`))
        )
      } else if (finding.codeSnippet) {
        lines.push("")
        lines.push(codeFence(finding.codeSnippet.split(/\r?\n/)))
      }
    }
  }

  lines.push("")
  lines.push("---")
  lines.push(`*${escapeMarkdownProse(result.disclaimer)}*`)
  lines.push("")
  return lines.join("\n")
}
