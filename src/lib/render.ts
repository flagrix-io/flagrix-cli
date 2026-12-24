import type { GitHubQuota, GitHubUserScanResult } from "@flagrix/scanner-core"

import {
  coverageOf,
  coverageHeadline,
  describeCoverage,
  describeReadFallback,
  isFileTreeScanResult,
  readModeLabel,
  type ScanResultLike,
} from "./coverage.js"
import { displayPath, displayText } from "./display-safe.js"
import { INSTALL_TIME_NOTE, verdictIsInstallTime } from "./install-time.js"
import { describeQuota } from "./rate-limit.js"
import { executedConfigFloor } from "./verdict-floor.js"

const useColor = process.stdout.isTTY && !process.env.NO_COLOR

const paint = (code: string) => (s: string) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : s)
const bold = paint("1")
const dim = paint("2")
const red = paint("31")
const yellow = paint("33")
const green = paint("32")

const GITHUB_VERDICTS = {
  low: { label: "LOW RISK", verdict: "No blocking findings", color: green },
  medium: { label: "MEDIUM RISK", verdict: "Review before cloning", color: yellow },
  high: { label: "HIGH RISK", verdict: "Do not clone", color: red }
} as const

const LOCAL_VERDICTS = {
  low: { label: "LOW RISK", verdict: "No blocking findings", color: green },
  medium: { label: "MEDIUM RISK", verdict: "Review before opening or running", color: yellow },
  high: { label: "HIGH RISK", verdict: "Do not open or execute", color: red }
} as const

/** The same verdicts when every finding behind them runs on install. */
const INSTALL_VERDICTS = {
  medium: "Review before installing",
  high: "Do not install"
} as const

/** Soft-wrap a prose note into the indented column the result lines use. */
function wrapNote(text: string, indent: string, width = 78): string[] {
  const lines: string[] = []
  let line = ""
  for (const word of text.split(" ")) {
    if (line && (indent + line + " " + word).length > width) {
      lines.push(indent + line)
      line = word
    } else {
      line = line ? `${line} ${word}` : word
    }
  }
  if (line) lines.push(indent + line)
  return lines
}

/** Higher = safer, mirroring the extension's score presentation. */
export function securityScore(riskScore: number): number {
  return 100 - Math.round(riskScore * 100)
}

/** The footer line naming the rules a scan ran with — empty when unknown. */
function rulesLine(rulesVersion?: string): string[] {
  return rulesVersion ? [dim(`  Detection rules v${rulesVersion}.`)] : []
}

function quotaLine(quota?: GitHubQuota): string[] {
  const left = describeQuota(quota)
  return left ? [dim(`  ${left}`)] : []
}

export function targetTitle(result: ScanResultLike): string {
  if (isFileTreeScanResult(result)) return result.source.label
  return `${result.repo.owner}/${result.repo.repo}`
}

export function verdictActionText(result: ScanResultLike): string {
  const isLocal = isFileTreeScanResult(result) && result.source.kind !== "github"
  const table = isLocal ? LOCAL_VERDICTS : GITHUB_VERDICTS
  const v = table[result.riskLevel]
  const installTime = verdictIsInstallTime(result)
  return installTime && result.riskLevel !== "low" ? INSTALL_VERDICTS[result.riskLevel] : v.verdict
}

export function renderRepoResult(result: ScanResultLike, rulesVersion?: string): string {
  const isLocal = isFileTreeScanResult(result) && result.source.kind !== "github"
  const table = isLocal ? LOCAL_VERDICTS : GITHUB_VERDICTS
  const v = table[result.riskLevel]
  const installTime = verdictIsInstallTime(result)
  const verdict = verdictActionText(result)
  const coverage = coverageOf(result)
  const slug = displayPath(targetTitle(result))
  const sha = result.commitSha?.slice(0, 7)
  const kindSuffix = isLocal
    ? result.source.kind === "archive"
      ? " (archive)"
      : result.source.kind === "local"
        ? " (local directory)"
        : ""
    : ""
  const lines: string[] = []

  lines.push("")
  lines.push(`  ${bold(slug)}${sha ? dim(` @ ${sha}`) : kindSuffix ? dim(kindSuffix) : ""}`)
  if (coverage.unreliableClear) {
    // Withhold the clean verdict and the score: both would read as a clean
    // bill of health for files that were never opened.
    const subject = isLocal ? "this target" : "this repository"
    const headline = coverageHeadline(coverage)
    lines.push(headline ? `  ${yellow(bold(headline))}` :
      `  ${yellow(bold("SCAN INCOMPLETE — no verdict"))}  ${dim(`not enough of ${subject} was read to give a verdict`)}`
    )
  } else {
    lines.push(
      `  ${v.color(bold(`${v.label} — ${verdict}`))}  ${dim(`security score ${securityScore(result.riskScore)}/100`)}`
    )
    const floor = executedConfigFloor(result)
    if (floor) for (const line of wrapNote(displayText(floor.reason), "  ")) lines.push(dim(line))
    if (installTime) for (const line of wrapNote(INSTALL_TIME_NOTE, "  ")) lines.push(dim(line))
  }
  const readMode = readModeLabel(coverage)
  lines.push(
    dim(
      `  ${result.scanSummary.filesScanned} files scanned · ${result.scanSummary.dependenciesChecked} dependencies · ${result.findings.length} issue${result.findings.length === 1 ? "" : "s"}${readMode ? ` · ${readMode}` : ""}`
    )
  )

  const fallback = describeReadFallback(coverage)
  if (fallback) {
    lines.push("")
    for (const line of wrapNote(fallback, "  ")) lines.push(dim(line))
  }

  if (!coverage.complete) {
    lines.push("")
    const note = displayText(describeCoverage(coverage, result.findings.length, !coverage.unreliableClear))
    for (const line of wrapNote(note, "  ")) lines.push(yellow(line))
  }

  // File names, snippets and descriptions that quote them come from the
  // scanned target, so a crafted name could otherwise drive the terminal.
  for (const f of result.findings) {
    lines.push("")
    lines.push(`  ${bold(f.severity.toUpperCase())} ${displayText(f.description.trim())}`)
    const file = f.file || f.files?.[0]
    if (file) {
      const anchor = f.evidence?.[0] ? `:${f.evidence[0].line}` : f.line ? `:${f.line}` : ""
      lines.push(dim(`    ${displayPath(file)}${anchor}`))
    }
    for (const e of f.evidence ?? []) {
      lines.push(dim(`      ${String(e.line).padStart(4)}  ${displayText(e.code, true)}`))
    }
  }

  if ("tokenRejected" in result && result.tokenRejected) {
    lines.push(
      dim(
        "  Note: your GitHub token was rejected (401) — scanned anonymously. Update or clear --token / FLAGRIX_GITHUB_TOKEN / GITHUB_TOKEN."
      )
    )
  }
  if (result.commitSha) {
    lines.push("")
    lines.push(dim(`  Verdict applies to commit ${result.commitSha} — re-scan after new pushes.`))
  }
  if ("quota" in result && coverage.reason !== "rate-limit") lines.push(...quotaLine(result.quota))
  lines.push(...rulesLine(rulesVersion))
  lines.push(dim(`  ${result.disclaimer}`))
  lines.push("")
  return lines.join("\n")
}

export function renderUserResult(result: GitHubUserScanResult, rulesVersion?: string): string {
  const v = GITHUB_VERDICTS[result.riskLevel]
  const lines: string[] = []

  lines.push("")
  lines.push(`  ${bold(displayText(result.username))}  ${dim(displayText(result.profileUrl))}`)
  const label =
    result.riskLevel === "low" && result.riskFactors.length > 0
      ? `${v.label} — ${displayText(result.signalSummary)}`
      : v.label
  lines.push(
    `  ${v.color(bold(label))}  ${dim(`security score ${securityScore(result.riskScore)}/100`)}`
  )
  lines.push(
    dim(
      `  ${result.accountAgeDays} days old · ${result.followers} followers · ${result.publicRepos} public repos`
    )
  )
  lines.push(dim(`  ${displayText(result.activity.description)}`))
  lines.push(dim(`  ${displayText(result.repositoryPushes.description)}`))
  for (const f of result.riskFactors) {
    lines.push(`  ${bold("RISK")}  ${displayText(f.description)} ${dim(`(+${Math.round(f.weight * 100)}%)`)}`)
  }
  for (const t of result.trustSignals) {
    lines.push(`  ${bold("TRUST")} ${displayText(t.description)} ${dim(`(${Math.round(t.weight * 100)}%)`)}`)
  }
  lines.push("")
  lines.push(`  ${displayText(result.recommendation)}`)
  if (result.tokenRejected) {
    lines.push(
      dim(
        "  Note: your GitHub token was rejected (401) — scanned anonymously. Update or clear --token / FLAGRIX_GITHUB_TOKEN / GITHUB_TOKEN."
      )
    )
  }
  lines.push(...quotaLine(result.quota))
  lines.push(...rulesLine(rulesVersion))
  lines.push("")
  return lines.join("\n")
}
