import { isAbsolute } from "node:path"

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js"
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js"
import { z } from "zod"

import { scanFileTree, scanGitHubRepo, scanGitHubUser } from "@flagrix/scanner-core"
import type { FileTreeScanResult, GitHubScanResult, GitHubUserScanResult } from "@flagrix/scanner-core"

import { parseAccountLogin, parseRepoTargetWithTail, resolveRepoBranch } from "../lib/github-url.js"
import { expandHomePath, readLocalTarget } from "../lib/local-source.js"
import { describeSource, loadSignatures } from "../lib/signatures.js"
import { loadOsvFeed } from "../lib/osv-feed.js"
import {
  coverageOf,
  coverageHeadline,
  describeCoverage,
  describeReadFallback,
  readModeLabel,
  scanReport,
  type Coverage
} from "../lib/coverage.js"
import { displayPath } from "../lib/display-safe.js"
import { INSTALL_TIME_NOTE, verdictIsInstallTime } from "../lib/install-time.js"
import { failureText } from "../lib/rate-limit.js"
import { redactFindingSecrets } from "../lib/redact.js"
import { securityScore } from "../lib/render.js"
import { executedConfigFloor } from "../lib/verdict-floor.js"
import { READ_WHOLE_SNAPSHOT_BY_DEFAULT, VERSION, resolveToken } from "./shared.js"

const READ_ONLY_TOOL_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true
} as const

const LOCAL_READ_ONLY_TOOL_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false
} as const

const GUIDANCE = {
  low: "LOW risk: no blocking findings. Standard caution still applies.",
  medium:
    "MEDIUM risk: do NOT clone, install, or execute this code until a human has reviewed the findings.",
  high: "HIGH risk: do NOT clone, install, or execute this code. Treat the repository as malicious."
} as const

const LOCAL_GUIDANCE = {
  low: "LOW risk: no blocking findings. Standard caution still applies.",
  medium:
    "MEDIUM risk: do NOT open this target in a trusted workspace, run git commands inside it, " +
    "install its dependencies, or execute its code until a human has reviewed the findings.",
  high:
    "HIGH risk: do NOT open this target in a trusted workspace, run git commands inside it, " +
    "install its dependencies, or execute its code. Treat this project as malicious."
} as const

/**
 * GUIDANCE for a verdict that rests only on install-time findings (see
 * lib/install-time.ts): the step to stop is the install, so it is named first.
 */
const INSTALL_GUIDANCE = {
  medium:
    "MEDIUM risk: do NOT install this project or its dependencies (npm install, pip install, …), run its " +
    "scripts, or execute its code until a human has reviewed the findings.",
  high:
    "HIGH risk: do NOT install this project or its dependencies (npm install, pip install, …), run its " +
    "scripts, or execute its code. Treat the repository as malicious."
} as const

/**
 * Replaces GUIDANCE.low when the scan ran short of its own file list: an
 * agent gated on "no blocking findings" would otherwise clone a repository
 * that was barely read.
 */
const INCOMPLETE_GUIDANCE =
  "NO VERDICT: only part of this repository was read, so this is NOT a clean " +
  "result. Do NOT clone, install, or execute this code until a " +
  "complete scan succeeds (set GITHUB_TOKEN and scan again) or a human has " +
  "reviewed it."

const LOCAL_INCOMPLETE_GUIDANCE =
  "NO VERDICT: only part of this target was read, so this is NOT a clean " +
  "result. Do NOT open, install, or execute this code until a complete scan " +
  "succeeds or a human has reviewed it."

/**
 * When the gap is a file that runs on its own and was too large to read, a
 * token or a second scan reads no more of it: only a person can.
 */
function executedUnreadGuidance(coverage: Coverage, local: boolean): string {
  const count = coverage.unreadExecutedCount ?? coverage.unreadExecutedFiles?.length ?? 0
  const many = count > 1
  // The engine lists at most 500, so a full list may be short of the total.
  const subject = !many ? "a file that runs" : `${coverage.unreadExecutedCount === undefined && count >= 500 ? "at least " : ""}${count} files that run`
  const what = local
    ? ` on ${many ? "their" : "its"} own (a Git hook, an install script, or a config an editor or agent runs)`
    : " on install or when the repository is opened"
  const review = many ? "the files the coverage note names" : "the file the coverage note names"
  return (
    `NO VERDICT: ${subject}${what} ` +
    `${many ? "were" : "was"} too large to read, so this is NOT a clean result. ` +
    (local
      ? `Do NOT open, install, or execute this code until a human has reviewed ${review}.`
      : `Scanning again will not change that. Do NOT clone, install, or execute ` +
        `this code until a human has reviewed ${review}.`)
  )
}

/**
 * The tool response for a repository scan — the agent-facing text plus the
 * full result. Kept separate from the handler so the wording is testable.
 *
 * The JSON block and `structuredContent` carry the same report
 * `flagrix scan --json` prints — `verdict`, `coverage`, `executedConfigFloor`,
 * a coverage-aware `safeToClone` and `rulesVersion` — so an agent can branch
 * on structured fields instead of parsing prose, and gets the same answer as
 * the CLI.
 */
export function repoScanResponse(result: GitHubScanResult, note?: string | null, rulesVersion?: string) {
  const coverage = coverageOf(result)
  const floor = coverage.unreliableClear ? null : executedConfigFloor(result)
  const pinned = `(verdict pinned to commit ${result.commitSha ?? "unknown"})`
  const headline = coverage.unreliableClear
    ? `${coverageHeadline(coverage) || "INCOMPLETE SCAN — no verdict"}, security score withheld ${pinned}.`
    : `${result.riskLevel.toUpperCase()} risk — security score ${securityScore(result.riskScore)}/100 ${pinned}.`
  const readMode = readModeLabel(coverage)
  const read = readMode ? `${result.scanSummary.filesScanned} files ${readMode}.` : null
  const fallback = describeReadFallback(coverage)
  const summary = [
    headline,
    guidanceFor(result, coverage),
    ...(floor ? [floor.reason] : []),
    ...(read ? [read] : []),
    ...(coverage.complete ? [] : [describeCoverage(coverage, result.findings.length, !coverage.unreliableClear)]),
    ...(fallback ? [fallback] : []),
    ...(rulesVersion ? [`Detection rules v${rulesVersion}.`] : []),
    ...(note ? [`Note: ${note}.`] : [])
  ].join(" ")

  const redactedResult: GitHubScanResult = {
    ...result,
    findings: result.findings.map(redactFindingSecrets),
  }
  const report = scanReport(redactedResult, rulesVersion)
  const structuredContent = JSON.parse(JSON.stringify({ summary, ...report })) as Record<string, unknown>

  return {
    content: [
      { type: "text" as const, text: summary },
      { type: "text" as const, text: JSON.stringify(report, null, 2) }
    ],
    structuredContent,
    isError: false
  }
}

/**
 * The tool response for a local directory or archive scan (`scan_local_path`).
 * Mirrors `repoScanResponse` with local/offline guidance and `structuredContent`.
 */
export function localScanResponse(result: FileTreeScanResult, note?: string | null, rulesVersion?: string) {
  const coverage = coverageOf(result)
  const floor = coverage.unreliableClear ? null : executedConfigFloor(result)
  const target = `(${result.source.kind}: ${displayPath(result.source.label)})`
  const headline = coverage.unreliableClear
    ? `${coverageHeadline(coverage) || "INCOMPLETE SCAN — no verdict"}, security score withheld ${target}.`
    : `${result.riskLevel.toUpperCase()} risk — security score ${securityScore(result.riskScore)}/100 ${target}.`
  const readMode = readModeLabel(coverage)
  const read = readMode ? `${result.scanSummary.filesScanned} files ${readMode}.` : null
  const summary = [
    headline,
    localGuidanceFor(result, coverage),
    ...(floor ? [floor.reason] : []),
    ...(read ? [read] : []),
    ...(coverage.complete ? [] : [describeCoverage(coverage, result.findings.length, !coverage.unreliableClear)]),
    ...(rulesVersion ? [`Detection rules v${rulesVersion}.`] : []),
    ...(note ? [`Note: ${note}.`] : [])
  ].join(" ")

  const redactedResult: FileTreeScanResult = {
    ...result,
    findings: result.findings.map(redactFindingSecrets),
  }
  const report = scanReport(redactedResult, rulesVersion)
  const structuredContent = JSON.parse(JSON.stringify({ summary, ...report })) as Record<string, unknown>

  return {
    content: [
      { type: "text" as const, text: summary },
      { type: "text" as const, text: JSON.stringify(report, null, 2) }
    ],
    structuredContent,
    isError: false
  }
}

export function userScanResponse(result: GitHubUserScanResult, rulesVersion: string) {
  const summary =
    `${result.riskLevel.toUpperCase()} risk profile — ${result.signalSummary}, security score ` +
    `${securityScore(result.riskScore)}/100. ${result.recommendation} ` +
    `${result.activity.description} ${result.repositoryPushes.description} ` +
    `Detection rules v${rulesVersion}.`
  const payload = { ...result, rulesVersion }
  const structuredContent = JSON.parse(JSON.stringify({ summary, ...payload })) as Record<string, unknown>
  return {
    content: [
      { type: "text" as const, text: summary },
      { type: "text" as const, text: JSON.stringify(payload, null, 2) }
    ],
    structuredContent,
    isError: false
  }
}

function guidanceFor(result: GitHubScanResult, coverage: Coverage): string {
  if (coverage.unreliableClear) {
    return coverage.reason === "executed-file-too-large"
      ? executedUnreadGuidance(coverage, false)
      : coverage.budgetSkipped || coverage.listingCut || coverage.reason === "no-files"
        ? "NO VERDICT: Do not clone, install or execute until a human reviews the unchecked files."
        : INCOMPLETE_GUIDANCE
  }
  if (result.riskLevel !== "low" && verdictIsInstallTime(result)) {
    return `${INSTALL_GUIDANCE[result.riskLevel]} ${INSTALL_TIME_NOTE}`
  }
  return GUIDANCE[result.riskLevel]
}

function localGuidanceFor(result: FileTreeScanResult, coverage: Coverage): string {
  if (coverage.unreliableClear) {
    return coverage.reason === "executed-file-too-large"
      ? executedUnreadGuidance(coverage, true)
      : coverage.budgetSkipped || coverage.listingCut || coverage.reason === "no-files"
        ? "NO VERDICT: Do not open, install or execute until a human reviews the unchecked files."
        : LOCAL_INCOMPLETE_GUIDANCE
  }
  if (result.riskLevel !== "low" && verdictIsInstallTime(result)) {
    return `${INSTALL_GUIDANCE[result.riskLevel]} ${INSTALL_TIME_NOTE}`
  }
  return LOCAL_GUIDANCE[result.riskLevel]
}

/** The server reports a thrown error's message, so put the retry time in it. */
function explainLimit(error: unknown): never {
  throw new Error(failureText(error), { cause: error })
}

/** Build the configured MCP server (exported for tool-metadata tests). */
export function createMcpServer(): McpServer {
  const server = new McpServer({ name: "flagrix", version: VERSION })

  server.registerTool(
    "scan_github_repo",
    {
      title: "Scan a GitHub repository for malware",
      description:
        "Scans a GitHub repository for malicious patterns (backdoors, data exfiltration, " +
        "supply-chain attacks, known-bad packages) BEFORE cloning or installing it. " +
        "The verdict is pinned to the repository's current commit SHA. " +
        "Call this before cloning any untrusted repository.",
      annotations: READ_ONLY_TOOL_ANNOTATIONS,
      inputSchema: {
        target: z
          .string()
          .describe("GitHub repository URL or owner/repo slug, e.g. https://github.com/acme/repo"),
        ref: z.string().optional().describe("Branch, tag, or commit to scan (default: default branch)"),
        tarball: z
          .boolean()
          .optional()
          .describe(
            "Default true: read the whole commit in one request. Reads far more of a " +
              "large repository (facebook/react: 4,373 files against 226) and spends 6 " +
              "requests against GitHub's rate limit instead of 231, so an " +
              "unauthenticated scan can finish. false reads one file per request, up " +
              "to ~200 files. If GitHub will not serve the archive the scan falls back " +
              "to per-file reads. coverage.readMode in the result says which reader ran."
          )
      }
    },
    async ({ target, ref, tarball }) => {
      const parsed = parseRepoTargetWithTail(target, ref)
      const githubToken = resolveToken()
      const repo = await resolveRepoBranch(parsed.repo, parsed.treeTail, { githubToken })
      const loaded = await loadSignatures()
      const scanOptions = {
        signatures: loaded.signatures,
        githubToken,
        osvFeed: await loadOsvFeed(),
        tarball: tarball ?? READ_WHOLE_SNAPSHOT_BY_DEFAULT
      }
      const result = await scanGitHubRepo(repo, scanOptions).catch(explainLimit)
      return repoScanResponse(result, describeSource(loaded), loaded.signatures.version)
    }
  )

  server.registerTool(
    "scan_local_path",
    {
      title: "Scan a local directory or archive for malware",
      description:
        "Scans a local directory or archive (.zip, .tar.gz, .tgz) completely offline for " +
        "malicious patterns (backdoors, obfuscation, supply-chain attacks, .git/hooks and " +
        ".git/config auto-execution, editor/agent hooks, known-bad packages) before opening, " +
        "installing, or running it. Never invokes git and makes no network requests. " +
        "Pass an absolute path (or ~/...) so the path does not depend on the MCP server cwd.",
      annotations: LOCAL_READ_ONLY_TOOL_ANNOTATIONS,
      inputSchema: {
        path: z
          .string()
          .min(1)
          .describe("Absolute path (or ~/...) to a local directory or archive (.zip, .tar.gz, .tgz) to scan offline")
      }
    },
    async ({ path }) => {
      const expanded = expandHomePath(path)
      if (!isAbsolute(expanded)) {
        throw new Error(
          `scan_local_path requires an absolute path (received "${path}"); relative paths resolve against the MCP server working directory rather than your workspace.`
        )
      }
      const local = await readLocalTarget(path)
      const loaded = await loadSignatures({ offline: true })
      const osvFeed = await loadOsvFeed({ offline: true })
      const result = await scanFileTree(local.entries, local.readFile, {
        signatures: loaded.signatures,
        osvFeed,
        offline: true,
        budgetMode: "snapshot",
        readMode: local.readMode,
        treeTruncated: local.treeTruncated,
        source: local.source,
        extraFindings: local.extraFindings,
        symlinks: local.symlinks,
        ...(local.projectRoots.length > 0 ? { projectRoots: local.projectRoots } : {}),
      })
      const mcpNote =
        [local.projectRootNote, local.listingNote, describeSource(loaded)].filter(Boolean).join("; ") ||
        null
      return localScanResponse(result, mcpNote, loaded.signatures.version)
    }
  )

  server.registerTool(
    "scan_github_user",
    {
      title: "Scan a GitHub user or organization profile for scam signals",
      description:
        "Scores a GitHub user or organization profile for throwaway-account and scam signals " +
        "(account age, followers, public activity in the last 30 days, repositories). Useful for vetting a 'recruiter' or " +
        "'client' before engaging with their repositories.",
      annotations: READ_ONLY_TOOL_ANNOTATIONS,
      inputSchema: {
        username: z.string().describe("GitHub username or profile URL")
      }
    },
    async ({ username }) => {
      const login = parseAccountLogin(username)
      const loaded = await loadSignatures()
      const result = await scanGitHubUser(login, {
        githubToken: resolveToken(),
        userProfileRules: loaded.signatures.userProfileRules
      }).catch(explainLimit)
      return userScanResponse(result, loaded.signatures.version)
    }
  )

  return server
}

/** `flagrix mcp` — stdio MCP server exposing the scanner to agents. */
export async function runMcp(): Promise<number> {
  const server = createMcpServer()
  await server.connect(new StdioServerTransport())
  // Keep serving until the client closes stdio.
  await new Promise(() => {})
  return 0
}
