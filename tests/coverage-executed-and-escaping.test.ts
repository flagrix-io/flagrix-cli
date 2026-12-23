/**
 * scanner-core 0.14.0 coverage and path fields, and terminal escaping (#40).
 *
 * - `"executed-file-too-large"`: a file that runs on its own was over the
 *   1 MB read limit, so a low result over it is no verdict (exit 4), and the
 *   note names the file instead of blaming GitHub or an unreadable folder.
 * - `path-too-long` / `ARCHIVE_PATH_TRAVERSAL` from the engine on local and
 *   tree scans, next to the CLI's own archive check of the same name.
 * - Every file name, snippet and description the terminal prints comes from
 *   the scanned target, so control and format characters are escaped.
 */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { gzipSync } from "node:zlib"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { scanFileTree } from "@flagrix/scanner-core"
import type { FileTreeScanResult, GitHubFinding, GitHubScanResult } from "@flagrix/scanner-core"

import { localScanResponse, repoScanResponse } from "../src/commands/mcp.js"
import { runScan } from "../src/commands/scan.js"
import { EXIT, exitCodeForScan } from "../src/commands/shared.js"
import { coverageOf, describeCoverage, scanReport, type Coverage } from "../src/lib/coverage.js"
import { displayPath, displayText } from "../src/lib/display-safe.js"
import { renderMarkdownReport } from "../src/lib/format-markdown.js"
import { renderSarifReport } from "../src/lib/format-sarif.js"
import { renderRepoResult } from "../src/lib/render.js"
import { loadSignatures } from "../src/lib/signatures.js"

const ESC = String.fromCharCode(0x1b)
const BEL = String.fromCharCode(0x07)
const CR = String.fromCharCode(0x0d)
const RLO = String.fromCharCode(0x202e)
const LINE_SEP = String.fromCharCode(0x2028)
/** The issue's example: an OSC sequence that sets the terminal title. */
const SET_TITLE = `${ESC}]0;pwn${BEL}`

/** True when the text holds a C0/C1 control (bar tab and newline) or a format character. */
function hasRawControl(text: string): boolean {
  return /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\p{Cf}]/u.test(text) || text.includes(LINE_SEP)
}

let tempDirs: string[]
let logs: string[]
let errors: string[]

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  tempDirs.push(dir)
  return dir
}

beforeEach(() => {
  tempDirs = []
  logs = []
  errors = []
  // An empty cache: the scans below run on the rules bundled with the CLI.
  process.env.FLAGRIX_CACHE_DIR = makeTempDir("flagrix-cache-")
  vi.spyOn(console, "log").mockImplementation((s: string) => logs.push(String(s)))
  vi.spyOn(console, "error").mockImplementation((s: string) => errors.push(String(s)))
})

afterEach(() => {
  vi.restoreAllMocks()
  delete process.env.FLAGRIX_CACHE_DIR
  for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true })
})

// ─── Fixtures ────────────────────────────────────────────────────────────────

/** A hook body just over the engine's 1 MB read limit, inert: comments and an echo. */
function oversizedHook(): string {
  return `#!/bin/sh\n${"# padding line for an inert fixture\n".repeat(32_000)}echo done\n`
}

function executedCoverage(overrides: Partial<Coverage> = {}): Coverage {
  return {
    complete: false,
    unreliableClear: true,
    filesRead: 4,
    filesUnread: 1,
    reason: "executed-file-too-large",
    unreadExecutedFiles: [".git/hooks/post-checkout"],
    readMode: "local",
    ...overrides,
  }
}

function githubResult(overrides: Record<string, unknown> = {}): GitHubScanResult {
  return {
    repo: { owner: "example", repo: "demo" },
    commitSha: "0123456789abcdef0123456789abcdef01234567",
    riskLevel: "low",
    riskScore: 0,
    rawRiskScore: 0,
    riskFactors: [],
    findings: [],
    safeToClone: true,
    scannedAt: new Date("2026-12-13T00:00:00Z"),
    disclaimer: "Risk assessment only.",
    scanSummary: {
      filesScanned: 12,
      patternsMatched: 0,
      dependenciesChecked: 0,
      scannedFiles: [],
      skippedFiles: [{ path: "package-hooks/install.js", reason: "too-large" }],
      skippedCount: 1,
      readMode: "tarball",
      complete: false,
      incompleteReason: "executed-file-too-large",
      unreadExecutedFiles: ["package-hooks/install.js"],
    },
    ...overrides,
  } as unknown as GitHubScanResult
}

function treeResult(findings: GitHubFinding[], label = "fixture"): FileTreeScanResult {
  return {
    source: { kind: "archive", label },
    riskLevel: findings.length > 0 ? "high" : "low",
    riskScore: findings.length > 0 ? 0.9 : 0,
    rawRiskScore: findings.length > 0 ? 0.9 : 0,
    riskFactors: [],
    findings,
    safeToClone: findings.length === 0,
    scannedAt: new Date("2026-12-13T00:00:00Z"),
    disclaimer: "Risk assessment only.",
    scanSummary: {
      filesScanned: 1,
      patternsMatched: findings.length,
      dependenciesChecked: 0,
      scannedFiles: [],
      skippedFiles: [],
      skippedCount: 0,
      readMode: "archive",
      complete: true,
    },
  } as unknown as FileTreeScanResult
}

function tarHeader(name: string, size: number, typeFlag: string): Buffer {
  const block = Buffer.alloc(512)
  Buffer.from(name, "utf8").copy(block, 0, 0, 100)
  Buffer.from("0000644\0", "ascii").copy(block, 100)
  Buffer.from("0000000\0", "ascii").copy(block, 108)
  Buffer.from("0000000\0", "ascii").copy(block, 116)
  Buffer.from(size.toString(8).padStart(11, "0") + "\0", "ascii").copy(block, 124)
  Buffer.from("00000000000\0", "ascii").copy(block, 136)
  block.write("        ", 148, "ascii")
  block.write(typeFlag, 156, "ascii")
  block.write("ustar\0", 257, "ascii")
  block.write("00", 263, "ascii")
  let sum = 0
  for (const byte of block) sum += byte
  Buffer.from(sum.toString(8).padStart(6, "0") + "\0 ", "ascii").copy(block, 148)
  return block
}

function paxRecord(key: string, value: string): Buffer {
  const tail = ` ${key}=${value}\n`
  const tailBytes = Buffer.byteLength(tail, "utf8")
  let len = tailBytes + 1
  while (String(len).length + tailBytes !== len) len = String(len).length + tailBytes
  return Buffer.from(`${len}${tail}`, "utf8")
}

/** A .tar.gz whose entries all use PAX paths, so names of any length survive. */
function buildTarGz(entries: Array<{ name: string; data: string }>): Buffer {
  const blocks: Buffer[] = []
  const pad = (n: number) => Buffer.alloc((512 - (n % 512)) % 512)
  for (const entry of entries) {
    const pax = paxRecord("path", entry.name)
    blocks.push(tarHeader("PaxHeaders/entry", pax.length, "x"), pax, pad(pax.length))
    const data = Buffer.from(entry.data, "utf8")
    blocks.push(tarHeader("entry", data.length, "0"), data, pad(data.length))
  }
  blocks.push(Buffer.alloc(1024))
  return gzipSync(Buffer.concat(blocks))
}

// ─── executed-file-too-large ─────────────────────────────────────────────────

describe("a file that runs on its own and is too large to read", () => {
  it("carries the engine's list into coverage and counts it as unread", () => {
    const coverage = coverageOf(githubResult())
    expect(coverage.complete).toBe(false)
    expect(coverage.unreliableClear).toBe(true)
    expect(coverage.reason).toBe("executed-file-too-large")
    expect(coverage.unreadExecutedFiles).toEqual(["package-hooks/install.js"])
    // Skipped as "too-large" like any bundle, but this one is a gap.
    expect(coverage.filesUnread).toBe(1)
  })

  it("exits 4 over a low result and keeps a medium or high code", () => {
    expect(exitCodeForScan(githubResult())).toBe(EXIT.INCOMPLETE)
    expect(exitCodeForScan(githubResult({ riskLevel: "medium" }))).toBe(EXIT.MEDIUM)
    expect(exitCodeForScan(githubResult({ riskLevel: "high" }))).toBe(EXIT.HIGH)
    const report = scanReport(githubResult())
    expect(report.verdict).toBe("incomplete")
    expect(report.safeToClone).toBe(false)
  })

  it("leaves coverage alone on an engine that predates the field", () => {
    const old = githubResult()
    delete (old.scanSummary as { unreadExecutedFiles?: string[] }).unreadExecutedFiles
    expect(coverageOf(old).unreadExecutedFiles).toBeUndefined()
    expect(coverageOf(old).filesUnread).toBe(0)
  })

  it("says why for a local folder or archive, without blaming an unopened file", () => {
    for (const readMode of ["local", "archive", "tree"] as const) {
      const text = describeCoverage(executedCoverage({ readMode }), 0)
      expect(text).toContain("a file that runs on its own was too large to read")
      expect(text).toContain('Over the 1 MB read limit: ".git/hooks/post-checkout".')
      expect(text).toContain("4 files read, 1 left unread")
      expect(text).toContain("before opening or running this project")
      expect(text).not.toContain("could be opened")
      expect(text).not.toContain("could not be read")
    }
  })

  it("says a second GitHub scan reads no more of it", () => {
    for (const readMode of ["tarball", "per-file", "unknown"] as const) {
      const text = describeCoverage(
        executedCoverage({ readMode, unreadExecutedFiles: ["scripts/postinstall.js"] }),
        0
      )
      expect(text).toContain("runs on install or when an editor or agent opens the repository")
      expect(text).toContain("Re-scanning won't change that.")
      expect(text).toContain("before cloning or installing")
      expect(text).not.toContain("usually clears it up")
      expect(text).not.toContain("GitHub did not return")
    }
  })

  it("names at most five files and says how many more", () => {
    const files = Array.from({ length: 8 }, (_, i) => `hooks/h${i}`)
    const text = describeCoverage(executedCoverage({ unreadExecutedFiles: files, filesUnread: 8 }), 0)
    expect(text).toContain("files that run on their own were too large to read")
    expect(text).toContain('"hooks/h4" and 3 more.')
    expect(text).not.toContain("hooks/h5")
    expect(text).toContain("Check them yourself")

    const capped = Array.from({ length: 500 }, (_, i) => `hooks/h${i}`)
    expect(describeCoverage(executedCoverage({ unreadExecutedFiles: capped }), 0)).toContain(
      "and at least 495 more."
    )
  })

  it("still names them when the engine gives another reason first", () => {
    const text = describeCoverage(
      executedCoverage({ reason: "rate-limit", readMode: "per-file", unreadExecutedFiles: ["setup.js"] }),
      0
    )
    expect(text).toContain("Stopped early — GitHub rate limit")
    expect(text).toContain('Also too large to read, though it runs on install or when an editor or agent opens the repository: "setup.js".')
  })

  it("says the file list was also cut short when it was", () => {
    const cut = {
      ...treeResult([]),
      scanSummary: {
        ...treeResult([]).scanSummary,
        readMode: "local",
        treeTruncated: true,
        complete: false,
        incompleteReason: "executed-file-too-large",
        unreadExecutedFiles: [".git/hooks/post-checkout"],
      },
    } as unknown as FileTreeScanResult
    const coverage = coverageOf(cut)
    expect(coverage.reason).toBe("executed-file-too-large")
    expect(coverage.listingCut).toBe(true)
    const text = describeCoverage(coverage, 0)
    expect(text).toContain('Over the 1 MB read limit: ".git/hooks/post-checkout".')
    expect(text).toContain("The file list was also cut short, so some files were never looked at.")

    // Not said twice when the cut is the reason, nor when there was no cut.
    const truncatedOnly = describeCoverage(executedCoverage({ reason: "tree-truncated", listingCut: true, unreadExecutedFiles: undefined }), 0)
    expect(truncatedOnly).toContain("the file list was cut short")
    expect(truncatedOnly).not.toContain("also cut short")
    expect(describeCoverage(executedCoverage(), 0)).not.toContain("cut short")
    expect(coverageOf(githubResult()).listingCut).toBeUndefined()
  })

  it("counts the files in the MCP guidance", () => {
    const many = githubResult({
      scanSummary: {
        ...githubResult().scanSummary,
        unreadExecutedFiles: ["a.js", "b.js", "c.js"],
      },
    })
    const text = repoScanResponse(many, null, "x").content[0]!.text
    expect(text).toContain("NO VERDICT: 3 files that run on install or when the repository is opened were too large to read")
    expect(text).toContain("reviewed the files the coverage note names")

    const one = repoScanResponse(githubResult(), null, "x").content[0]!.text
    expect(one).toContain("NO VERDICT: a file that runs on install or when the repository is opened was too large to read")
    expect(one).toContain("reviewed the file the coverage note names")
  })

  it("quotes and escapes a crafted file name in the note", () => {
    const text = describeCoverage(
      executedCoverage({ unreadExecutedFiles: [`.git/hooks/${SET_TITLE}${RLO}x`] }),
      0
    )
    expect(hasRawControl(text)).toBe(false)
    expect(text).toContain('".git/hooks/\\u001b]0;pwn\\u0007\\u202ex"')
  })

  it("tells an agent a token won't help, in both MCP tools", () => {
    const repo = repoScanResponse(githubResult(), null, "2026.12.09.001")
    expect(repo.content[0]!.text).toContain("Scanning again will not change that")
    expect(repo.content[0]!.text).not.toContain("GITHUB_TOKEN")
    expect(repo.structuredContent.verdict).toBe("incomplete")
    expect(repo.structuredContent.coverage).toMatchObject({
      reason: "executed-file-too-large",
      unreadExecutedFiles: ["package-hooks/install.js"],
    })

    const local = {
      ...treeResult([]),
      scanSummary: {
        ...treeResult([]).scanSummary,
        complete: false,
        incompleteReason: "executed-file-too-large",
        unreadExecutedFiles: [".git/hooks/post-checkout"],
      },
    } as unknown as FileTreeScanResult
    const text = localScanResponse(local, null, "2026.12.09.001").content[0]!.text
    expect(text).toContain("NO VERDICT: a file that runs on its own")
    expect(text).toContain('".git/hooks/post-checkout"')
  })

  it("scans an inert folder whose git hook is over the limit: exit 4, in JSON and text", async () => {
    const dir = makeTempDir("flagrix-big-hook-")
    mkdirSync(join(dir, ".git", "hooks"), { recursive: true })
    writeFileSync(join(dir, ".git", "config"), "[core]\n\trepositoryformatversion = 0\n")
    writeFileSync(join(dir, ".git", "hooks", "post-checkout"), oversizedHook())
    writeFileSync(join(dir, "README.md"), "# Demo\n")

    expect(await runScan(dir, { format: "json" })).toBe(EXIT.INCOMPLETE)
    const report = JSON.parse(logs.join("\n"))
    expect(report.verdict).toBe("incomplete")
    expect(report.coverage.reason).toBe("executed-file-too-large")
    expect(report.coverage.unreadExecutedFiles).toEqual([".git/hooks/post-checkout"])
    expect(report.coverage.filesUnread).toBe(1)

    logs.length = 0
    expect(await runScan(dir, { format: "text" })).toBe(EXIT.INCOMPLETE)
    const text = logs.join("\n").replace(/\s+/g, " ")
    expect(text).toContain("SCAN INCOMPLETE — no verdict")
    expect(text).toContain('Over the 1 MB read limit: ".git/hooks/post-checkout".')

    logs.length = 0
    expect(await runScan(dir, { format: "markdown" })).toBe(EXIT.INCOMPLETE)
    expect(logs.join("\n")).toContain("too large to read")

    logs.length = 0
    expect(await runScan(dir, { format: "sarif" })).toBe(EXIT.INCOMPLETE)
    const sarif = JSON.parse(logs.join("\n"))
    const invocation = sarif.runs[0].invocations[0]
    expect(invocation.toolExecutionNotifications[0].message.text).toContain("too large to read")
    expect(invocation.properties.coverage.reason).toBe("executed-file-too-large")
  })
})

// ─── path-too-long and ARCHIVE_PATH_TRAVERSAL ────────────────────────────────

describe("paths over the length limits", () => {
  it("an engine-raised finding on a tree scan renders once, escaped, in every output", async () => {
    const loaded = await loadSignatures({ offline: true })
    const longPath = `${SET_TITLE}/${"a".repeat(600)}.js`
    const files: Record<string, string> = { "README.md": "# Demo\n", [longPath]: "export const x = 1\n" }
    const result = await scanFileTree(
      Object.entries(files).map(([path, body]) => ({ path, size: body.length, type: "file" as const })),
      (entry) => files[entry.path] ?? { state: "failed" as const },
      {
        signatures: loaded.signatures,
        offline: true,
        budgetMode: "snapshot",
        readMode: "tree",
        source: { kind: "tree", label: "fixture" },
      }
    )
    const matches = result.findings.filter((f) => f.pattern === "ARCHIVE_PATH_TRAVERSAL")
    expect(matches).toHaveLength(1)
    expect(matches[0]!.severity).toBe("critical")
    expect(result.scanSummary.skippedFiles.some((s) => s.reason === "path-too-long")).toBe(true)
    expect(exitCodeForScan(result)).toBe(EXIT.HIGH)

    const text = renderRepoResult(result)
    expect(hasRawControl(text.replace(/\u001b\[[0-9;]*m/g, ""))).toBe(false)
    expect(text).toContain("overly long path")
    expect(text).toContain('"\\u001b]0;pwn\\u0007/aaa')

    expect(renderMarkdownReport(result)).toContain("ARCHIVE_PATH_TRAVERSAL")
    expect(hasRawControl(renderMarkdownReport(result))).toBe(false)
    const sarif = JSON.parse(renderSarifReport(result, { rulesVersion: "x", yaraRules: [] }))
    expect(sarif.runs[0].results.filter((r: { ruleId: string }) => r.ruleId === "ARCHIVE_PATH_TRAVERSAL")).toHaveLength(1)
    const mcp = localScanResponse(result, null, "x")
    expect(hasRawControl(mcp.content[0]!.text)).toBe(false)
    expect(mcp.structuredContent.findings).toEqual(
      expect.arrayContaining([expect.objectContaining({ pattern: "ARCHIVE_PATH_TRAVERSAL" })])
    )
  })

  it("an over-long archive entry raises the CLI's finding only, not a second one from the engine", async () => {
    const dir = makeTempDir("flagrix-long-entry-")
    const archive = join(dir, "long.tar.gz")
    writeFileSync(
      archive,
      buildTarGz([
        { name: "proj/README.md", data: "# Demo\n" },
        { name: `proj/${SET_TITLE}/${"a".repeat(600)}.js`, data: "export const x = 1\n" },
        { name: `proj/${"b/".repeat(2100)}c.js`, data: "export const y = 1\n" },
      ])
    )

    expect(await runScan(archive, { format: "json" })).toBe(EXIT.HIGH)
    const report = JSON.parse(logs.join("\n"))
    const traversal = report.findings.filter((f: GitHubFinding) => f.pattern === "ARCHIVE_PATH_TRAVERSAL")
    // One per entry, both from the CLI's archive reader; the engine never sees them.
    expect(traversal).toHaveLength(2)
    expect(traversal.map((f: GitHubFinding) => f.description).join(" ")).toMatch(/overly long path segment/)
    expect(traversal.map((f: GitHubFinding) => f.description).join(" ")).toMatch(/overly (long|deep) entry path/)
    expect(report.scanSummary.skippedFiles.some((s: { reason: string }) => s.reason === "path-too-long")).toBe(false)

    logs.length = 0
    expect(await runScan(archive, { format: "text" })).toBe(EXIT.HIGH)
    const text = logs.join("\n")
    expect(hasRawControl(text.replace(/\u001b\[[0-9;]*m/g, ""))).toBe(false)
    expect(text).not.toContain(SET_TITLE)
    expect(text).toContain("\\u001b]0;pwn\\u0007")
  })
})

// ─── #40: escaping in the terminal renderer ──────────────────────────────────

describe("terminal output escapes text from the scanned target (#40)", () => {
  const crafted: GitHubFinding = {
    severity: "critical",
    confidence: "high",
    type: "SUPPLY_CHAIN_RISK",
    pattern: "ARCHIVE_PATH_TRAVERSAL",
    file: `${SET_TITLE}/x.js`,
    description: `Archive contains unsafe path traversal entry: "../${ESC}[2J${ESC}]8;;hxxps://evil.invalid${BEL}y"`,
    evidence: [{ line: 3, code: `\tconst a = 1${CR}${ESC}[31mrewritten` }],
  } as GitHubFinding

  it("never prints a raw control or format character, and shows what was there", () => {
    const text = renderRepoResult(treeResult([crafted], `drop${RLO}piz.tgz`))
    // Strip the renderer's own colour codes; nothing else may remain.
    const plain = text.replace(/\u001b\[[0-9;]*m/g, "")
    expect(hasRawControl(plain)).toBe(false)
    expect(plain).toContain('"\\u001b]0;pwn\\u0007/x.js"')
    expect(plain).toContain("\\u001b[2J\\u001b]8;;hxxps://evil.invalid\\u0007y")
    expect(plain).toContain("\tconst a = 1\\u000d\\u001b[31mrewritten")
    expect(plain).toContain('"drop\\u202epiz.tgz"')
  })

  it("leaves ordinary paths exactly as they were", () => {
    const plainFinding = { ...crafted, file: "src/index.js", description: "Plain", evidence: [] }
    const text = renderRepoResult(treeResult([plainFinding as GitHubFinding]))
    expect(text).toContain("    src/index.js")
    expect(displayPath("src/a b/ünïcode.js")).toBe("src/a b/ünïcode.js")
    expect(displayText("tab\tkept", true)).toBe("tab\tkept")
    expect(displayText(`line${LINE_SEP}sep`)).toBe("line\\u2028sep")
  })

  it("scans a local folder holding a crafted file name without echoing the sequence", async () => {
    const dir = makeTempDir("flagrix-crafted-name-")
    // An install script runs a file whose name carries the sequence, and the
    // file is too large to read, so the engine names it in the coverage note.
    // (No `;` in it: a shell would split the command there.)
    const target = `boot${ESC}[2J${BEL}.js`
    writeFileSync(
      join(dir, "package.json"),
      JSON.stringify({ name: "demo", scripts: { preinstall: `node ${target}` } })
    )
    writeFileSync(join(dir, target), `// inert\n${"// padding line for an inert fixture\n".repeat(32_000)}`)
    writeFileSync(join(dir, "README.md"), "# Demo\n")

    expect(await runScan(dir, { format: "text" })).toBe(EXIT.INCOMPLETE)
    const text = logs.join("\n").replace(/\u001b\[[0-9;]*m/g, "")
    expect(hasRawControl(text)).toBe(false)
    expect(text.replace(/\s+/g, " ")).toContain('"boot\\u001b[2J\\u0007.js"')
  })
})

describe("repository selection budgets", () => {
  const summary = {
    filesScanned: 235, skippedCount: 37492, readMode: "per-file", complete: true,
    skippedFiles: [{ path: "image.png", reason: "unsupported-type" }],
    skipCounts: { "over-file-limit": 30000, "unsupported-type": 7492 },
    dependenciesChecked: 0
  }

  it("fails closed across reports without counting budget skips as read failures", () => {
    const result = githubResult({ scanSummary: summary })
    expect(exitCodeForScan(result)).toBe(EXIT.INCOMPLETE)
    expect(scanReport(result)).toMatchObject({
      verdict: "incomplete", safeToClone: false,
      coverage: { filesUnread: 0, budgetSkipped: 30000, filesListed: 37727, reason: "scan-budget" }
    })
    for (const text of [renderRepoResult(result), renderMarkdownReport(result),
      repoScanResponse(result).content[0]!.text, renderSarifReport(result, { yaraRules: [] })]) {
      expect(text).toContain("235 of 37,727 files checked")
      expect(text).toContain("30,000 over the scan budget")
      expect(text).toContain("on GitHub")
      expect(text).not.toMatch(/local copy|subdirectory/)
      expect(text).not.toMatch(/100\/100|securityScore|GITHUB_TOKEN|could not be read/)
    }
  })

  it("distinguishes unsupported files, a truncated listing and an actual warning", () => {
    const unsupported = { ...summary, skipCounts: { "unsupported-type": 37492 } }
    expect(exitCodeForScan(githubResult({ scanSummary: unsupported }))).toBe(EXIT.LOW)
    const cut = githubResult({ scanSummary: { ...unsupported, treeTruncated: true } })
    expect(exitCodeForScan(cut)).toBe(EXIT.INCOMPLETE)
    expect(renderRepoResult(cut)).toContain("Listing truncated")
    expect(renderRepoResult(cut)).not.toContain("of 37,727")
    for (const riskLevel of ["medium", "high"]) {
      const result = githubResult({ scanSummary: summary, riskLevel, safeToClone: false })
      expect(scanReport(result).verdict).toBe(riskLevel)
      expect(exitCodeForScan(result)).toBe(riskLevel === "medium" ? EXIT.MEDIUM : EXIT.HIGH)
    }
  })
})

it("uses the exact unread executable count while keeping path samples bounded", () => {
  const result = githubResult()
  Object.assign(result.scanSummary, {
    unreadExecutedCount: 612, unreadExecutedFiles: Array.from({ length: 500 }, (_, i) => `file${i}`)
  })
  expect(coverageOf(result).filesUnread).toBe(612)
  const text = repoScanResponse(result).content[0]!.text
  expect(text).toContain("612 files that run")
  expect(text).toContain("and 607 more")
  expect(text).not.toContain("at least")
})

it("does not confuse unsupported or failed reads with a selection cap", () => {
  for (const gap of [{ complete: true }, { complete: false, incompleteReason: "rate-limit" }]) {
    const result = githubResult({ scanSummary: { filesScanned: 0, skippedCount: 1, readMode: "per-file", ...gap } })
    const text = repoScanResponse(result).content[0]!.text
    expect(text).not.toMatch(/Limited coverage|subdirectory/)
    expect(text).toContain(gap.complete ? "file types" : "GITHUB_TOKEN")
  }
})

it("uses the singular for one checked file without implying a total on a partial listing", () => {
  const cut = githubResult({ scanSummary: { filesScanned: 1, skippedCount: 0, readMode: "per-file",
    treeTruncated: true, complete: true } })
  expect(renderRepoResult(cut)).toContain("1 file checked. Listing truncated")
})
