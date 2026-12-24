import { mkdtempSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Client } from "@modelcontextprotocol/sdk/client/index.js"
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js"
import { afterEach, beforeEach, expect, it, vi } from "vitest"

import { createMcpServer } from "../src/commands/mcp.js"
import { runScan } from "../src/commands/scan.js"
import { runScanUser } from "../src/commands/scan-user.js"
import { EXIT } from "../src/commands/shared.js"
import { coverageOf, describeCoverage, scanReport } from "../src/lib/coverage.js"
import { describeQuota, retryAdvice } from "../src/lib/rate-limit.js"
import { renderRepoResult, renderUserResult } from "../src/lib/render.js"

const SIGNATURES = { version: "9999.01.01.001", rules: [], malicious_packages: [], known_bad_hashes: [] }
let errors: string[]
const realFetch = global.fetch

/** Answers every GitHub API request with this, and serves the rules. */
function github(status: number, message: string, headers: Record<string, string> = {}, anonymous?: [number, Record<string, string>]) {
  global.fetch = vi.fn(async (input: unknown, init?: RequestInit) => {
    const url = String(input)
    if (!url.startsWith("https://api.github.com/")) {
      return url.includes("signatures.json") ? Response.json(SIGNATURES) : new Response("{}", { status: 404 })
    }
    if (anonymous && !new Headers(init?.headers).has("authorization")) {
      return Response.json({ message: "API rate limit exceeded" }, { status: anonymous[0], headers: anonymous[1] })
    }
    return Response.json({ message }, { status, headers })
  }) as unknown as typeof fetch
}
const spent = () => ({
  "x-ratelimit-limit": "60",
  "x-ratelimit-remaining": "0",
  "x-ratelimit-reset": String(Math.floor(Date.now() / 1000) + 1200)
})

beforeEach(() => {
  process.env.FLAGRIX_CACHE_DIR = mkdtempSync(join(tmpdir(), "flagrix-test-"))
  process.env.FLAGRIX_OSV_FEED = "0"
  vi.stubEnv("GITHUB_TOKEN", "")
  vi.stubEnv("FLAGRIX_GITHUB_TOKEN", "")
  errors = []
  vi.spyOn(console, "error").mockImplementation((s: string) => errors.push(String(s)))
})
afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllEnvs()
  global.fetch = realFetch
  delete process.env.FLAGRIX_CACHE_DIR
  delete process.env.FLAGRIX_OSV_FEED
})

it("names the time zone, and a wait when GitHub sent no time", () => {
  const now = Date.now()
  const retryAt = new Date(now + 1_200_000).toISOString()
  expect(retryAdvice({ kind: "primary", authenticated: false, retryAt }, now)).toMatch(/^Try again after \d.*:\d\d.* \S+\.$/)
  expect(retryAdvice({ kind: "primary", authenticated: false }, now)).toContain("up to an hour")
  expect(retryAdvice({ kind: "secondary", authenticated: false }, now)).toContain("at least a minute")
})

it.each([["repo", () => runScan("acme/app", { json: true })], ["profile", () => runScanUser("acme", { json: true })]])(
  "says when a limited %s scan can run and how to raise the limit",
  async (_name, run) => {
    github(403, "API rate limit exceeded", spent())
    expect(await run()).toBe(EXIT.ERROR)
    expect(errors.at(-1)).toMatch(/rate limit reached \(403\)\. Try again after .*network shares 60 .*GITHUB_TOKEN/)
  }
)

it("offers no token for throttling, a spent token or a permission error", async () => {
  github(403, "You have exceeded a secondary rate limit")
  await runScan("acme/app", { json: true })
  expect(errors.at(-1)).toContain("Wait at least a minute")
  expect(errors.at(-1)).not.toContain("GITHUB_TOKEN")

  github(403, "API rate limit exceeded", spent())
  await runScan("acme/app", { json: true, token: "fake" })
  expect(errors.at(-1)).toContain("Another token from the same account shares that limit")
  expect(errors.at(-1)).not.toContain("GITHUB_TOKEN")

  github(403, "Resource not accessible by personal access token")
  await runScan("acme/app", { json: true, token: "fake" })
  expect(errors.at(-1)).toContain("Contents: Read-only")
  expect(errors.at(-1)).not.toMatch(/rate limit|try again/i)

  github(401, "Bad credentials", {}, [403, spent()])
  await runScan("acme/app", { json: true, token: "fake" })
  expect(errors.at(-1)).toMatch(/invalid or expired.*also limiting requests without a token\. Try again after /)
})

it("puts the retry time in the MCP error", async () => {
  github(403, "API rate limit exceeded", spent())
  const [a, b] = InMemoryTransport.createLinkedPair()
  const client = new Client({ name: "test", version: "1" })
  await Promise.all([createMcpServer().connect(a), client.connect(b)])
  for (const call of [
    { name: "scan_github_repo", arguments: { target: "acme/app" } },
    { name: "scan_github_user", arguments: { username: "acme" } }
  ]) {
    const result = await client.callTool(call)
    expect(result.isError).toBe(true)
    expect(JSON.stringify(result.content)).toContain("Try again after ")
  }
  await client.close()
})

it("prints the requests left once half are used", () => {
  const quota = (remaining: number) => ({ limit: 60, remaining, authenticated: false, resetAt: new Date(Date.now() + 1_200_000).toISOString() })
  expect(describeQuota(quota(31))).toBe("")
  expect(describeQuota({ ...quota(3), resetAt: new Date(0).toISOString() })).toBe("")
  const line = /30 of 60 GitHub requests left until .*shared by everyone on your network\./
  expect(renderRepoResult({
    repo: { owner: "acme", repo: "app", branch: "main", url: "" }, riskLevel: "low", riskScore: 0, findings: [], safeToClone: true, disclaimer: "",
    quota: quota(30), scanSummary: { filesScanned: 1, dependenciesChecked: 0, skippedFiles: [], skippedCount: 0, complete: true }
  } as unknown as Parameters<typeof renderRepoResult>[0])).toMatch(line)
  expect(renderUserResult({
    username: "acme", profileUrl: "", riskLevel: "low", riskScore: 0, riskFactors: [], trustSignals: [], signalSummary: "", recommendation: "",
    activity: { description: "" }, repositoryPushes: { description: "" }, accountAgeDays: 1, followers: 0, publicRepos: 0, disclaimer: "", quota: quota(30)
  } as unknown as Parameters<typeof renderUserResult>[0])).toMatch(line)
})

it("reports the limit behind a partial scan once, in coverage", () => {
  const rateLimit = { kind: "primary" as const, authenticated: true }
  const result = {
    repo: { owner: "acme", repo: "app", branch: "main", url: "" }, riskLevel: "low", riskScore: 0, findings: [], safeToClone: true,
    rateLimit, scanSummary: { filesScanned: 1, skippedFiles: [], skippedCount: 0, complete: false, incompleteReason: "rate-limit" }
  } as unknown as Parameters<typeof scanReport>[0]
  const report = scanReport(result)
  expect(report.coverage.rateLimit).toEqual(rateLimit)
  expect(report).not.toHaveProperty("rateLimit")
  expect(describeCoverage(coverageOf(result), 0)).toContain("The token's account has used its requests")
})
