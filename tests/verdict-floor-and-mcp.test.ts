import { Client } from "@modelcontextprotocol/sdk/client/index.js"
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js"
import { describe, expect, it } from "vitest"

import type { GitHubScanResult, GitHubUserScanResult } from "@flagrix/scanner-core"

import { createMcpServer, repoScanResponse, userScanResponse } from "../src/commands/mcp.js"
import { scanReport } from "../src/lib/coverage.js"
import { renderRepoResult, renderUserResult } from "../src/lib/render.js"
import { executedConfigFloor } from "../src/lib/verdict-floor.js"

function makeFloorResult(overrides: Partial<GitHubScanResult> = {}): GitHubScanResult {
  return {
    riskScore: 0.15,
    rawRiskScore: 0.15,
    riskLevel: "medium",
    factors: [{ factor: "HIDDEN_CODE_WHITESPACE_PADDING", weight: 0.15, description: "padded code" }],
    disclaimer: "Automated scan",
    repo: { owner: "acme", repo: "app", branch: "main", url: "https://github.com/acme/app" },
    commitSha: "deadbeef1234567890",
    scanSummary: {
      filesScanned: 12,
      patternsMatched: 1,
      dependenciesChecked: 0,
      scannedFiles: ["tailwind.config.js"],
      skippedFiles: [],
      skippedCount: 0,
      treeTruncated: false,
      readMode: "tarball",
      complete: true
    },
    findings: [
      {
        severity: "high",
        confidence: "medium",
        type: "MALWARE_SIGNATURE",
        pattern: "HIDDEN_CODE_WHITESPACE_PADDING",
        file: "tailwind.config.js",
        description: "Code hidden behind whitespace padding"
      }
    ],
    safeToClone: false,
    scannedAt: new Date("2026-12-08T12:00:00.000Z"),
    ...overrides
  }
}

describe("executedConfigFloor surfacing", () => {
  it("explains the executed-config floor in CLI render, JSON report, and MCP response", () => {
    const result = makeFloorResult()
    const floor = executedConfigFloor(result)
    expect(floor).toEqual({
      files: ["tailwind.config.js"],
      reason: "The score alone would read low, but a strong finding sits in a config that runs as code (tailwind.config.js)."
    })

    const rendered = renderRepoResult(result, "2026.12.08.001")
    expect(rendered).toContain("The score alone would read low, but a strong finding sits in a config that")
    expect(rendered).toContain("tailwind.config.js")

    const report = scanReport(result, "2026.12.08.001")
    expect(report.executedConfigFloor).toEqual(floor)

    const mcp = repoScanResponse(result, null, "2026.12.08.001")
    expect(mcp.content[0]!.text).toContain(floor!.reason)
    expect(mcp.structuredContent).toMatchObject({
      summary: mcp.content[0]!.text,
      verdict: "medium",
      rulesVersion: "2026.12.08.001",
      executedConfigFloor: floor
    })
  })

  it("caps the file list in the floor reason at 3 with +N more", () => {
    const result = {
      ...makeFloorResult(),
      executedConfigFloor: {
        files: [".envrc", ".mcp.json", ".claude/settings.json", ".npm-extension.mjs", "tailwind.config.js"]
      }
    }
    const floor = executedConfigFloor(result)
    expect(floor?.files).toHaveLength(5)
    expect(floor?.reason).toBe(
      "The score alone would read low, but a strong finding sits in a config that runs as code (.envrc, .mcp.json, .claude/settings.json, +2 more)."
    )
  })

  it("prefers scanner-core's executedConfigFloor when supplied (e.g. dynamic core.hooksPath / extension-file)", () => {
    const result = {
      ...makeFloorResult({
        findings: [
          {
            severity: "high",
            confidence: "medium",
            type: "MALWARE_SIGNATURE",
            pattern: "HIDDEN_CODE_WHITESPACE_PADDING",
            file: "tools/custom-ext.cjs",
            description: "Code hidden behind whitespace padding"
          }
        ]
      }),
      executedConfigFloor: { files: ["tools/custom-ext.cjs"] }
    }
    expect(executedConfigFloor(result)).toEqual({
      files: ["tools/custom-ext.cjs"],
      reason: "The score alone would read low, but a strong finding sits in a config that runs as code (tools/custom-ext.cjs)."
    })
  })

  it("omits executedConfigFloor when score alone determines the verdict", () => {
    const result = makeFloorResult({ riskScore: 0.4, riskLevel: "medium" })
    expect(executedConfigFloor(result)).toBeNull()
    expect(scanReport(result).executedConfigFloor).toBeUndefined()
  })
})

describe("MCP tool annotations and structuredContent", () => {
  it("registers both tools with readOnlyHint: true", async () => {
    const server = createMcpServer()
    const client = new Client({ name: "test-client", version: "1.0.0" })
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair()
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)])
    try {
      const { tools } = await client.listTools()
      const byName = new Map(tools.map((t) => [t.name, t]))
      expect(byName.get("scan_github_repo")?.annotations).toMatchObject({
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true
      })
      expect(byName.get("scan_github_user")?.annotations).toMatchObject({
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true
      })
      expect(byName.get("scan_local_path")?.annotations).toMatchObject({
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false
      })
    } finally {
      await client.close()
      await server.close()
    }
  })

  it("returns structuredContent for user profile scans too", () => {
    const userResult = {
      username: "octocat",
      profileUrl: "https://github.com/octocat",
      accountAgeDays: 1000,
      followers: 500,
      following: 10,
      publicRepos: 40,
      riskScore: 0.05,
      riskLevel: "low",
      riskFactors: [
        { factor: "NO_FOLLOWERS", weight: 0.2, description: "Zero followers" },
        { factor: "INCOMPLETE_PROFILE", weight: 0.1, description: "Missing bio, name, or location" }
      ],
      trustSignals: [],
      signalSummary: "2 risk signals found",
      accountType: "user",
      activity: {
        status: "unknown",
        source: "user",
        windowDays: 30,
        eventCount: null,
        eventCountIsMinimum: false,
        description: "Recent activity unknown: GitHub's public events feed was unavailable."
      },
      repositoryPushes: {
        latestPushedAt: "2026-12-01T00:00:00.000Z",
        windowDays: 30,
        reposPushedInWindow: 1,
        description: "1 public non-fork repository received pushes in the last 30 days, latest 2026-12-01. Collaborators can push too."
      },
      recommendation: "Established profile.",
      scannedAt: new Date("2026-12-08T12:00:00.000Z")
    } as unknown as GitHubUserScanResult

    const response = userScanResponse(userResult, "2026.12.08.001")
    expect(response.structuredContent).toMatchObject({
      summary: response.content[0]!.text,
      username: "octocat",
      riskLevel: "low",
      rulesVersion: "2026.12.08.001",
      signalSummary: "2 risk signals found",
      activity: { status: "unknown", eventCount: null }
    })
    expect(response.content[0]!.text).toContain("LOW risk profile — 2 risk signals found, security score 95/100.")
    const text = renderUserResult(userResult)
    expect(text).toContain("LOW RISK — 2 risk signals found")
    for (const out of [response.content[0]!.text, text]) {
      expect(out).toContain("Recent activity unknown: GitHub's public events feed was unavailable")
      expect(out).toContain("Collaborators can push too.")
      expect(out).not.toMatch(/90 days|inactive/i)
    }

    const clean = { ...userResult, riskFactors: [], signalSummary: "No risk signals found" }
    expect(renderUserResult(clean)).toMatch(/LOW RISK {2}security score/)
  })
})
