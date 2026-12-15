/**
 * Validates the bundled Claude Code plugin & self-hosted marketplace manifests,
 * hook wiring via `${CLAUDE_PLUGIN_ROOT}`, skill contract, icon format, and
 * ensures Flagrix's own scanner stays clean on the plugin files.
 *
 * Cross-file version sync with package.json lives in tests/version.test.ts.
 */
import { spawnSync } from "node:child_process"
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { describe, expect, it } from "vitest"

import { scanFileTree } from "@flagrix/scanner-core"
import type { FileTreeEntry, SignatureDatabase } from "@flagrix/scanner-core"

import { scanReport } from "../src/lib/coverage.js"

const ROOT = resolve(import.meta.dirname, "..")
const readText = (rel: string) => readFileSync(join(ROOT, rel), "utf8")
const readJson = (rel: string) => JSON.parse(readText(rel))

const SEMVER_PIN = /^flagrix@\d+\.\d+\.\d+(?:-[\w.]+)?$/

describe("Claude Code plugin manifests", () => {
  it("defines a valid .claude-plugin/plugin.json with pinned inline mcpServers", () => {
    const plugin = readJson(".claude-plugin/plugin.json")

    expect(plugin.name).toBe("flagrix")
    expect(plugin.license).toBe("MIT")
    expect(plugin.homepage).toBe("https://flagrix.io")
    expect(plugin.repository).toBe("https://github.com/flagrix-io/flagrix-cli")
    expect(typeof plugin.description).toBe("string")
    expect(plugin.description.length).toBeGreaterThan(20)
    expect(plugin.author?.name).toBe("Flagrix")
    expect(Array.isArray(plugin.keywords)).toBe(true)
    expect(plugin.keywords).toContain("security")
    expect(plugin.keywords).toContain("mcp")

    // Default auto-discovered paths must not be re-declared in plugin.json
    // (doing so causes Claude Code to load hooks/skills twice).
    expect(plugin.hooks).toBeUndefined()
    expect(plugin.skills).toBeUndefined()

    // MCP server is declared inline (no root .mcp.json) and pinned to an exact
    // semver package spec rather than unpinned `npx -y flagrix` or `@latest`.
    expect(existsSync(join(ROOT, ".mcp.json"))).toBe(false)
    expect(plugin.mcpServers?.flagrix?.command).toBe("npx")
    expect(plugin.mcpServers?.flagrix?.args).toEqual(["-y", expect.stringMatching(SEMVER_PIN), "mcp"])

    // Declared network hosts cover the README Privacy hosts plus registry.npmjs.org
    // for npx package resolution.
    expect(plugin.network?.hosts).toEqual(
      expect.arrayContaining([
        "api.github.com",
        "codeload.github.com",
        "raw.githubusercontent.com",
        "api.npmjs.org",
        "registry.npmjs.org"
      ])
    )
  })

  it("defines a valid .claude-plugin/marketplace.json for flagrix@flagrix-io", () => {
    const marketplace = readJson(".claude-plugin/marketplace.json")
    const plugin = readJson(".claude-plugin/plugin.json")

    expect(marketplace.name).toBe("flagrix-io")
    expect(marketplace.owner?.name).toBe("Flagrix")
    expect(Array.isArray(marketplace.plugins)).toBe(true)
    expect(marketplace.plugins).toHaveLength(1)

    const entry = marketplace.plugins[0]
    expect(entry.name).toBe(plugin.name)
    expect(entry.source).toBe("./")
    expect(entry.license).toBe("MIT")
    expect(entry.category).toBe("security")
    expect(entry.homepage).toBe(plugin.homepage)
    expect(entry.repository).toBe(plugin.repository)
  })

  it("ships a square PNG icon meeting Claude plugin directory requirements (512-2048px, <2MB)", () => {
    const iconPath = join(ROOT, ".claude-plugin/icon.png")
    expect(existsSync(iconPath)).toBe(true)

    const buf = readFileSync(iconPath)
    expect(buf.byteLength).toBeLessThan(2 * 1024 * 1024)
    // PNG magic bytes: 89 50 4E 47 0D 0A 1A 0A
    expect(buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))).toBe(true)
    // IHDR chunk starts at byte 12 ("IHDR"), width at 16..19, height at 20..23
    expect(buf.subarray(12, 16).toString("ascii")).toBe("IHDR")
    const width = buf.readUInt32BE(16)
    const height = buf.readUInt32BE(20)
    expect(width).toBe(height)
    expect(width).toBeGreaterThanOrEqual(512)
    expect(width).toBeLessThanOrEqual(2048)
  })
})

describe("Claude Code plugin hooks/hooks.json", () => {
  it("wires PreToolUse Bash matcher to ${CLAUDE_PLUGIN_ROOT}/hooks/flagrix-clone-gate.sh with pinned spec and timeout", () => {
    const hooksConfig = readJson("hooks/hooks.json")
    const preToolUse = hooksConfig.hooks?.PreToolUse
    expect(Array.isArray(preToolUse)).toBe(true)

    const bashEntry = preToolUse.find((entry: { matcher?: string }) => entry.matcher === "Bash")
    expect(bashEntry).toBeDefined()
    expect(Array.isArray(bashEntry.hooks)).toBe(true)
    expect(bashEntry.hooks).toHaveLength(1)

    const hook = bashEntry.hooks[0]
    expect(hook.type).toBe("command")
    expect(hook.command).toContain("${CLAUDE_PLUGIN_ROOT}/hooks/flagrix-clone-gate.sh")
    expect(hook.command).toMatch(/\sflagrix@\d+\.\d+\.\d+(?:-[\w.]+)?(?:\s|$)/)
    expect(typeof hook.timeout).toBe("number")
    expect(hook.timeout).toBeGreaterThanOrEqual(120)

    const hookScriptPath = join(ROOT, "hooks/flagrix-clone-gate.sh")
    expect(existsSync(hookScriptPath)).toBe(true)
    expect(readText("hooks/flagrix-clone-gate.sh").startsWith("#!/usr/bin/env bash\n")).toBe(true)
    if (process.platform !== "win32") {
      expect(statSync(hookScriptPath).mode & 0o111).not.toBe(0)
    }
  })

  it("executes the hooks.json command cleanly via CLAUDE_PLUGIN_ROOT (including paths with spaces)", () => {
    const plugin = readJson(".claude-plugin/plugin.json")
    const hooksConfig = readJson("hooks/hooks.json")
    const command = hooksConfig.hooks.PreToolUse[0].hooks[0].command as string
    const pinnedSpec = `flagrix@${plugin.version}`

    const workDir = mkdtempSync(join(tmpdir(), "flagrix plugin root "))
    try {
      const pluginDir = join(workDir, "plugin dir")
      mkdirSync(join(pluginDir, "hooks"), { recursive: true })
      cpSync(join(ROOT, "hooks/flagrix-clone-gate.sh"), join(pluginDir, "hooks/flagrix-clone-gate.sh"))

      const binDir = join(workDir, "bin")
      mkdirSync(binDir, { recursive: true })
      const argsFile = join(workDir, "npx-args.txt")
      const outFile = join(workDir, "scan-out.json")
      const npxStub = join(binDir, "npx")

      const run = (bashCommand: string, scanExit: number, scanStdout = "") => {
        rmSync(argsFile, { force: true })
        writeFileSync(outFile, scanStdout)
        writeFileSync(
          npxStub,
          `#!/usr/bin/env bash\nprintf '%s\\n' "$@" > "${argsFile}"\ncat "${outFile}"\nexit ${scanExit}\n`
        )
        chmodSync(npxStub, 0o755)

        const res = spawnSync("sh", ["-c", command], {
          input: JSON.stringify({ tool_name: "Bash", tool_input: { command: bashCommand } }),
          env: {
            ...process.env,
            CLAUDE_PLUGIN_ROOT: pluginDir,
            PATH: `${binDir}:${process.env.PATH}`
          },
          encoding: "utf8"
        })
        const npxArgs = existsSync(argsFile) ? readFileSync(argsFile, "utf8").trim().split("\n") : null
        return { code: res.status, stderr: res.stderr, npxArgs }
      }

      const passThrough = run("git status", 0)
      expect(passThrough.code).toBe(0)
      expect(passThrough.npxArgs).toBeNull()

      const allowedClone = run("git clone https://github.com/acme/tool", 0)
      expect(allowedClone.code).toBe(0)
      expect(allowedClone.npxArgs).toEqual(["-y", pinnedSpec, "scan", "https://github.com/acme/tool", "--json"])

      const highReport = JSON.stringify({
        verdict: "high",
        rulesVersion: "2026.12.14.001",
        findings: [{ severity: "critical", confidence: "high", description: "Remote payload", file: "index.js" }]
      })
      const blockedClone = run("git clone https://github.com/acme/evil", 3, highReport)
      expect(blockedClone.code).toBe(2)
      expect(blockedClone.stderr).toContain("HIGH risk")
      expect(blockedClone.stderr).toContain('[CRITICAL] Remote payload ("index.js")')
    } finally {
      rmSync(workDir, { recursive: true, force: true })
    }
  })
})

describe("Claude Code plugin skills/check-repo/SKILL.md", () => {
  const skill = readText("skills/check-repo/SKILL.md")

  it("has valid YAML frontmatter with name and description", () => {
    const fm = skill.match(/^---\n([\s\S]*?)\n---\n/)
    expect(fm, "SKILL.md must begin with YAML frontmatter").not.toBeNull()
    expect(fm![1]).toMatch(/^name:\s*check-repo\s*$/m)
    expect(fm![1]).toMatch(/^description:\s*.{20,}$/m)
  })

  it("covers all three MCP tools and enforces the Flagrix verdict, anti-bypass, and claims contract", () => {
    expect(skill).toContain("scan_github_repo")
    expect(skill).toContain("scan_local_path")
    expect(skill).toContain("scan_github_user")

    // Verdict contract & anti-bypass rule
    expect(skill).toContain("verdict")
    expect(skill).toContain("riskLevel")
    expect(skill).toContain("executedConfigFloor")
    expect(skill).toContain("executed-file-too-large")
    expect(skill).toContain("unreadExecutedFiles")
    expect(skill).toContain("listingCut")
    expect(skill).toContain("commitSha")
    expect(skill).toMatch(/do \*\*not\*\* route around/i)

    // Must never contain hidden HTML comments or invisible/bidi Unicode characters
    expect(skill).not.toContain("<!--")
    expect(skill).not.toMatch(/[\u200B-\u200D\u202A-\u202E\u2060\u2066-\u2069]/)
    expect(skill).not.toMatch(/\uDB40[\uDC00-\uDC7F]/)
  })
})

describe("self-scan hygiene on plugin files", () => {
  it("stays low risk with no medium/high/critical or agent/MCP/config findings on the plugin files", async () => {
    const pluginFiles = [
      ".claude-plugin/plugin.json",
      ".claude-plugin/marketplace.json",
      "hooks/hooks.json",
      "hooks/flagrix-clone-gate.sh",
      "skills/check-repo/SKILL.md"
    ]
    const entries: FileTreeEntry[] = pluginFiles.map((path) => ({
      path,
      size: statSync(join(ROOT, path)).size
    }))
    const signatures = readJson("assets/signatures-snapshot.json") as SignatureDatabase

    const result = await scanFileTree(
      entries,
      async (entry) => readFileSync(join(ROOT, entry.path), "utf8"),
      {
        signatures,
        offline: true,
        budgetMode: "snapshot",
        readMode: "local",
        source: { kind: "local", label: "flagrix-plugin" }
      }
    )

    const report = scanReport(result, signatures.version)
    expect(report.verdict).toBe("low")
    expect(report.executedConfigFloor).toBeUndefined()

    const actionable = report.findings.filter(
      (f) => f.severity === "medium" || f.severity === "high" || f.severity === "critical"
    )
    expect(actionable).toEqual([])

    const pluginRuleHits = report.findings.filter((f) =>
      /^(?:MCP_|CLAUDE_|AGENT_|CONFIG_|AI_INSTRUCTION|INVISIBLE_|TROJAN_)/.test(f.pattern ?? "")
    )
    expect(pluginRuleHits).toEqual([])
  })
})
