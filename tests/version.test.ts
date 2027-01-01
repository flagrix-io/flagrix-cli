/**
 * `--version` must agree with the package, and `server.json` with both.
 *
 * None of the three is derived from the others: `npm version` updates
 * package.json and the lock, the CLI carries its own literal, and the MCP
 * registry has two more copies in server.json. Release CI checks the tag
 * against package.json and server.json, but nothing checked the literal the
 * CLI actually prints, so a release could — and nearly did — publish 0.6.1
 * while `flagrix --version` said 0.6.0.
 *
 * The MCP server advertises its version to the client over the wire, where
 * nothing checks it at all: it sat at 0.5.1 through four releases. It reads
 * the same literal now, and the last test here keeps it that way.
 */

import { readFileSync } from "node:fs"
import { join } from "node:path"
import { describe, expect, it } from "vitest"

const root = join(import.meta.dirname, "..")
const read = (name: string) => readFileSync(join(root, name), "utf8")
const packageVersion = JSON.parse(read("package.json")).version as string

const FLAGRIX_SEMVER_PIN_RE =
  /\bflagrix@\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?![0-9A-Za-z_+-]|\.[0-9A-Za-z])/g

function extractFlagrixPins(text: string): string[] {
  return text.match(FLAGRIX_SEMVER_PIN_RE) ?? []
}

describe("version consistency", () => {
  it("has a plain semver version in package.json", () => {
    expect(packageVersion).toMatch(/^\d+\.\d+\.\d+(?:-[\w.]+)?$/)
  })

  it("prints the package version from --version", () => {
    const literal = read("src/commands/shared.ts").match(/^export const VERSION = "([^"]+)"$/m)?.[1]
    expect(
      literal,
      'src/commands/shared.ts must declare `export const VERSION = "x.y.z"`'
    ).toBeDefined()
    expect(literal).toBe(packageVersion)
  })

  it("advertises that same version over MCP", () => {
    // A second literal here is a number nobody reads until a client reports
    // the wrong one, so the source must name the constant.
    expect(read("src/commands/mcp.ts")).toContain('new McpServer({ name: "flagrix", version: VERSION })')
  })

  it("advertises the package version to the MCP registry", () => {
    const server = JSON.parse(read("server.json"))
    expect(server.version).toBe(packageVersion)
    expect(server.packages[0].version).toBe(packageVersion)
  })

  it("advertises the package version in the Claude Code plugin manifests and hook", () => {
    const plugin = JSON.parse(read(".claude-plugin/plugin.json"))
    const marketplace = JSON.parse(read(".claude-plugin/marketplace.json"))
    const hooks = JSON.parse(read("hooks/hooks.json"))
    const pinned = `flagrix@${packageVersion}`
    expect(plugin.version).toBe(packageVersion)
    expect(plugin.mcpServers.flagrix.args).toContain(pinned)
    expect(marketplace.metadata.version).toBe(packageVersion)
    expect(marketplace.plugins[0].version).toBe(packageVersion)
    expect(hooks.hooks.PreToolUse[0].hooks[0].command).toMatch(
      new RegExp(`\\s${pinned.replaceAll(".", "\\.")}(?:\\s|$)`)
    )
  })

  it("extracts flagrix@<semver> pins accurately next to punctuation, prereleases, and build metadata", () => {
    expect(
      extractFlagrixPins(
        "Use flagrix@0.17.0. Also flagrix@0.17.0-rc.1. and flagrix@0.17.0+build.42, (flagrix@0.18.0), flagrix@flagrix-io, flagrix@<version>."
      )
    ).toEqual([
      "flagrix@0.17.0",
      "flagrix@0.17.0-rc.1",
      "flagrix@0.17.0+build.42",
      "flagrix@0.18.0",
    ])
  })

  it("keeps every flagrix@<semver> pin in docs, plugin manifests, and hooks in sync with package.json", () => {
    const expected = `flagrix@${packageVersion}`
    const filesWithRequiredPins = [
      "README.md",
      "docs/agent-gating.md",
      ".claude-plugin/plugin.json",
      "hooks/hooks.json",
      "hooks/flagrix-clone-gate.sh",
    ]
    const allCheckedFiles = [
      ...filesWithRequiredPins,
      ".claude-plugin/marketplace.json",
    ]

    for (const file of allCheckedFiles) {
      const pins = extractFlagrixPins(read(file))
      if (filesWithRequiredPins.includes(file)) {
        expect(pins.length, `${file} should contain at least one flagrix@<semver> pin`).toBeGreaterThan(0)
      }
      for (const pin of pins) {
        expect(pin, `${file} has stale pin ${pin}; expected ${expected}`).toBe(expected)
      }
    }
  })
})
