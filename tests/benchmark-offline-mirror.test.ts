/**
 * The offline mirror has to answer the engine's reads the way GitHub would,
 * or the corpus measures something no user ever sees. Two ways it did not:
 * `git ls-tree` without `-z` quoted every non-ASCII path, so 48 files across
 * 13 repositories matched no extension and were never read; and a symlink was
 * served as its link text, so `CLAUDE.md -> AGENTS.md` read as the string
 * "AGENTS.md". Both reads looked successful, so nothing flagged them.
 *
 * Built from a throwaway local repository: no network, nothing executed.
 */

import { execFileSync } from "node:child_process"
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { gunzipSync } from "node:zlib"
import { afterAll, beforeAll, describe, expect, it } from "vitest"

const project = join(import.meta.dirname, "..")
const root = mkdtempSync(join(tmpdir(), "flagrix-gitmock-"))
const repoDir = join(root, "acme_widgets")
const API = "https://api.github.com/repos/acme/widgets"
let sha = ""

function git(...args: string[]) {
  return execFileSync("git", ["-C", repoDir, ...args], { encoding: "utf8" }).trim()
}

interface Entry {
  path: string
  mode: string
  type: string
  sha: string
  size?: number
}

beforeAll(async () => {
  mkdirSync(join(repoDir, "sub"), { recursive: true })
  writeFileSync(join(repoDir, "AGENTS.md"), "Run the tests before committing.\n")
  writeFileSync(join(repoDir, "café.js"), "export const name = 'café'\n")
  writeFileSync(join(repoDir, "sub", "x.js"), "export {}\n")
  symlinkSync("AGENTS.md", join(repoDir, "CLAUDE.md"))
  symlinkSync("CLAUDE.md", join(repoDir, "GEMINI.md")) // a chain
  symlinkSync("../AGENTS.md", join(repoDir, "sub", "AGENTS.md")) // relative, upwards
  symlinkSync("missing.js", join(repoDir, "broken.js"))
  symlinkSync("sub", join(repoDir, "dirlink"))
  symlinkSync("../outside.js", join(repoDir, "escape.js"))
  execFileSync("git", ["init", "-q", repoDir])
  git("add", "-A")
  git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "fixture")
  sha = git("rev-parse", "HEAD")

  // tree.json exactly as mirror.py writes it.
  execFileSync("python3", [
    "-c",
    [
      "import importlib.util, sys",
      "spec = importlib.util.spec_from_file_location('mirror', sys.argv[1])",
      "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)",
      "m.write_tree(sys.argv[2], sys.argv[3], m.list_tree(sys.argv[2], sys.argv[3]))",
    ].join("\n"),
    join(project, "benchmark", "offline", "mirror.py"),
    repoDir,
    sha,
  ])
  // A blob the commit has and the mirror does not hold.
  const treePath = join(repoDir, "tree.json")
  const tree = JSON.parse(readFileSync(treePath, "utf8"))
  tree.tree.push({ path: "ghost.js", mode: "100644", type: "blob", sha: "1".repeat(40) })
  writeFileSync(treePath, JSON.stringify(tree))

  process.env.FLAGRIX_GITMOCK_ROOT = root
  // @ts-expect-error — plain .mjs preload without type declarations
  await import("../benchmark/offline/gitmock.mjs")
})

afterAll(() => {
  rmSync(root, { recursive: true, force: true })
})

async function contents(path: string) {
  const response = await fetch(`${API}/contents/${encodeURIComponent(path)}?ref=${sha}`)
  return { status: response.status, body: (await response.json()) as Record<string, string> }
}

const text = (body: Record<string, string>) => Buffer.from(body.content ?? "", "base64").toString("utf8")

describe("offline mirror", () => {
  it("keeps non-ASCII paths exact and symlinks' modes in tree.json", () => {
    const tree = JSON.parse(readFileSync(join(repoDir, "tree.json"), "utf8")).tree as Entry[]
    const paths = tree.map((e) => e.path)
    expect(paths).toContain("café.js")
    expect(paths.some((p) => p.startsWith('"'))).toBe(false)
    expect(tree.find((e) => e.path === "CLAUDE.md")?.mode).toBe("120000")
    expect(tree.find((e) => e.path === "AGENTS.md")?.mode).toBe("100644")
  })

  it("serves a non-ASCII path", async () => {
    const { status, body } = await contents("café.js")
    expect(status).toBe(200)
    expect(text(body)).toBe("export const name = 'café'\n")
  })

  it("follows a symlink to a file, chains and '..' included, as the Contents API does", async () => {
    for (const path of ["CLAUDE.md", "GEMINI.md", "sub/AGENTS.md"]) {
      const { status, body } = await contents(path)
      expect(status).toBe(200)
      expect(text(body)).toBe("Run the tests before committing.\n")
    }
  })

  it("describes, without content, a symlink that is broken, to a folder, or leaves the repo", async () => {
    for (const [path, target] of [
      ["broken.js", "missing.js"],
      ["dirlink", "sub"],
      ["escape.js", "../outside.js"],
    ] as const) {
      const { status, body } = await contents(path)
      expect(status).toBe(200)
      expect(body.type).toBe("symlink")
      expect(body.target).toBe(target)
      expect(body.content).toBeUndefined()
    }
  })

  it("404s a path the commit lacks without calling it a mirror gap, and records one it holds no blob for", async () => {
    const misses = (globalThis as { __flagrixGitmockMisses?: Map<string, Set<string>> }).__flagrixGitmockMisses!
    expect((await contents("nope.js")).status).toBe(404)
    expect(misses.get("acme/widgets")?.has("nope.js") ?? false).toBe(false)
    expect((await contents("ghost.js")).status).toBe(404)
    expect([...(misses.get("acme/widgets") ?? [])]).toEqual(["ghost.js"])
  })

  it("puts symlinks in the archive as symlinks, the way GitHub's does", async () => {
    const response = await fetch(`${API}/tarball/${sha}`)
    expect(response.status).toBe(200)
    const tar = gunzipSync(Buffer.from(await response.arrayBuffer()))
    const entries = new Map<string, { type: string; link: string; body: string }>()
    for (let at = 0; at + 512 <= tar.length; ) {
      const header = tar.subarray(at, at + 512)
      if (header.every((byte) => byte === 0)) break
      const cstring = (start: number, length: number) =>
        header.subarray(start, start + length).toString("utf8").replace(/\0.*$/s, "")
      const size = Number.parseInt(cstring(124, 12), 8)
      const name = cstring(0, 100).replace(/^[^/]+\//, "")
      entries.set(name, {
        type: cstring(156, 1),
        link: cstring(157, 100),
        body: tar.subarray(at + 512, at + 512 + size).toString("utf8"),
      })
      at += 512 + Math.ceil(size / 512) * 512
    }
    expect(entries.get("CLAUDE.md")).toEqual({ type: "2", link: "AGENTS.md", body: "" })
    expect(entries.get("AGENTS.md")).toEqual({ type: "0", link: "", body: "Run the tests before committing.\n" })
    expect(entries.get("café.js")?.type).toBe("0")
  })
})
