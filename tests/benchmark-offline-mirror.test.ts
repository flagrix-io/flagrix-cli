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
const mirrorPy = join(project, "benchmark", "offline", "mirror.py")
const MIRROR_PRELUDE = [
  "import importlib.util, os, sys",
  "spec = importlib.util.spec_from_file_location('mirror', sys.argv[1])",
  "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)",
  "",
].join("\n")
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
  // A target too long for the 100-byte linkname field: needs a pax record.
  const deep = `${"d".repeat(60)}/${"e".repeat(60)}`
  mkdirSync(join(repoDir, deep), { recursive: true })
  writeFileSync(join(repoDir, deep, "deep.md"), "deep\n")
  symlinkSync(`${deep}/deep.md`, join(repoDir, "LONG.md"))
  execFileSync("git", ["init", "-q", repoDir])
  git("add", "-A")
  git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "fixture")
  sha = git("rev-parse", "HEAD")

  // tree.json exactly as mirror.py writes it.
  execFileSync("python3", [
    "-B",
    "-c",
    MIRROR_PRELUDE + "m.write_tree(sys.argv[2], sys.argv[3], m.list_tree(sys.argv[2], sys.argv[3]))",
    mirrorPy,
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

  it("follows a link whose target needs more than the linkname field", async () => {
    const { status, body } = await contents("LONG.md")
    expect(status).toBe(200)
    expect(text(body)).toBe("deep\n")
  })

  it("puts symlinks in the archive as symlinks, the way GitHub's does", async () => {
    const response = await fetch(`${API}/tarball/${sha}`)
    expect(response.status).toBe(200)
    const tar = gunzipSync(Buffer.from(await response.arrayBuffer()))
    const entries = new Map<string, { type: string; link: string; body: string }>()
    let pax: Record<string, string> = {}
    for (let at = 0; at + 512 <= tar.length; ) {
      const header = tar.subarray(at, at + 512)
      if (header.every((byte) => byte === 0)) break
      const cstring = (start: number, length: number) =>
        header.subarray(start, start + length).toString("utf8").replace(/\0.*$/s, "")
      const size = Number.parseInt(cstring(124, 12), 8)
      const type = cstring(156, 1)
      const body = tar.subarray(at + 512, at + 512 + size).toString("utf8")
      at += 512 + Math.ceil(size / 512) * 512
      if (type === "x") {
        // `<len> <key>=<value>\n` records, `len` counting bytes.
        pax = {}
        const bytes = Buffer.from(body, "utf8")
        for (let i = 0; i < bytes.length; ) {
          const space = bytes.indexOf(0x20, i)
          const len = Number(bytes.subarray(i, space).toString())
          const record = bytes.subarray(space + 1, i + len - 1).toString("utf8")
          const eq = record.indexOf("=")
          pax[record.slice(0, eq)] = record.slice(eq + 1)
          i += len
        }
        continue
      }
      const name = (pax.path ?? cstring(0, 100)).replace(/^[^/]+\//, "")
      entries.set(name, { type, link: pax.linkpath ?? cstring(157, 100), body })
      pax = {}
    }
    expect(entries.get("CLAUDE.md")).toEqual({ type: "2", link: "AGENTS.md", body: "" })
    expect(entries.get("AGENTS.md")).toEqual({ type: "0", link: "", body: "Run the tests before committing.\n" })
    expect(entries.get("café.js")?.type).toBe("0")
    expect(entries.get("LONG.md")).toEqual({
      type: "2",
      link: `${"d".repeat(60)}/${"e".repeat(60)}/deep.md`,
      body: "",
    })
  })

  it("fails on a tree git cannot list instead of recording an empty one", () => {
    const run = (code: string) =>
      execFileSync("python3", ["-B", "-c", MIRROR_PRELUDE + code, mirrorPy, repoDir], { encoding: "utf8" }).trim()
    expect(run("print(len(m.list_tree(sys.argv[2], 'HEAD')) > 0)")).toBe("True")
    expect(
      run("try:\n    m.list_tree(sys.argv[2], '0' * 40)\nexcept RuntimeError:\n    print('raised')")
    ).toBe("raised")
  })

  it("drops the closure marker before rebuilding any repository", () => {
    // A repository whose tree.json is gone gets rebuilt, which loses the
    // blobs only the closure had fetched; the marker must not outlive that.
    const fake = join(root, "mirror-home")
    const repo = join(fake, "git", "acme_gone")
    mkdirSync(repo, { recursive: true })
    execFileSync("git", ["init", "-q", repo])
    execFileSync("git", ["-C", repo, "remote", "add", "origin", join(root, "no-such-remote")])
    writeFileSync(join(fake, "git", "closure.json"), "{}")
    const out = execFileSync(
      "python3",
      [
        "-B",
        "-c",
        MIRROR_PRELUDE +
          [
            "m.HERE = sys.argv[3]",
            "m.CLOSURE_MARKER = os.path.join(sys.argv[3], 'git', 'closure.json')",
            "print(m.mirror('acme/gone', '0' * 40).split()[0])",
            "print(os.path.exists(m.CLOSURE_MARKER))",
          ].join("\n"),
        mirrorPy,
        repoDir,
        fake,
      ],
      { encoding: "utf8" }
    )
    expect(out.trim().split("\n")).toEqual(["FAIL", "False"])
  })
})
