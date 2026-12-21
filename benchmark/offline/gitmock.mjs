// Preload for flagrix-cli/benchmark/run.mjs: serve the GitHub REST calls the
// scanner makes from local shallow mirrors (bench/git/<owner>_<repo>), so the
// pinned reference corpus runs without a GitHub token. GraphQL prefetch is
// answered 503 so run.mjs falls back to the (mocked) REST contents path.
// npm download lookups return 1M/week (container cannot reach api.npmjs.org).
import { execFileSync } from "node:child_process"
import { existsSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { gzipSync } from "node:zlib"

// FLAGRIX_GITMOCK_ROOT points the mock at another mirror (the tests use a
// throwaway one).
const ROOT = process.env.FLAGRIX_GITMOCK_ROOT ?? join(import.meta.dirname, "git")
const realFetch = globalThis.fetch
const json = (body, status = 200) => new Response(JSON.stringify(body), { status })

// Every file a scan asked for that the commit has and the mirror does not,
// as `owner/repo` → paths. closure.mjs reads it to tell mirror.py what to
// fetch; a benchmark run only prints it. Each one is a file the engine meant
// to read and scored as a failed read instead, so the run measured less than
// the API-backed one would.
const misses = new Map()
globalThis.__flagrixGitmockMisses = misses

function noteMiss(repo, path) {
  if (!misses.has(repo)) misses.set(repo, new Set())
  if (misses.get(repo).has(path)) return
  misses.get(repo).add(path)
  console.error(`gitmock: ${repo}:${path} is not in the mirror (re-run mirror.py)`)
}

/** A mirrored commit's tree entries by path, read once per repository. */
const trees = new Map()
function treeIndex(dir) {
  let index = trees.get(dir)
  if (!index) {
    const tree = JSON.parse(readFileSync(join(dir, "tree.json"), "utf8"))
    index = new Map(tree.tree.map((e) => [e.path, e]))
    trees.set(dir, index)
  }
  return index
}

/** A blob's bytes, or null when the blobless mirror does not hold it. */
function readBlob(dir, sha) {
  try {
    // Offline means offline: a blob missing from the blobless mirror must
    // not trigger a lazy fetch from github.com (that can hang for minutes).
    return execFileSync("git", ["-C", dir, "cat-file", "blob", sha], {
      maxBuffer: 64 << 20,
      env: { ...process.env, GIT_NO_LAZY_FETCH: "1" },
      stdio: ["ignore", "pipe", "ignore"],
    })
  } catch {
    return null
  }
}

/** Where a symlink at `linkPath` reading `target` points inside the repo, or null. */
function resolveLink(linkPath, target) {
  if (target.startsWith("/")) return null
  const segments = linkPath.split("/").slice(0, -1)
  for (const segment of target.split("/")) {
    if (segment === "" || segment === ".") continue
    if (segment === "..") {
      if (segments.length === 0) return null
      segments.pop()
    } else {
      segments.push(segment)
    }
  }
  return segments.length ? segments.join("/") : null
}

const MAX_SYMLINK_HOPS = 40

/**
 * What GitHub's Contents API answers for a path, from the mirror. A symlink
 * whose target is a regular file in the repository is followed and answered
 * with that file's content; any other symlink (to a folder, outside the repo,
 * broken) is described with no content, which the engine reads as empty.
 * The mirror used to answer with the link text itself — `CLAUDE.md` read as
 * the string "AGENTS.md" in next.js, pnpm and prisma — and nothing flagged
 * it, because to the engine that was a successful read.
 */
function contents(dir, repo, path) {
  const index = treeIndex(dir)
  let current = path
  let link = null
  for (let hop = 0; hop <= MAX_SYMLINK_HOPS; hop++) {
    const entry = index.get(current)
    // A path the commit does not have 404s from GitHub too, so that read
    // fails online the same way and is no gap in the mirror.
    if (!entry || entry.type !== "blob") break
    const body = readBlob(dir, entry.sha)
    if (body === null) {
      noteMiss(repo, current)
      return json({ message: "Not Found" }, 404)
    }
    // GitHub answers with the requested path and the target's content.
    if (entry.mode !== "120000") return json({ type: "file", path, content: body.toString("base64") })
    link ??= body.toString("utf8")
    const next = resolveLink(current, body.toString("utf8"))
    if (next === null) break
    current = next
  }
  if (link === null) return json({ message: "Not Found" }, 404)
  return json({ type: "symlink", path, target: link })
}

globalThis.fetch = async (input, init) => {
  const url = String(input)
  if (url.startsWith("https://api.github.com/graphql")) return json({ message: "mock: no graphql" }, 503)
  if (url.includes("api.npmjs.org/downloads/")) return json({ downloads: 1_000_000 })
  const m = url.match(/^https:\/\/api\.github\.com\/repos\/([^/]+)\/([^/]+)\/(.*)$/)
  if (!m) return realFetch(input, init)
  const dir = join(ROOT, `${m[1]}_${m[2]}`)
  if (!existsSync(join(dir, "tree.json"))) return json({ message: `mock: no mirror for ${m[1]}/${m[2]}` }, 404)
  const rest = m[3]
  let r
  if ((r = rest.match(/^commits\/([0-9a-f]{40})$/i))) return json({ sha: r[1] })
  if (rest.startsWith("git/trees/")) return new Response(readFileSync(join(dir, "tree.json")), { status: 200 })
  if ((r = rest.match(/^tarball\/([0-9a-f]{40})$/i))) {
    const archive = tarball(dir, m[2], r[1])
    if (!archive) return json({ message: "mock: tarball unavailable" }, 404)
    return new Response(archive, {
      status: 200,
      headers: { "content-type": "application/x-gzip", "content-length": String(archive.length) },
    })
  }
  if ((r = rest.match(/^contents\/(.+?)\?ref=([0-9a-f]{40})$/i))) {
    // The mirror holds one commit per repository, the pinned one.
    return contents(dir, `${m[1]}/${m[2]}`, decodeURIComponent(r[1]))
  }
  return json({ message: `mock: unhandled ${rest}` }, 404)
}

// ── tarball ─────────────────────────────────────────────────────────────────
// `GET /repos/{owner}/{repo}/tarball/{sha}` as scanner-core >= 0.8 asks for
// it, synthesised from the mirror. Without this the request fell through to
// the catch-all 404, so the scan fell back to the per-file path and the
// corpus measured a reader the release no longer uses — green gates for code
// nobody ran. The mirror holds every blob the scanner reads (mirror.py's
// static superset plus its closure over the installed engine), so the
// archive carries the same bytes the real one would for every file the scan
// can want.
//
// Two differences from GitHub's archive, both harmless here: files the mirror
// never fetched (images, binaries — never selected) are absent, and the
// tree sizes it records cover only the blobs it holds, so the engine's
// tree-byte gate sees a smaller repo than the live one would. A sample big
// enough for that gate to decide the matter would have to be measured
// against the API.
const TAR_BLOCK = 512
const tarballs = new Map()

/** NUL-terminated, NUL-padded header field. */
function field(text, length) {
  const out = Buffer.alloc(length)
  out.write(text, "utf8") // never called with more than length - 1 bytes
  return out
}

/** `0000644\0`-style octal field. */
function octal(value, length) {
  return field(value.toString(8).padStart(length - 1, "0"), length)
}

function header(name, size, typeFlag, linkName = "") {
  const block = Buffer.alloc(TAR_BLOCK)
  field(name, 100).copy(block, 0)
  field(linkName, 100).copy(block, 157)
  octal(0o644, 8).copy(block, 100)
  octal(0, 8).copy(block, 108)
  octal(0, 8).copy(block, 116)
  octal(size, 12).copy(block, 124)
  octal(0, 12).copy(block, 136)
  block.write("        ", 148, "ascii") // checksum computed over spaces
  block.write(typeFlag, 156, "ascii")
  block.write("ustar\0", 257, "ascii")
  block.write("00", 263, "ascii")
  let sum = 0
  for (const byte of block) sum += byte
  field(sum.toString(8).padStart(6, "0") + "\0 ", 8).copy(block, 148)
  return block
}

/** `<len> <key>=<value>\n`, where len counts its own digits, in bytes. */
function paxRecord(key, value) {
  const tail = Buffer.byteLength(` ${key}=${value}\n`)
  let len = tail + 1
  while (String(len).length + tail !== len) len = String(len).length + tail
  return Buffer.from(`${len} ${key}=${value}\n`, "utf8")
}

function padding(size) {
  return Buffer.alloc((TAR_BLOCK - (size % TAR_BLOCK)) % TAR_BLOCK)
}

/**
 * One entry, as `git archive` writes it: a pax extended header carrying the
 * path (or a symlink's target) when it does not fit its 100-byte field, then
 * the entry itself. The reader takes the path from the record, so the 'x'
 * entry's own name and the truncated name on the entry that follows it are
 * both ignored. A symlink is a '2' entry with no body, as in GitHub's
 * archive; the engine skips those and reads the path through the Contents
 * API, which `contents` above answers as GitHub does.
 */
function entry(name, body, symlink) {
  const blocks = []
  const longName = Buffer.byteLength(name) >= 100
  const target = symlink ? body.toString("utf8") : ""
  const longTarget = Buffer.byteLength(target) >= 100
  const records = []
  if (longName) records.push(paxRecord("path", name))
  if (longTarget) records.push(paxRecord("linkpath", target))
  if (records.length) {
    const record = Buffer.concat(records)
    blocks.push(header("PaxHeaders/path", record.length, "x"), record, padding(record.length))
  }
  const short = longName ? "truncated-name" : name
  if (symlink) {
    blocks.push(header(short, 0, "2", longTarget ? "truncated-link" : target))
  } else {
    blocks.push(header(short, body.length, "0"), body, padding(body.length))
  }
  return blocks
}

/** Every blob the mirror holds, as `[treeEntry, bytes]`, in one `cat-file --batch`. */
function readBlobs(dir, entries) {
  const blobs = entries.filter((e) => e.type === "blob" && e.size !== undefined)
  if (blobs.length === 0) return []
  const out = execFileSync("git", ["-C", dir, "cat-file", "--batch"], {
    input: blobs.map((e) => e.sha).join("\n") + "\n",
    maxBuffer: 1 << 30,
    env: { ...process.env, GIT_NO_LAZY_FETCH: "1" },
    stdio: ["pipe", "pipe", "ignore"],
  })
  const files = []
  let at = 0
  for (const blob of blobs) {
    const eol = out.indexOf(0x0a, at)
    if (eol === -1) break
    const parts = out.toString("ascii", at, eol).split(" ")
    at = eol + 1
    if (parts[1] !== "blob") continue // "missing": not in this mirror
    const size = Number(parts[2])
    files.push([blob, out.subarray(at, at + size)])
    at += size + 1 // the batch writes a newline after each body
  }
  return files
}

function tarball(dir, repo, sha) {
  const key = `${dir}:${sha}`
  if (tarballs.has(key)) return tarballs.get(key)
  let archive = null
  try {
    const tree = JSON.parse(readFileSync(join(dir, "tree.json"), "utf8"))
    // `git archive` wraps the tree in one `<repo>-<sha>/` directory, which the
    // reader strips; paths must match the tree's underneath it.
    const root = `${repo}-${sha.slice(0, 7)}`
    const blocks = []
    for (const [blob, body] of readBlobs(dir, tree.tree)) {
      blocks.push(...entry(`${root}/${blob.path}`, body, blob.mode === "120000"))
    }
    blocks.push(Buffer.alloc(TAR_BLOCK * 2)) // end of archive
    archive = gzipSync(Buffer.concat(blocks), { level: 1 })
  } catch (error) {
    console.error(`gitmock: could not build a tarball for ${repo} (${error.message})`)
  }
  tarballs.set(key, archive)
  return archive
}
