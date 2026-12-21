// Ask the engine which files it reads that the mirror does not hold.
//
//   node --import ./benchmark/offline/gitmock.mjs benchmark/offline/closure.mjs [owner/repo ...]
//
// Scans every pinned GitHub sample (or just the repos named) on both readers,
// through gitmock, and prints the `[repo, path]` pairs the engine asked for
// that are in the commit's tree but not in the mirror, as JSON on stdout.
// mirror.py fetches those blobs and runs this again until it prints `[]`.
//
// Why the engine and not another copy of its selection: most of what it reads
// past its static selection is found by reading other files first — a
// pnpm-workspace.yaml's package globs, the script a SKILL.md tells an agent to
// run, a hook's imports, a `bin/` file an install hook calls. mirror.py used
// to carry a Python port of one of those resolvers, which drifted: engine
// 0.16.1 read 137 files across 16 repositories that the mirror never fetched,
// and every one was scored as a failed read on the release run. Asking the
// engine cannot drift from the engine.
//
// Results are discarded. This writes nothing and is not a benchmark run.
import { readFileSync } from "node:fs"
import { join } from "node:path"

import { scanGitHubRepo } from "@flagrix/scanner-core"

import { normalizeSignatures } from "../signatures.mjs"

const misses = globalThis.__flagrixGitmockMisses
if (!(misses instanceof Map)) {
  // Without the mock this would scan the live GitHub API.
  console.error("closure: run with --import ./benchmark/offline/gitmock.mjs")
  process.exit(2)
}

const benchmarkDir = join(import.meta.dirname, "..")
const lock = JSON.parse(readFileSync(join(benchmarkDir, "corpus.lock.json"), "utf8"))
const signatures = normalizeSignatures(
  JSON.parse(readFileSync(join(benchmarkDir, "..", "assets", "signatures-snapshot.json"), "utf8"))
)

const only = new Set(process.argv.slice(2))
const targets = lock.samples
  .filter((sample) => sample.target.kind === "github")
  .map((sample) => sample.target)
  .filter((target) => only.size === 0 || only.has(target.repo))

let failed = 0
for (const target of targets) {
  const [owner, repo] = target.repo.split("/")
  // Both readers: the snapshot reader falls back to a per-file read for a
  // file the archive lacks, and the per-file reader has budgets of its own,
  // so each can ask for a file the other never does.
  for (const tarball of [true, false]) {
    const reader = tarball ? "tarball" : "per-file"
    try {
      const result = await scanGitHubRepo(
        { owner, repo, branch: target.ref, url: `https://github.com/${target.repo}` },
        { signatures, tarball }
      )
      // The engine falls back to per-file reads, quietly, when the archive
      // cannot be built or parsed. Such a scan never asked for what the
      // snapshot reader would have, so its silence proves nothing.
      const got = result.scanSummary?.readMode
      if (got !== reader) {
        failed++
        const why = result.scanSummary?.readFallbackReason
        console.error(`closure: ${target.repo}: asked for the ${reader} reader, got ${got}${why ? ` (${why})` : ""}`)
      }
    } catch (error) {
      failed++
      console.error(`closure: ${target.repo} (${reader}): ${error.message}`)
    }
  }
}

const out = []
for (const [repo, paths] of misses) for (const path of paths) out.push([repo, path])
out.sort((a, b) => (a[0] + "\0" + a[1] < b[0] + "\0" + b[1] ? -1 : 1))
process.stdout.write(JSON.stringify(out) + "\n")
// A scan that threw, or read with the wrong reader, did not ask for
// everything, so `[]` from it would not mean the mirror is complete.
if (failed) process.exitCode = 1
