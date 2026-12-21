# Flagrix benchmark

This benchmark evaluates the same `@flagrix/scanner-core` engine used by the
CLI and browser extension. It never clones repositories, installs packages, or
executes sample code.

## Safety model

- Critical fixtures are inert source strings served through an in-memory mock
  of the GitHub API. They are parsed by the scanner but never written or run.
  The reverse-shell fixture includes both socket and shell-process behavior;
  the AWS fixture uses a non-documentation dummy so reserved AWS examples stay
  valid negative controls.
- Malicious-package fixtures contain only inert dependency manifests derived
  from 25 non-withdrawn OpenSSF OSV reports pinned by repository commit and
  report blob SHA. Package archives and package source are never downloaded.
- Public repositories are read from immutable GitHub blobs at a 40-character
  commit SHA. The harness batches text-blob reads through GitHub GraphQL while
  preserving the scanner's exact selected-file contents and REST-shaped input.
- Moving branches are rejected by the runner. `benchmark:pin` resolves them to
  SHAs and writes `corpus.lock.json` before evaluation.
- Live malware archives are out of scope for this public/safe harness. A future
  private corpus can use independently labeled package metadata or source that
  has been unpacked in a disposable, network-disabled analysis environment.

## Commands

```bash
# Deterministic, offline baseline of the ten claimed critical behaviors
npm run benchmark -- --corpus critical-fixture

# Pin every GitHub target without cloning it
FLAGRIX_GITHUB_TOKEN=... npm run benchmark:pin

# Explicitly advance public repositories to their current heads
FLAGRIX_GITHUB_TOKEN=... npm run benchmark:pin -- --refresh

# Run all pinned samples (resume skips completed rows)
FLAGRIX_GITHUB_TOKEN=... npm run benchmark -- --resume

# Fail the process unless every gate passed and every sample completed
FLAGRIX_GITHUB_TOKEN=... npm run benchmark -- --enforce-gates

# Read each GitHub sample file by file instead of as one snapshot (the default)
node --import ./benchmark/offline/gitmock.mjs benchmark/run.mjs --no-tarball
```

Without `--enforce-gates` the runner reports and exits 0, red gates included,
which is what makes it usable interactively; samples that missed their
expected verdict are listed as warnings. CI passes the flag. It also fails
a run that did not finish: a run that dies partway — usually an exhausted
GitHub quota, which the runner breaks out of rather than throwing — leaves the
samples it never reached out of the metrics, so its gates are computed from a
partial read and can come back green having proved nothing. On a full run an
unevaluated (`null`) gate is a failure too; on a `--corpus` or `--sample` run
it is expected, so only `false` fails there.

### Per-sample misses block a release

Under `--enforce-gates`, every completed sample that lands outside its expected
verdict fails the run, on whichever reader the run used, unless
`reference-review.json` records it under `acceptedMisses`:

```json
"acceptedMisses": {
  "noisy-electron": [
    {
      "readers": ["tarball"],
      "verdict": "medium",
      "ref": "8215b5aa536ec6ae121003bc618bdd825bdbbb0f",
      "reason": "Reviewed: ..."
    }
  ]
}
```

An entry covers only the readers it lists, only at the `ref` it was reviewed
at (a pin bump re-opens it, as for accepted findings), and only up to the
verdict it names: accepted at medium, a clean repository that goes to high
still fails, and for a malicious sample expected at high, accepted at medium,
low still fails. An entry missing a field fails the run on its own. One whose
sample is back inside its verdict is reported so it can be removed. A sample
that meets its verdict but misses an expected detection category is reported
only; the category gates are the contract for those.

Misses were a warning until 2026-12. Commit 94391cb made them one so the
release that fixed esbuild could ship while two Docusaurus false alarms were
still open. On CLI v0.14.0 that let engine 0.16.0 publish noisy-oven-sh-bun,
noisy-electron and noisy-vscode at medium on the snapshot reader: the release
log said "3 completed sample(s) missed their expected verdict", then "all
gates passed". Three medium verdicts move no aggregate threshold, so only a
per-sample check sees them. `tests/benchmark-gates.test.ts` replays that run
and fails it.

The token should be a fine-grained, read-only GitHub PAT. Do not pass it via
`--token`, because command-line arguments can appear in process listings. If
`FLAGRIX_GITHUB_TOKEN` is absent, the scripts securely reuse `gh auth token`,
so an interactive `gh auth login -h github.com` is the easiest local setup.

Outputs are written to `benchmark/results/`, named after the reader the run
asked for (`tarball` or `per-file`), so the two modes never overwrite or
`--resume` from each other:

- `latest-tarball.json` / `latest-per-file.json`: complete structured run and
  aggregate metrics
- `latest-tarball.csv` / `latest-per-file.csv`: flat, spreadsheet-friendly
  sample results
- `<timestamp>-<reader>.json`: a copy of each finished run

Ad-hoc outputs are gitignored; only the canonical snapshots
(`pre-fix-baseline.*`, `post-fix-final.*`) are tracked. To update a canonical
snapshot, copy `latest-tarball.json`/`latest-tarball.csv` (the default
reader) over it and commit.

**Refresh `post-fix-final.*` with every engine release.** A stale snapshot is
not a harmless stale file: it is the only record of what the corpus is
*supposed* to produce, so while it lags there is nothing to compare a run
against. Scanner-core 0.7.0 shipped verdicts of HIGH (unsafe to clone) on
evanw/esbuild and MEDIUM on reduxjs/redux, and the drift went unnoticed for a
month because this snapshot predated the release.

## Where the benchmark runs

| run | corpora | token | gate |
| --- | --- | --- | --- |
| `ci.yml` → `benchmark-fixtures`, every PR | the three in-memory fixture corpora | none | blocks the PR |
| `benchmark.yml`, nightly + manual | all 114 samples, both readers, offline mirror | none | opens a failed run |
| `release.yml`, on a `v*` tag | all 114 samples, both readers, offline mirror | none | blocks the publish |

The fixture corpora are inert in-memory samples behind a mocked GitHub API, so
they are fast and need no network — but they cannot catch a false positive that
only appears on a real project, which is what 0.7.0's regression was. That is
why the public corpus gates the release as well as running nightly.

Nightly is not redundant with the release gate: detection rules ship from
flagrix-detection-rules on their own cadence and reach the scanner without a
commit here, so a rule can introduce a false positive that no pull request
touches.

**Which rules a run measures.** The CLI loads detection-rules `main` at scan
time (cached for six hours). `assets/signatures-snapshot.json` is only its
offline fallback, and its floor when the remote copy is older. So both
workflows run `npm run sync-signatures` before anything reads the snapshot:

- The nightly measures the rules a CLI fetches today. It used to measure the
  snapshot committed at the last release, which never changes between
  releases, so it could not catch a rules-only false positive.
- The release gate tests the snapshot it then publishes, with
  `npm publish --ignore-scripts`. `prepublishOnly` used to sync the rules
  again after both benchmark runs: v0.14.1 was gated on 2026.12.14.001 and
  published with 2026.12.15.001.

`rulesVersion` in a run's metadata says which set it measured. A local run
uses whatever snapshot is on disk.

**A full API-backed run costs roughly a whole hourly GitHub quota** — about 5,000 REST
requests for 114 samples. That limit is *per user*, not per token, so a local
full run and a CI run in the same hour starve each other. The v0.6.1 release
failed exactly this way: a local verification run minutes earlier left the
release gate to stop at sample 59 of 114. Do not run the full corpus locally
while a release or the nightly is in flight; the fixture corpora are free and
cost nothing to run any time.

### Offline mirror (no GitHub token)

`offline/mirror.py` shallow-fetches every pinned commit (trees plus only the
blobs any scanner version could select) into `offline/git/`, and
`offline/gitmock.mjs` serves the scanner's GitHub REST calls from it — the
tree, the file contents, and the commit tarball:

```bash
python3 benchmark/offline/mirror.py
node --import ./benchmark/offline/gitmock.mjs benchmark/run.mjs
```

The offline run matches the API-backed run. Verified 2026-11-19 against engine
0.7.1, over all 114 samples:

| | result |
| --- | --- |
| files scanned | 9,656 offline vs 9,656 API — identical on every sample |
| verdicts differing | 0 |
| findings only in the offline run | 0 |
| findings only in the API run | 10, all `TYPOSQUAT_PACKAGE` |

The one divergence is structural and harmless: npm download lookups return a
fixed 1M/week here, so the typosquat check — which only fires below 100k weekly
downloads — never fires offline. It changes no verdict.

**This is what CI runs.** A full API-backed run costs roughly a whole hourly
GitHub quota, and that limit is per user rather than per token, so the nightly,
a release and anyone running it locally used to starve each other; the v0.6.1
release died exactly that way. The offline path makes that impossible rather
than merely documented, and needs no token at all.

The mirror holds **every blob the engine reads on either reader**, in two
passes.

The static pass fetches every scannable blob, uncapped. It deliberately has no
selection of its own: it once took the first 320 blobs in tree order while the
scanner sorted by `sourcePriority` and took the top 200, and after 0.7.0 began
reading build scripts first the two diverged badly — `noisy-node` scanned 225
files through the API and 34 from the mirror. A superset has nothing to drift.

Fonts and configs are uncapped too. The per-file path magic-checks at most 10
fonts, but scanner-core's snapshot path (flagrix-io/flagrix-scanner-core#15)
checks every font as the archive streams and gives configs a 4MB byte budget
instead of a count. A font the mirror lacks is missing from the synthesized
tarball, falls through to a per-file read that 404s offline, and becomes
`fetch-failed` — eslint has 33 fonts, rust 14, next.js 50 — so the mirror
fetches all of them.

The closure pass covers what no static list can: files the engine only finds
by reading others first. Those are the packages a `pnpm-workspace.yaml` lists,
the script a `SKILL.md` tells an agent to run, a hook's imports, the `bin/`
file an install hook calls, and a JSON file a config names.
`offline/closure.mjs` scans every pinned repository on both readers with the
installed engine through gitmock. gitmock records each file the engine asked
for that is in the commit but not in the mirror. mirror.py fetches those, and
repeats until a round asks for nothing new. This needs `npm ci` first.

The closure replaced a Python port of one resolver, which drifted. The v0.14.1
release run logged 137 reads "not in the mirror" across 16 repositories: 128
`pnpm-workspace.yaml` files (a priority file since scanner-core 0.15.0, 92 of
them in pnpm/pnpm), plus skill scripts and references, `bin/` scripts and JSON
configs. The engine scores each of those as a failed read, so the offline run
measured less than an API-backed one and nothing failed to say so. A read the
commit itself does not have 404s on GitHub too, so gitmock reports only reads
the commit has.

Verified 2026-12-21 with engine 0.16.1, rules 2026.12.14.001 and fingerprint
`c2bf54d8dc67cf79`, from an empty `git/`. The closure settled in three rounds
and fetched 20 blobs: `.mts` / `.cts` build scripts, extensionless `bin/`
scripts, skill references and JSON configs. Release-style runs on both
readers then logged no read missing from the mirror. Against the v0.14.1
release run:

| | tarball | per-file |
| --- | --- | --- |
| reads that used to fail | 137 | 32 |
| files scanned (50 GitHub samples) | +151, on 17 samples | +32, on 6 samples |
| verdicts changed | 0 | 0 |
| findings added | 2, both low | 0 |

The 14 files on top of the 137 are non-ASCII paths read for the first time:
vite 4, cypress 4, prettier 3, deno 2, electron 1. Eleven of the 20 closure
blobs were already held by the CI mirror through the old Python resolver, so
v0.14.1 read those too.

The two findings are both `AGENT_INSTRUCTION_SCRIPT_CAPABILITY` on an
`AGENTS.md`. On noisy-homebrew-brew it tells the agent to run `./bin/brew`,
which can now be read, and the score goes from 0.2175 to 0.2475. On
noisy-oven-sh-bun, `AGENTS.md` is a symlink to `CLAUDE.md`, which already had
this finding; now that the link is followed, the score stays 0.195. Both are
still low.

One finding changed only in its wording. pnpm's
`SUPPLY_CHAIN_PREINSTALL_SETUP_DROPPER` on `pnpm11/pnpm/artifacts/exe/package.json`
(info, same score) no longer says the hook runs on `npm install` in that
folder. The root `pnpm-workspace.yaml`, now readable, lists
`pnpm11/pnpm/artifacts/*`, so the engine knows a root `pnpm install` runs it.

Two fingerprints decide what gets rebuilt. `tree.json` records the static one
(`SELECTION_POLICY`, `PRIORITY`, `SCANNABLE`, `CONFIG`, `FONTS`), and a mismatch
re-selects that repository. Without it the cache short-circuited on `tree.json`
merely existing, so widening the patterns to follow the engine changed nothing
and reported `cached` for every repo. `git/closure.json` records the
closure's inputs: the static fingerprint, `CLOSURE_POLICY`, the scanner-core
version from `package-lock.json`, the rules version from
`assets/signatures-snapshot.json` and the pinned commits. A mismatch re-runs
the closure. Rules are in it because a rule can change what the engine reads
next: an install-hook rule makes it read the hook's script. `--fingerprint`
prints a hash of both, and the CI cache key is
`mirror-<hash of corpus.lock.json>-<fingerprint>`. A new engine or rules
release therefore gets a fresh mirror. There are deliberately no
`restore-keys`, so the release gate never depends on which older caches
happened to exist.

Rebuilding the whole mirror takes a few minutes and about 400MB, plus a few
minutes for the closure.

## Corpus semantics

`reference-clean` means a project selected as a false-alarm reference at one
specific commit. It is not a claim that the project is vulnerability-free or
benign forever. Any High/Critical finding requires manual review and a note in
the result workbook before it is classified as a false positive.

`known-malicious-metadata` measures **signature coverage, not generalizing
recall**: every OSV package in the corpus is also present in the bundled
signature snapshot, so the 100% detection rate proves the dependency-matching
pipeline works end-to-end against independently labeled samples — it does not
predict detection of malware absent from the rules list. Detection of unseen
malicious *behavior* is exercised separately by the critical fixtures, which
match behavioral rules rather than package names.

`emerging-threat-fixture` covers 2025–2026 developer-targeted attacks that
live outside ordinary source files: VS Code `folderOpen` task files, fake font
loaders, Shai-Hulud/CHAINDROP `preinstall` droppers and `.claude` hooks, MCP
configs, agent-instruction injection, GlassWorm invisible-Unicode payloads,
blockchain dead drops, and ClickFix READMEs. Each fixture cites the public
report it was modeled on. Matching benign look-alikes (watch tasks, project
hooks, installer one-liners, `npx` MCP servers, real fonts, read-only RPC
calls, ordinary CI) are in `reference-fixture`.

Launch-gate defaults:

- 100% of critical fixtures detected in the expected category
- at least 90% of emerging-threat fixtures detected in the expected category
- at least 90% independently labeled malicious samples detected
- zero Critical findings in reference-clean samples
- no more than 5% reference-clean samples with a High verdict
- every completed sample inside its expected verdict, unless
  `reference-review.json` accepts the miss for that reader (see
  [Per-sample misses block a release](#per-sample-misses-block-a-release))

### Which reader the samples are read with

scanner-core 0.8.0 can read a commit as one archive instead of one request per
file, and the two see different amounts of a large repository: 4,373 of
facebook/react's files against 226. A verdict therefore belongs to a reader,
and the runner records which one produced each row (`read_mode` in the CSV,
`readMode` per result, `readModes` in the metrics).

The default follows `READ_WHOLE_SNAPSHOT_BY_DEFAULT` in
`src/commands/shared.ts`, read out of the source at startup rather than copied
here, so the corpus always measures the reader the CLI ships.
That is the snapshot reader: `READ_WHOLE_SNAPSHOT_BY_DEFAULT` is `true` since
scanner-core 0.8.2 and rules 2026.11.23.001 brought every pinned repository
back to "low" when read whole. `--no-tarball` measures the per-file reader,
`--tarball` asks for the default explicitly. The release and nightly
workflows run both, each with `--enforce-gates`, for as long as the CLI
supports both.

A sixth gate, `everyGitHubSampleReadAsRequested`, fails a run in which any
GitHub sample was read by a reader other than the one asked for. It exists
because the first version of this mock answered `/tarball/` with its 404
catch-all: every sample fell back to the per-file path and the five gates came
back green, measuring a reader that was no longer the one under test. A silent
fallback halves the file count on a large repository, so it has to be a
failure rather than a note. `readFallbacks` in the metrics says why.

Fixtures stay on the per-file path — their file list is served from memory and
has no archive to offer, and a fixture is a handful of files, so both readers
see all of them. The archive parse is scanner-core's own test subject; what
these 50 GitHub samples measure is the coverage it produces.

Two differences from a live archive, both from how the mirror is built: files
it never fetched (images and other binaries, which no scanner variant selects)
are absent, and the tree sizes it records cover only the blobs it holds, so
the engine's 150MB tree-byte gate sees a smaller repository than GitHub would
serve. A sample where that gate decides the matter has to be measured against
the API.

Two things the mirror does reproduce, because getting them wrong once went
unnoticed. Paths are exact: `tree.json` is built from `git ls-tree -z`, because
without `-z` git quotes any non-ASCII path. Before that, 48 paths across 13
repositories matched no extension and were never read. Symlinks are symlinks:
`tree.json` keeps mode `120000`, the archive carries them as type `2` entries
as GitHub's does, and the Contents mock follows a link to a regular file in the
repository. GitHub does the same: checked 2026-12-21, pnpm/pnpm's `CLAUDE.md`
(a 9-byte link) came back as `AGENTS.md`'s 21,529 bytes. The mock follows
chains of links too, which is an assumption, since no corpus link was checked
that way. It describes any other link (broken, to a folder, leaving the repo)
with no content. Before that, a link was served as its own
text, so a `CLAUDE.md -> AGENTS.md` read as the string "AGENTS.md". There are 89
selectable symlinks across 12 repositories, several of them agent instruction
files. `tests/benchmark-offline-mirror.test.ts` covers both against a
throwaway local repository.

Measured 2026-11-20, engine 0.8.0, rules 2026.11.20.001, all 114 samples:

| | file by file | one snapshot |
| --- | --- | --- |
| files scanned (50 GitHub samples) | 9,581 | 70,253 |
| verdicts off "low" | 0 | 10 |
| critical findings on reference-clean | 0 | 14 |
| gates | 6 green | `zeroCriticalReferenceFindings` and `referenceHighVerdictsAtMost5Percent` red |

The ten are pnpm (0.090 → 1.000), socket.io (0.255 → 0.708), npm/cli (0.090 →
0.617) and electron (0.240 → 0.640) on high, and next, playwright, node, bun,
cpython and ansible on medium. The critical findings are all
`POSTINSTALL_SCRIPT` on nested `package.json` files, most of them pnpm's and
npm's own test fixtures for lifecycle scripts; the bulk of the rest is
`OBFUSCATED_CODE` and the `OBF_*` family on checked-in minified bundles under
paths like `next/src/compiled/`. That is why the CLI reads file by file by
default: this run is the measurement that has to come back clean before the
default moves.
