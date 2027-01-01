# flagrix

Scan GitHub repositories, local directories, `.zip`/`.tar.gz` archives, and
GitHub profiles for malware **before you clone, open, or install** — from the
terminal, CI, or an AI agent. The same engine and rules as the
[Flagrix browser extension](https://flagrix.io), made callable.

```bash
npx flagrix scan https://github.com/some-org/coding-assignment
npx flagrix scan ./take-home.zip --format markdown
npx flagrix scan . --format sarif > flagrix.sarif
```

```
  some-org/coding-assignment @ 3f9c2a1
  HIGH RISK — Do not clone  security score 12/100
  3 files scanned · 10 dependencies · 2 issues

  CRITICAL Data exfiltration patterns detected: Keylogger Pattern
    assignment.js:14
      14  document.addEventListener("keydown", (e) => send(e.key))
```

Built after real fake-recruiter campaigns ("coding assignment" repos that steal
wallets, SSH keys, and browser sessions) started targeting developers.

## Commands

```bash
flagrix scan <url | owner/repo>           # scan a GitHub repository (--ref <branch|sha>)
flagrix scan <dir | archive.zip|.tar.gz>  # scan a local folder or archive offline
flagrix scan <target> --format markdown   # write a Markdown report
flagrix scan <target> --format sarif      # write SARIF 2.1.0 for GitHub Code Scanning
flagrix scan-user <username>              # score a GitHub profile for scam signals
flagrix mcp                               # MCP server (stdio) for AI agents
```

## Local folders and archives

`flagrix scan <dir>` and `flagrix scan <archive.zip|.tar.gz|.tgz>` work
offline: no network calls, and `git` is never run. Archives are read in memory
and never unpacked to disk, and symlinks are never followed. Path traversal
(zip-slip), dangerous links, duplicate or colliding entries, encrypted entries
and decompression bombs come back as high-risk findings. Compressed size,
unpacked size, entry count and file size are all capped.

In a local folder, git's heavy object and ref stores (`.git/objects/`,
`.git/logs/`, `.git/refs/`) are skipped, while the files git runs are still
read: `.git/config`, `.git/config.worktree`, `.git/hooks/*`,
`.git/modules/**/config`, `.git/worktrees/*/config.worktree`, `.git` gitfiles,
bare repo configs and in-tree `[include]` targets. `node_modules/` is **not**
skipped outright: local folder scans defer `node_modules/` until after the rest
of the project tree and inspect it within a shared 2,000-entry budget across
discovered `node_modules/` folders and up to 12 folder levels deep, and
archives include bundled `node_modules/` within the archive entry and size
caps. Exceeding 2,000 entries stops `node_modules/` listing and exceeding 12
levels skips that subtree (both set `tree-truncated` and `listingCut: true`),
turning an otherwise low result into `incomplete` (exit 4) while medium and
high verdicts keep their usual exit codes — scan local folders **before**
running `npm install`.

Why `.git/` matters: `git clone` creates a fresh `.git/` and never copies the
remote's hooks or config, and GitHub's Download ZIP has no `.git/` at all. A
zip sent over Dropbox, Google Drive or email can carry one, and so can a folder
someone already unpacked. Scan those before you open them.

Sometimes the project isn't at the top of what you scan: a `README.md` sits
next to `proj/`, or you scan the folder you unpacked into. If the top level has
no project files or Git metadata and exactly one immediate subfolder has its
own `package.json` file or `.git`, Flagrix also checks that folder for npm
extensions and follows `npm run` calls from Git hooks to its `package.json`.
The CLI names the folder on stderr, and `scan_local_path` includes it in the
scan summary. With two such subfolders, it doesn't guess. If it can't pick a
folder and a subfolder has a `.npm-extension.mjs` or `.cjs`, stderr and the
`scan_local_path` summary say that folder's root checks were skipped. Scan it
on its own.

## Reports (`--format`)

`flagrix scan` takes `--format text|json|markdown|sarif`. `--json` still
works, and piped stdout is still JSON unless `--format` says otherwise.

- `markdown` (or `md`): a report with the target, verdict notes, findings
  sorted by severity, and sanitized code evidence. Evidence on recognized
  secret findings is redacted (other findings on the same line can still quote
  raw source, so keep reports with source evidence out of public CI logs).
- `sarif`: SARIF 2.1.0 aimed at GitHub Code Scanning
  (`github/codeql-action/upload-sarif`), with `security-severity` on each rule,
  relative locations, `partialFingerprints`, and `versionControlProvenance`
  for GitHub targets. Evidence on recognized secret findings is redacted. Run
  the pinned CLI from a clean directory under `$RUNNER_TEMP` (never inside the
  untrusted checkout) and write the SARIF file outside the workspace, before
  any install, build, or script execution. Because `flagrix scan` exits non-zero
  on MEDIUM (`2`), HIGH (`3`), incomplete (`4`), or error (`1`), use
  `continue-on-error: true` so the workflow still attempts to upload a
  generated SARIF report, then fail the job if the scan did not return `low` or
  failed to produce valid SARIF (see
  [docs/agent-gating.md](docs/agent-gating.md#ci) for fail-closed PR gating
  recipes):

```yaml
name: Flagrix SARIF
on: pull_request

permissions:
  contents: read
  security-events: write
  # actions: read  # required for private repositories using Code Scanning

jobs:
  flagrix-sarif:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - name: Scan with Flagrix (before install or build)
        id: flagrix
        continue-on-error: true
        run: |
          set -euo pipefail
          SCAN_WORK="$(mktemp -d "$RUNNER_TEMP/flagrix-sarif.XXXXXX")"
          SARIF_FILE="$SCAN_WORK/flagrix.sarif"
          set +e
          (
            cd "$SCAN_WORK" || exit 1
            npx -y flagrix@0.18.0 scan "$GITHUB_WORKSPACE" --format sarif > "$SARIF_FILE"
          )
          code=$?
          set -e
          if node -e '
            const fs = require("node:fs");
            try {
              const doc = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
              const run = Array.isArray(doc?.runs) ? doc.runs[0] : null;
              if (
                doc?.version !== "2.1.0" ||
                run?.tool?.driver?.name !== "Flagrix" ||
                !Array.isArray(run?.results)
              ) {
                process.exit(1);
              }
            } catch {
              process.exit(1);
            }
          ' "$SARIF_FILE"; then
            {
              echo "has_sarif=true"
              echo "sarif_file=$SARIF_FILE"
            } >> "$GITHUB_OUTPUT"
            exit "$code"
          fi
          echo "has_sarif=false" >> "$GITHUB_OUTPUT"
          if [ "$code" -ne 0 ]; then exit "$code"; else exit 1; fi
      - name: Upload SARIF
        if: always() && steps.flagrix.outputs.has_sarif == 'true'
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: ${{ steps.flagrix.outputs.sarif_file }}
      - name: Fail if Flagrix did not return low
        if: steps.flagrix.outcome != 'success' || steps.flagrix.outputs.has_sarif != 'true'
        run: exit 1
```

  SARIF upload requires GitHub Code Scanning eligibility and `security-events: write`
  (GitHub supports SARIF uploads on `pull_request` events, subject to repository
  and organization workflow token settings). On exit `1`, no SARIF file may be
  generated and the job fails closed.

- `json`: the full machine-readable scan report (`verdict`, `coverage`,
  `rulesVersion`, `executedConfigFloor`, `findings`).
- `text`: readable terminal output, even when stdout is piped.

## How much gets read

A scan reads the whole commit in one request (`/tarball/{sha}`), up to a 16MB
budget of source, and says so:

```
  4373 files scanned · 12 dependencies · 0 issues · read as one snapshot
```

`--no-tarball` reads one file per request instead, up to ~200 files:

| facebook/react @ e04279e | one snapshot (default) | `--no-tarball` |
| --- | --- | --- |
| files read | 4,373 | 226 |
| GitHub requests | 6 | 231 |
| wall clock | 8.7s | 14.4s |

The request count is the part that matters without a token: GitHub allows 60
requests an hour unauthenticated, so a per-file scan of any real repository
runs out part way through and exits 4, while a snapshot read finishes.

The wider read reaches test fixtures and vendored bundles, which the file cap
used to skip. Across the 50 pinned repositories in [benchmark/](benchmark/),
every one reads "low" as a snapshot, and the release gate runs the whole
corpus with both readers. `--tarball` is still accepted; it asks for the
default.

Either way the result names the reader that produced it, in the human output
and as `coverage.readMode` (`"tarball"`, `"per-file"`, or `"unknown"` from an
engine older than 0.8.0) in the JSON. Two scans of one commit can score
differently depending on which ran, so the mode is part of the verdict rather
than a detail. When GitHub will not serve the archive, the scan falls back to reading file by file, keeps its verdict, and
says why (`coverage.readFallbackReason`: `too-large`, `unavailable` or
`unreadable`).

## Exit codes

| code | meaning |
|---|---|
| 0 | low risk |
| 1 | scan failed |
| 2 | medium risk — review before proceeding |
| 3 | high risk — do not clone or install |
| 4 | scan incomplete — not enough of the repository was read to give a verdict |

When every finding behind a medium or high verdict runs on install (an
install hook, or a malicious or typosquatted dependency), the verdict reads
"Review before installing" / "Do not install" instead of naming the clone:
that code runs on `npm install`, not on `git clone`. The exit code is the same.

`--json` (automatic when stdout is piped) emits the full result. The verdict is
**pinned to the scanned commit** (`commitSha` in the JSON): every file is read at
that SHA, so a push mid-scan or after the verdict can't silently invalidate it.

### Incomplete scans (exit 4)

An otherwise low-risk scan exits **4** when Flagrix could not check enough
of the repository to give a verdict. The human report omits the score.
Medium and high findings keep their usual exit codes even on a partial scan.

A per-file GitHub scan can use up to 200 file requests. Without a token,
GitHub allows 60 requests an hour, so a scan can stop partway through.
The default snapshot read usually avoids this limit. See
[How much gets read](#how-much-gets-read).

If a selected file couldn't be read, `scanSummary.complete` is false.
Check `scanSummary.incompleteReason` for `rate-limit`, `fetch-errors` or
`executed-file-too-large`. The scan can also exit 4 when it read every
selected file but hit its file or byte budget (`scan-budget`), received a
partial listing (`tree-truncated`), or checked no file contents (`no-files`).
Unsupported formats alone don't cause exit 4 if other files were checked.

Use `coverage.budgetSkipped` for files beyond the selection and
`coverage.filesUnread` for failed reads and oversized executable files.
A token cannot change the selection budget. Local folder scans also limit
the main selection to 16 MB of source and 4 MB of configs, with a 1 MB
limit per code file.

In `--json` output, read `verdict` and `coverage` rather than `riskLevel`:

```json
{
  "verdict": "incomplete",
  "coverage": {
    "complete": false,
    "unreliableClear": true,
    "filesRead": 30,
    "filesUnread": 150,
    "reason": "rate-limit",
    "rateLimit": {
      "kind": "primary",
      "authenticated": false,
      "retryAt": "2026-12-24T14:32:00.000Z"
    },
    "readMode": "per-file"
  },
  "riskLevel": "low",
  "safeToClone": false,
  ...
}
```

- `coverage.rateLimit` says which GitHub limit stopped the scan: `primary` is
  the hourly one, `secondary` is short-term throttling. `authenticated` tells
  whether a token was in use, and `retryAt` is there when GitHub gave a time.
- `coverage.reason` is `"tree-truncated"` when GitHub truncates the tree or a
  local listing stops early. Local scans stop at an unreadable folder,
  100,000 entries, more than 64 folder levels, or inside `node_modules/` after
  a shared budget of 2,000 entries across discovered `node_modules/` folders
  (subtrees deeper than 12 levels inside `node_modules/` are skipped while
  sibling traversal continues). Only Git's internal folders such as
  `.git/objects/` are skipped outright, so a big `.venv/`, `target/`, `.next/`,
  or an already-installed `node_modules/` counts too. Hitting those bounds
  marks coverage truncated (`tree-truncated`, `listingCut: true`) and turns a
  low result into `"incomplete"` (exit 4) while medium and high verdicts keep
  their usual exit codes, so scan local folders **before** running
  `npm install` — an already-installed `node_modules/` with more than 2,000
  entries intentionally turns a low result into `"incomplete"`. For local
  scans, stderr names the folder or the limit. Archives include bundled
  `node_modules/` within their own entry and size caps and flag limit
  violations as findings.
- `coverage.reason` is `"executed-file-too-large"` when a file that runs on
  its own was over the 1 MB read limit: a Git hook or Git config, an install
  script or a file it loads, or a config an editor or agent runs. A second
  scan reads no more of it, so a low result there is `"incomplete"` and exits
  4 until someone looks at the file. `coverage.unreadExecutedFiles` lists
  those files (up to 500) whatever the `reason`, and the note names up to
  five. They count in `filesUnread`.
- `coverage.listingCut` is `true` when a GitHub, folder or archive listing stopped
  early, and absent otherwise. With `reason` `"tree-truncated"` it says the
  same thing; under another reason it is the only sign the listing was cut,
  and the note says so too.
- A path over 4,096 characters, or with a folder or file name over 512, is
  left out of a folder or archive scan and raises one critical
  `ARCHIVE_PATH_TRAVERSAL` finding. In an archive the CLI raises it per entry;
  in a folder the engine raises one and lists each file under
  `scanSummary.skippedFiles` as `path-too-long`.
- `verdict` is `"low"`, `"medium"`, `"high"`, or `"incomplete"` when a low
  result rests on files that were never read. It matches the exit code
  (0 / 2 / 3 / 4).
- `coverage.unreliableClear` is true exactly when `verdict` is `"incomplete"`;
  `coverage.complete` is false on any partial scan, including a medium or high
  one. `reason` is present only when coverage is incomplete.
- `riskLevel`, `riskScore` and the rest of the engine's result are unchanged,
  so existing consumers keep working — but `riskLevel` is the engine's reading
  of the files it did see, so on an incomplete scan it can still say `"low"`.
- `safeToClone` is kept for compatibility and is now `false` whenever
  `verdict` is `"incomplete"` (in 0.4.0 and earlier it could be `true` there). Gate on
  `verdict` or the exit code instead.
- `coverage.readMode` is which reader ran, and `coverage.readFallbackReason`
  is present only when a requested snapshot read did not happen.
- `rulesVersion` is the version of the detection rules the scan ran with
  (for example `"2026.11.25.001"`); the human output ends with the same
  version. Two scans of one commit under different rules can disagree.
- `executedConfigFloor` is present when the score alone would read low, but a
  strong finding in a config that runs as code raised the verdict to
  `"medium"`; it lists the `files` and a one-line `reason`.

The MCP tool's JSON block and `structuredContent` carry the same fields (plus
the plain-text `summary`).

Set a token to make this rare: `GITHUB_TOKEN` raises the budget to 5,000/h.

## AI agents

### Claude Code plugin (recommended)

Install the MCP server, the `PreToolUse` clone gate hook, and the
`flagrix:check-repo` skill together from this repository:

```text
/plugin marketplace add flagrix-io/flagrix-cli
/plugin install flagrix@flagrix-io
```

On recent versions of Claude Code, you can also install in one step:

```text
/plugin install flagrix --marketplace flagrix-io/flagrix-cli
```

If you previously wired the manual `PreToolUse` clone gate in `settings.json`
or added the MCP server with `claude mcp add`, remove the manual entries when
installing the plugin so clones are not scanned twice.

### Manual MCP setup

```bash
claude mcp add flagrix -- npx -y flagrix mcp
```

Tools:
- `scan_github_repo` (`target`, `ref`, `tarball` — default `true`, `false` reads
  file by file)
- `scan_local_path` (`path`: an absolute or `~/` path to a folder or
  `.zip`/`.tar.gz`/`.tgz` archive; offline, never runs `git`)
- `scan_github_user` (`username`)

All tools declare read-only MCP annotations (`readOnlyHint: true`,
`destructiveHint: false`, `idempotentHint: true`; `openWorldHint: false` on
`scan_local_path`, `true` on the GitHub tools) and return `structuredContent`
(including `summary`, `verdict`, `executedConfigFloor`, and `rulesVersion`)
alongside the text blocks. A standalone Claude Code hook that gates recognized
`git clone` / `gh repo clone` commands ships in [hooks/](hooks/) — see
[docs/agent-gating.md](docs/agent-gating.md).

## Tokens & rate limits

Unauthenticated scans use GitHub's 60 req/h budget (a scan reads the commit's contents in a
single request, or one request per scanned file, up to ~200, with
`--no-tarball`). Set
`GITHUB_TOKEN` (or `FLAGRIX_GITHUB_TOKEN`, or `--token`) to raise it to 5,000/h
and to scan private repositories. Without a token, everyone on your network
shares the 60. When GitHub refuses a scan, the error says when to try again. A scan that runs out of budget reports partial
coverage and exits 4 — see [Incomplete scans](#incomplete-scans-exit-4).

## Privacy

Fully local. No telemetry, no accounts, no Flagrix backend.

Folder and archive scans (`flagrix scan <dir|archive>` and the MCP tool
`scan_local_path`) make no network requests. They use the cached rules and OSV
feed, or the rules bundled with the CLI, and skip the npm download-count lookup.

For GitHub scans, the only network calls go to:

- the GitHub API (`api.github.com`), for the file tree, file contents, git
  history and profile data;
- `codeload.github.com`, for the archive of the commit being scanned (the
  default snapshot read; the API's `/tarball/{sha}` redirects there, and the
  archive is unpacked and scanned locally — not contacted with `--no-tarball`);
- npm's public download-count API (`api.npmjs.org`), for typosquat checks;
- `raw.githubusercontent.com`, for the public
  [detection-rules](https://github.com/flagrix-io/flagrix-detection-rules)
  repository (one-way download of detection signatures, cached 6 h with a
  bundled offline snapshot, plus the OSV malicious-package feed below).

A scan never runs with rules older than the snapshot bundled in the installed
release: a cached or downloaded copy with an older `version` is replaced by
the snapshot, and stderr says so.

Dependencies are also checked against the OSV malicious-package feed
(`osv-malicious.json` from the same repository: every npm/PyPI package the
OpenSSF malicious-packages project has confirmed malicious). The feed is
downloaded in full and matched locally, so the OSV check sends no dependency
names anywhere. It is cached 6 h and revalidated with its ETag. Set
`FLAGRIX_OSV_FEED=0` to skip it (the curated list in the signatures still
applies).

The one place a dependency name leaves your machine is the typosquat check: a
name within an edit or two of one of 15 popular npm packages (lodash, express,
react…) is looked up on npm's download-count API, so a well-used package isn't
reported as a typosquat.

## How it works

Scanning logic lives in [@flagrix/scanner-core](https://github.com/flagrix-io/flagrix-scanner-core)
(MIT), signatures in [flagrix-detection-rules](https://github.com/flagrix-io/flagrix-detection-rules)
(MIT) — the same engine and rules the browser extension uses. Verdicts are risk
assessments, not definitive fraud determinations; always verify through official
channels.

## AI Disclosure

This project leverages Claude AI for boilerplate generation, test-suite expansion,
and optimization. All AI-generated code is strictly reviewed, refactored, and
verified by human maintainers before merging.

## License

MIT — see [LICENSE](LICENSE).
