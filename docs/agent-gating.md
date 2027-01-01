# Gating agents with Flagrix

Two layers put Flagrix between an AI agent and untrusted code: the **MCP server**
(the agent decides to scan, or is guided by the `flagrix:check-repo` skill) and
the **Claude Code hook** (recognized `git clone` / `gh repo clone` commands are
gated automatically, no cooperation needed). In Claude Code, install the
**Flagrix plugin** to enable both layers and the skill in one step, or wire the
MCP server and hook manually below.

## Exit codes (the contract)

| code | meaning |
|---|---|
| 0 | low risk |
| 1 | scan failed (network, auth, bad target) |
| 2 | medium risk — review before proceeding |
| 3 | high risk — do not clone or install |
| 4 | scan incomplete — a low result over files that were never read; no verdict |

`--json` (or any piped stdout) emits the full scan result, including `commitSha` —
the verdict applies to that commit, not to whatever the branch points at later.

If you gate on the JSON instead of the exit code, branch on `verdict`
(`"low" | "medium" | "high" | "incomplete"`, matching exit 0 / 2 / 3 / 4) and
proceed only on `"low"`. Don't gate on `riskLevel`: it is the engine's reading
of the files it managed to read, so a scan that ran out of GitHub budget can
still report `"low"` there. `coverage` (`complete`, `unreliableClear`,
`filesRead`, `filesUnread`, `reason`, `unreadExecutedFiles`, `listingCut`)
says how much was read and why the rest wasn't. A `reason` of
`"executed-file-too-large"` means a Git hook, install script or other file
that runs on its own was too large to read: a token or a second scan won't
help, so send it to a person. `safeToClone` is kept for older consumers and is
`false` on an incomplete scan, but `verdict` is the field to use. The
`scan_github_repo` MCP tool returns the same JSON as its second content block.

`scan-user` never exits 4: it fails with exit 1 if it can't read the account or
its repositories. If only GitHub's events feed is unavailable, the scan
completes with `activity.status` set to `"unknown"` and leaves activity out of
the score.

## Claude Code plugin

The `flagrix-cli` repository is also a self-hosted Claude Code plugin
marketplace (`.claude-plugin/marketplace.json` + `.claude-plugin/plugin.json`).
Install it directly inside Claude Code:

```text
/plugin marketplace add flagrix-io/flagrix-cli
/plugin install flagrix@flagrix-io
```

On recent versions of Claude Code, you can also install in one step:

```text
/plugin install flagrix --marketplace flagrix-io/flagrix-cli
```

If you previously configured the manual `PreToolUse` hook in `settings.json` or
added the MCP server with `claude mcp add`, remove those manual entries when
installing the plugin — otherwise each clone runs twice and spends twice the
GitHub API budget.

What the plugin bundles:
- **MCP server (`flagrix`)** — launches the version-pinned `flagrix mcp` stdio
  server exposing `scan_github_repo`, `scan_local_path`, and `scan_github_user`.
- **`PreToolUse` clone gate (`hooks/hooks.json`)** — runs
  `${CLAUDE_PLUGIN_ROOT}/hooks/flagrix-clone-gate.sh` with the matching pinned
  `flagrix@<version>` spec (300 s timeout) on `Bash` tool calls to scan
  recognized `git clone` / `gh repo clone` commands before they execute.
- **`flagrix:check-repo` skill (`skills/check-repo/SKILL.md`)** — guides Claude
  on when to call each tool, how to branch on `verdict` (`low` / `medium` /
  `high` / `incomplete`), how to explain `executedConfigFloor`, and how to
  handle `executed-file-too-large` without retrying or suggesting a token.

Set `GITHUB_TOKEN` (or `FLAGRIX_GITHUB_TOKEN`) in your shell environment to
raise GitHub's rate limit from 60 req/h to 5,000 req/h and enable private-repo
scans.

Note on hook failure modes: Claude Code only blocks a tool call when a hook
exits `2`. If the hook times out (for example on a slow first-run download) or
`node` is missing from `PATH` (in which case the hook prints a warning to
stderr and exits `0`), the clone proceeds unscanned.

## MCP server (manual setup)

```bash
claude mcp add flagrix -- npx -y flagrix mcp
```

Tools exposed:
- `scan_github_repo {target, ref?, tarball?}` (`openWorldHint: true`)
- `scan_local_path {path}` (`openWorldHint: false`): an absolute or `~/` path
  to a folder or `.zip`/`.tar.gz`/`.tgz` archive, scanned offline without
  running `git`
- `scan_github_user {username}` (`openWorldHint: true`)

All tools declare read-only MCP tool annotations (`readOnlyHint: true`,
`destructiveHint: false`, `idempotentHint: true`) and return
`structuredContent` (including `summary`, `verdict`, `executedConfigFloor`, and
`rulesVersion`) alongside the text blocks. Set `GITHUB_TOKEN` in the environment
to raise rate limits / scan private GitHub repos.

`git clone` creates a fresh `.git/` and never copies the remote's hooks or
config, and GitHub's Download ZIP has no `.git/` at all. A zip from Dropbox,
Drive or email, or a folder someone already unpacked, can carry one.
`scan_local_path` and `flagrix scan <dir|archive>` read `.git/hooks/*`,
`.git/config`, `.git/config.worktree`, `.git/modules/**/config`, `.git`
gitfiles, bare repo configs and in-tree `[include]` targets as plain files, so
an agent can check them before opening the folder or running any `git` command
in it.

Suggested agent instruction (CLAUDE.md or system prompt):

> Before cloning or installing any repository you did not author, call
> `scan_github_repo` (or `scan_local_path` for a local directory or archive) and
> follow its guidance. Do not proceed on MEDIUM or HIGH verdicts without
> explicit human approval.

## Claude Code clone gate (manual hook setup)

Copies of the hook script ship inside the npm package (`hooks/flagrix-clone-gate.sh`).

`~/.claude/settings.json` (or a project's `.claude/settings.json`):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "bash \"$(npm root -g)/flagrix/hooks/flagrix-clone-gate.sh\""
          }
        ]
      }
    ]
  }
}
```

Install the package globally first (`npm i -g flagrix`), or vendor the script into
your repo and point the hook at it. The hook only reacts to `git clone` /
`gh repo clone` commands targeting github.com; everything else passes through.
Git options before the subcommand are recognized (`git -C <dir> clone …`,
`git -c <key>=<value> clone …`, `git --git-dir=<dir> clone …`). It reads the
command text, not what the shell will run, so a clone hidden behind an alias,
a variable, a script or another tool (`curl … | sh`, a Makefile target) is not
seen. Treat it as a guard for an agent's ordinary clone commands, not a
sandbox.

What it scans: the branch the clone will check out. A `--branch <name>`,
`--branch=<name>` or `-b <name>` on the clone (including after `--` in
`gh repo clone owner/repo -- -b <name>`) is passed to the scan as `--ref`;
without one, the repository's default branch is scanned, which is what a plain
clone checks out. The verdict applies to the commit that ref pointed at when
the scan ran, so a push between the scan and the clone is not covered. Other
branches and tags the clone fetches but doesn't check out are not scanned, and
neither is anything you check out afterwards — scan those with
`npx flagrix scan <repo> --ref <ref>`.

When the hook blocks a clone (exit 2), it prints the verdict, the verdict-floor
reason when a config that runs as code raised a low score to MEDIUM, up to three
top findings (sanitized and capped so repo-controlled filenames or descriptions
cannot inject lines into the hook output), and the detection rules version to
stderr.

## CI

Run Flagrix fail-closed in pull request workflows — before any `npm install`,
build, test, or repository script executes, and always invoke the pinned CLI
(for example `flagrix@0.18.0`) from a clean directory outside the untrusted
checkout so a PR cannot influence npm/npx resolution via `.npmrc` or local
packages.

Both patterns below fail the job on any non-zero exit (`1` scan failed, `2`
medium, `3` high, `4` incomplete), missing or invalid report output, or
revision mismatch:
- **Option A** verifies the scanner's returned `commitSha` against
  `github.event.pull_request.head.sha`.
- **Option B** scans the checked-out workspace offline (local scans do not
  return a GitHub `commitSha`), so the workflow verifies the checked-out
  revision (`steps.checkout.outputs.commit`) against `github.sha` (the
  simulated merge commit on `pull_request`).

Note that incomplete coverage (`coverage.complete === false`) can also
accompany `medium` or `high` verdicts (which already exit `2` or `3`), while a
`low` result over partial coverage exits `4` (`verdict: "incomplete"`). Exit
`0` (`verdict: "low"`) only means no blocking indicators were found in the
files checked — it grants eligibility for human review and **does not guarantee
the repository is safe**.

Keep scan reports containing source evidence out of public CI logs: raw
`--json` does not redact secrets, and `--format markdown` / `--format sarif`
redact evidence only on recognized secret findings (another finding on the same
line can still quote raw source). Store retained reports only in
access-restricted artifacts.

### Option A — Pre-checkout PR head scan

Pass `--ref` explicitly with the PR head commit SHA. Scanning
`head.repo.html_url` without `--ref` scans the fork's default branch instead of
the pull request head commit. Grant minimal read-only permissions
(`permissions: { contents: read }`); note that `GITHUB_TOKEN` is scoped to the
workflow repository, so Option A fails closed if the PR comes from a private
fork that `GITHUB_TOKEN` cannot read. Do not pass broader credentials to
untrusted PR workflows — use Option B instead when scanning private-fork PRs.

```yaml
name: Flagrix PR Gate (Head Commit)
on: pull_request

permissions:
  contents: read

jobs:
  flagrix-gate:
    runs-on: ubuntu-latest
    steps:
      - name: Gate on Flagrix scan (PR head commit)
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          HEAD_REPO_URL: ${{ github.event.pull_request.head.repo.html_url }}
          HEAD_SHA: ${{ github.event.pull_request.head.sha }}
        run: |
          set -euo pipefail
          if [ -z "$HEAD_REPO_URL" ] || [ -z "$HEAD_SHA" ]; then
            echo "Missing PR head repository URL or commit SHA (deleted fork?)" >&2
            exit 1
          fi
          SCAN_WORK="$(mktemp -d "$RUNNER_TEMP/flagrix-run.XXXXXX")"
          REPORT="$SCAN_WORK/report.json"
          (
            cd "$SCAN_WORK"
            npx -y flagrix@0.18.0 scan "$HEAD_REPO_URL" --ref "$HEAD_SHA" --json > "$REPORT"
          )
          node -e '
            const fs = require("node:fs");
            let report;
            try {
              report = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
            } catch {
              console.error("Missing or invalid Flagrix JSON report.");
              process.exit(1);
            }
            if (!report || typeof report !== "object") {
              console.error("Invalid Flagrix JSON report.");
              process.exit(1);
            }
            if (report.verdict !== "low") {
              console.error("Flagrix scan did not return a low verdict.");
              process.exit(1);
            }
            if (report.commitSha !== process.argv[2]) {
              console.error("Flagrix commit SHA did not match expected PR head SHA.");
              process.exit(1);
            }
          ' "$REPORT" "$HEAD_SHA"
```

Passing `GITHUB_TOKEN` raises the limit above GitHub's 60 req/h unauthenticated
cap for repositories the token can read.

### Option B — Post-checkout simulated merge commit scan

On `pull_request`, `actions/checkout` checks out GitHub's simulated merge
commit (`refs/pull/<n>/merge`) without running repository scripts. Keep
`persist-credentials: false`, verify `steps.checkout.outputs.commit` matches
`github.sha`, and run the pinned CLI from a clean directory under
`$RUNNER_TEMP` **before** any install, build, or script execution (put later
install/build jobs behind `needs:`):

```yaml
name: Flagrix PR Gate (Merge Commit)
on: pull_request

permissions:
  contents: read

jobs:
  flagrix-gate:
    runs-on: ubuntu-latest
    steps:
      - id: checkout
        uses: actions/checkout@v4
        with:
          persist-credentials: false
      - name: Gate on Flagrix scan (simulated merge commit)
        env:
          CHECKOUT_COMMIT: ${{ steps.checkout.outputs.commit }}
          EXPECTED_SHA: ${{ github.sha }}
        run: |
          set -euo pipefail
          if [ -z "$CHECKOUT_COMMIT" ] || [ "$CHECKOUT_COMMIT" != "$EXPECTED_SHA" ]; then
            echo "Checked-out revision did not match expected commit SHA." >&2
            exit 1
          fi
          SCAN_WORK="$(mktemp -d "$RUNNER_TEMP/flagrix-run.XXXXXX")"
          REPORT="$SCAN_WORK/report.json"
          (
            cd "$SCAN_WORK"
            npx -y flagrix@0.18.0 scan "$GITHUB_WORKSPACE" --json > "$REPORT"
          )
          node -e '
            const fs = require("node:fs");
            let report;
            try {
              report = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
            } catch {
              console.error("Missing or invalid Flagrix JSON report.");
              process.exit(1);
            }
            if (!report || typeof report !== "object" || report.verdict !== "low") {
              console.error("Flagrix scan did not return a low verdict.");
              process.exit(1);
            }
          ' "$REPORT"
```

`flagrix scan "$GITHUB_WORKSPACE"` runs offline (no GitHub API calls or rate
limits, never runs `git`) and scans the exact simulated merge commit that
subsequent steps would build, without executing `npx` inside the untrusted
checkout or printing unredacted findings to public CI logs. Pull requests can
also modify workflow files under `.github/workflows/`, so review workflow
changes manually as well.
