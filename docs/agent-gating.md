# Gating agents with Flagrix

Two ways to put Flagrix between an AI agent and untrusted code: the **MCP server**
(the agent decides to scan, or is instructed to) and the **Claude Code hook**
(recognized `git clone` / `gh repo clone` commands are gated, no cooperation
needed).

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

`scan-user` is unaffected: a profile scan either fetches everything it needs or
fails with exit 1, so it never returns a partial result.

## MCP server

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

## Claude Code clone gate (hook)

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

```yaml
- name: Gate on Flagrix scan
  run: npx -y flagrix scan ${{ github.event.pull_request.head.repo.html_url }}
  env:
    GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

A non-zero exit fails the job (2/3 = risk verdicts, 1 = scan error, 4 = the
scan read too little of the repository to give a verdict — commonly GitHub's
60 req/h limit, which `GITHUB_TOKEN` above raises to 5,000/h).
