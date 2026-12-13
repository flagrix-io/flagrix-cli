import { parseArgs } from "node:util"

import { runScan } from "./commands/scan.js"
import { runScanUser } from "./commands/scan-user.js"
import { EXIT, VERSION, tarballFromFlags } from "./commands/shared.js"

const HELP = `flagrix — scan GitHub repos, local directories, archives, and profiles for malware before you trust them

Usage:
  flagrix scan <url | owner/repo | dir | archive> [--ref <branch|sha>] [--no-tarball] [--format <fmt>] [--json] [--token <pat>]
  flagrix scan-user <username> [--json] [--token <pat>]
  flagrix mcp                       start the MCP server (stdio) for agents

Targets for scan:
  <url | owner/repo>  GitHub repository URL or owner/repo slug (commit-pinned)
  <dir>               local directory scanned completely offline (never invokes git)
  <archive>           local .zip, .tar.gz, or .tgz archive scanned in memory, offline

Options:
  --ref <ref>       branch, tag, or commit to scan (GitHub targets; default: default branch)
  --no-tarball      read one file per request (up to ~200 files) instead of the
                    whole commit in one request. The default snapshot read
                    covers far more (facebook/react: 4,373 files against 226)
                    and spends 6 requests against the rate limit instead of
                    231. --tarball is accepted and asks for the default
  --format <fmt>    output format: text, json, markdown, or sarif (SARIF 2.1.0)
  --json            machine-readable JSON output (automatic when stdout is piped)
  --token <pat>     GitHub token (or FLAGRIX_GITHUB_TOKEN / GITHUB_TOKEN env)
  -h, --help        show this help
  -v, --version     show version

Exit codes:
  0  low risk        2  medium risk — review before proceeding
  1  scan failed     3  high risk — do not clone, open, or install
  4  scan incomplete — not enough of the target was read to give a verdict

Local directory and archive scans run completely offline without invoking git,
and inspect .git/hooks/* and .git/config (core.fsmonitor, core.hooksPath,
core.sshCommand) when present in unpacked folders or hand-built archives.

Every result names the reader that produced it ("read file by file", "read as
one snapshot", "read from local directory", or "read from archive";
"coverage.readMode" in the JSON).

GitHub verdicts are pinned to the scanned commit SHA ("commitSha" in JSON). A
scan that runs out of GitHub API budget, or meets a Git hook, install script
or other file that runs on its own and is too large to read, reports partial
coverage ("verdict": "incomplete") and exits 4 rather than 0: unread files
cannot clear a repo.
Scanning is local: no Flagrix backend and no telemetry.
Docs: https://github.com/flagrix-io/flagrix-cli`

async function main(): Promise<number> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      ref: { type: "string" },
      format: { type: "string" },
      json: { type: "boolean" },
      token: { type: "string" },
      tarball: { type: "boolean" },
      // Declared on its own: parseArgs only learned `allowNegative` in Node 22,
      // and the engines field still reaches back to 18.
      "no-tarball": { type: "boolean" },
      help: { type: "boolean", short: "h" },
      version: { type: "boolean", short: "v" }
    }
  })

  if (values.version) {
    console.log(VERSION)
    return EXIT.LOW
  }

  const [command, target] = positionals

  if (values.help || !command) {
    console.log(HELP)
    return values.help ? EXIT.LOW : EXIT.ERROR
  }

  switch (command) {
    case "scan":
      if (!target) {
        console.error("flagrix: scan requires a repository URL, owner/repo, local directory, or archive path\n")
        console.error(HELP)
        return EXIT.ERROR
      }
      return runScan(target, {
        ref: values.ref,
        format: values.format,
        json: values.json,
        token: values.token,
        tarball: tarballFromFlags(values)
      })

    case "scan-user":
      if (values.format !== undefined) {
        console.error("flagrix: --format is only supported for the scan command (use --json for scan-user)")
        return EXIT.ERROR
      }
      if (!target) {
        console.error("flagrix: scan-user requires a GitHub username\n")
        console.error(HELP)
        return EXIT.ERROR
      }
      return runScanUser(target, { json: values.json, token: values.token })

    case "mcp": {
      // Lazy import keeps `flagrix scan` startup free of the MCP SDK.
      const { runMcp } = await import("./commands/mcp.js")
      return runMcp()
    }

    default:
      console.error(`flagrix: unknown command "${command}"\n`)
      console.error(HELP)
      return EXIT.ERROR
  }
}

main().then(
  (code) => {
    process.exitCode = code
  },
  (error) => {
    console.error(`flagrix: ${(error as Error).message}`)
    process.exitCode = EXIT.ERROR
  }
)
