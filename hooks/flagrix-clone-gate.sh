#!/usr/bin/env bash
# Flagrix clone gate — Claude Code PreToolUse hook for the Bash tool.
#
# Scans any GitHub repo about to be cloned; blocks the clone (hook exit 2)
# when Flagrix rates it MEDIUM or HIGH risk, or when the scan could not read
# enough of the repository to give a verdict (exit 4). A `--branch`/`-b` on the
# clone is scanned as that ref; otherwise the repository's default branch is.
# See docs/agent-gating.md for the settings.json wiring.
set -euo pipefail

# Optional npm package spec (e.g. flagrix@0.16.0 from hooks/hooks.json);
# manual settings.json installs pass no argument and default to `flagrix`.
pkg="${1:-flagrix}"

if ! command -v node >/dev/null 2>&1; then
  echo "Flagrix: node not found on PATH — clone gate inactive." >&2
  exit 0
fi

payload="$(cat)"

# Extract a github.com repo URL — and the branch, if one is given — from a
# `git clone`/`gh repo clone` command. Prints "<url>\t<branch>" (branch may be
# empty), or nothing when the command is not a GitHub clone.
parsed="$(node -e '
  let input = ""
  process.stdin.on("data", (d) => (input += d))
  process.stdin.on("end", () => {
    try {
      const cmd = JSON.parse(input)?.tool_input?.command ?? ""
      // git takes global options before the subcommand (`git -C /tmp clone …`,
      // `git -c http.proxy=… clone …`, `git --git-dir=… clone …`), so allow any
      // run of them between `git` and `clone`.
      const VALUE = String.raw`(?:"[^"]*"|\x27[^\x27]*\x27|\S+)`
      const GIT_OPTS =
        String.raw`(?:\s+(?:-[Cc]\s+|--(?:git-dir|work-tree|namespace|exec-path|config-env)\s+)` +
        VALUE +
        String.raw`|\s+--?[\w-]+(?:=` + VALUE + String.raw`)?)*`
      const clone = cmd.match(
        new RegExp(String.raw`\bgit` + GIT_OPTS + String.raw`\s+clone\b|\bgh\s+repo\s+clone\b`)
      )
      if (!clone) return
      const m =
        cmd.match(/https?:\/\/github\.com\/[\w.-]+\/[\w.-]+/) ||
        cmd.match(/git@github\.com:[\w.-]+\/[\w.-]+/) ||
        cmd.match(/\bclone\s+([\w.-]+\/[\w.-]+)(?:\s|$)/)?.slice(1)
      if (!m) return
      // Only the clone itself counts: `git checkout -b x && git clone …` must
      // not pick up the checkout branch. `gh repo clone o/r -- -b x` passes
      // the flag through to git, so it is covered too.
      const segment = cmd.slice(clone.index).split(/&&|\|\||[;|\n]/)[0]
      const b = segment.match(/(?:^|\s)(?:--branch(?:=|\s+)|-b\s*)("[^"]+"|\x27[^\x27]+\x27|[^\s"\x27]+)/)
      const branch = b ? b[1].replace(/^["\x27]|["\x27]$/g, "") : ""
      process.stdout.write(String(Array.isArray(m) ? m[0] : m) + "\t" + branch)
    } catch {}
  })
' <<< "$payload")"

# Not a GitHub clone — allow.
[ -z "$parsed" ] && exit 0

url="${parsed%%$'\t'*}"
ref="${parsed#*$'\t'}"

args=(scan "$url" --json)
target="$url"
if [ -n "$ref" ]; then
  args+=(--ref "$ref")
  target="$url (branch $ref)"
fi

code=0
scan_json="$(npx -y "$pkg" "${args[@]}" 2>/dev/null)" || code=$?
if [ "$code" -eq 0 ]; then
  exit 0 # low risk
fi

# Repo-controlled text (file names, descriptions) is printed through clean():
# C0/C1 controls and Unicode format characters (bidi overrides, zero-width
# characters) become spaces, whitespace runs collapse, and long text is cut.
# Same character set as src/lib/display-safe.ts; \s also covers the line and
# paragraph separators.
CLEAN_JS='
  const clean = (s, max = 120) => {
    const stripped = String(s ?? "")
      .replace(/[\u0000-\u001f\u007f-\u009f\p{Cf}]/gu, " ")
      .replace(/\s+/g, " ")
      .trim()
    return stripped.length > max ? stripped.slice(0, max - 1) + "…" : stripped
  }
  const readReport = (input) => {
    const start = input.indexOf("{")
    const report = JSON.parse(start > 0 ? input.slice(start) : input)
    return report && typeof report === "object" ? report : null
  }
'

# Why an incomplete scan (exit 4) gave no verdict, from the JSON report. A
# file that runs on its own and is too large to read is not fixed by a token
# or a second scan, so the hint depends on the reason.
incomplete_why="not enough was read to give a verdict."
if [ "$code" -eq 4 ] && [ -n "$scan_json" ]; then
  why="$(node -e "$CLEAN_JS"'
    let input = ""
    process.stdin.on("data", (d) => (input += d))
    process.stdin.on("end", () => {
      try {
        const coverage = readReport(input)?.coverage
        if (coverage?.reason === "scan-budget") {
          process.stdout.write("manual:the scan reached its selection budget. Review unchecked files manually.")
        } else if (coverage?.reason === "tree-truncated") {
          process.stdout.write("manual:the file listing was truncated. Review unlisted files manually.")
        } else if (coverage?.reason === "no-files") {
          process.stdout.write("manual:no file contents were checked. Review the file types and sizes manually.")
        } else if (coverage?.reason === "rate-limit") {
          const limit = coverage.rateLimit
          const at = Date.parse(limit?.retryAt)
          const retry = at > Date.now() ? ` Try again after ${new Date(Math.ceil(at / 60000) * 60000).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}.`
            : limit?.kind === "secondary" ? " Wait at least a minute." : ""
          const why = limit?.kind === "secondary" ? "GitHub is limiting requests for a moment"
            : limit?.authenticated ? "the token'"'"'s account reached GitHub'"'"'s hourly limit"
            : "GitHub'"'"'s 60 req/h limit; set GITHUB_TOKEN"
          process.stdout.write(`not enough was read to give a verdict (${why}).${retry}`)
        } else if (coverage?.reason === "executed-file-too-large") {
          const files = Array.isArray(coverage.unreadExecutedFiles) ? coverage.unreadExecutedFiles : []
          const many = files.length > 1
          const shown = files.slice(0, 5).map((f) => JSON.stringify(clean(f, 120)))
          const exact = Number.isSafeInteger(coverage.unreadExecutedCount) && coverage.unreadExecutedCount >= files.length
          const more = (exact ? coverage.unreadExecutedCount : files.length) - shown.length
          const named = shown.length > 0
            ? ` Unread: ${shown.join(", ")}${more > 0 ? ` and ${!exact && files.length >= 500 ? "at least " : ""}${more} more` : ""}.`
            : ""
          process.stdout.write(
            `${many ? "files that run" : "a file that runs"} on install or when an editor or agent opens the repository ` +
            `${many ? "are" : "is"} over the read limit, so ${many ? "they were" : "it was"} never read. ` +
            `A token or a second scan won'"'"'t change that: a person has to review ${many ? "them" : "it"}.${named}`
          )
        }
      } catch {}
    })
  ' <<< "$scan_json" 2>/dev/null)" || true
  if [ -n "$why" ]; then incomplete_why="$why"; fi
fi

rerun="npx flagrix scan $url${ref:+ --ref $ref}"
case "$code" in
  2) echo "Flagrix: MEDIUM risk — review https://github.com/flagrix-io/flagrix-cli#exit-codes before cloning $target" >&2 ;;
  3) echo "Flagrix: HIGH risk — do NOT clone $target (malicious patterns detected). Run: $rerun" >&2 ;;
  4)
    case "$incomplete_why" in
      manual:*) echo "Flagrix: scan of $target was incomplete — ${incomplete_why#manual:}" >&2 ;;
      *) echo "Flagrix: scan of $target was incomplete — $incomplete_why Run: $rerun" >&2 ;;
    esac ;;
  *) echo "Flagrix: scan of $target failed (exit $code) — blocking out of caution. Run: $rerun" >&2 ;;
esac

if { [ "$code" -eq 2 ] || [ "$code" -eq 3 ] || [ "$code" -eq 4 ]; } && [ -n "$scan_json" ]; then
  node -e "$CLEAN_JS"'
    let input = ""
    process.stdin.on("data", (d) => (input += d))
    process.stdin.on("end", () => {
      try {
        const report = readReport(input)
        if (!report) return
        const sevRank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }
        const confRank = { high: 0, medium: 1, low: 2 }
        const lines = []
        const floorReason = clean(report.executedConfigFloor?.reason, 240)
        if (floorReason) {
          lines.push("  " + floorReason)
        }
        const findings = Array.isArray(report.findings) ? [...report.findings] : []
        findings.sort((a, b) =>
          (sevRank[a?.severity] ?? 9) - (sevRank[b?.severity] ?? 9) ||
          (confRank[a?.confidence ?? "high"] ?? 9) - (confRank[b?.confidence ?? "high"] ?? 9)
        )
        for (const f of findings.slice(0, 3)) {
          const sev = clean(f?.severity || "info", 16).toUpperCase()
          const rawFile = f?.file || (Array.isArray(f?.files) ? f.files[0] : "")
          const file = clean(rawFile, 120)
          const rawLine = (Array.isArray(f?.evidence) ? f.evidence[0]?.line : undefined) ?? f?.line
          const lineNum = Number(rawLine)
          const line = Number.isInteger(lineNum) && lineNum > 0 ? ":" + lineNum : ""
          const loc = file ? ` (${JSON.stringify(file)}${line})` : ""
          const desc = clean(f?.description, 120)
          lines.push(`  - [${sev}] ${desc}${loc}`)
        }
        if (findings.length > 3) {
          const extra = findings.length - 3
          lines.push(`  ... and ${extra} more finding${extra === 1 ? "" : "s"}`)
        }
        const rulesVersion = clean(report.rulesVersion, 40)
        if (rulesVersion) {
          lines.push(`  Detection rules v${rulesVersion}`)
        }
        if (lines.length > 0) process.stderr.write(lines.join("\n") + "\n")
      } catch {}
    })
  ' <<< "$scan_json" || true
fi

exit 2 # exit 2 = block the tool call in Claude Code
