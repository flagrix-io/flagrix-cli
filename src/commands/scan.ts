import { scanFileTree, scanGitHubRepo } from "@flagrix/scanner-core"
import type { YaraRule } from "@flagrix/scanner-core"

import { parseRepoTargetWithTail, resolveRepoBranch } from "../lib/github-url.js"
import { isLocalScanTarget, readLocalTarget } from "../lib/local-source.js"
import { failureText } from "../lib/rate-limit.js"
import { describeSource, loadSignatures } from "../lib/signatures.js"
import { loadOsvFeed } from "../lib/osv-feed.js"
import { renderRepoResult } from "../lib/render.js"
import { displayText } from "../lib/display-safe.js"
import { renderMarkdownReport } from "../lib/format-markdown.js"
import { renderSarifReport } from "../lib/format-sarif.js"
import { scanReport, type ScanResultLike } from "../lib/coverage.js"
import {
  EXIT,
  READ_WHOLE_SNAPSHOT_BY_DEFAULT,
  exitCodeForScan,
  resolveOutputFormat,
  resolveToken,
  type OutputFormat,
} from "./shared.js"

export interface ScanOptions {
  ref?: string
  json?: boolean
  format?: string
  token?: string
  /** Read the whole commit in one request; unset takes the default. */
  tarball?: boolean
}

function formatScanOutput(
  result: ScanResultLike,
  format: OutputFormat,
  rulesVersion: string,
  yaraRules: readonly YaraRule[],
  note?: string | null
): string {
  switch (format) {
    case "json":
      return JSON.stringify(scanReport(result, rulesVersion), null, 2)
    case "markdown":
      return renderMarkdownReport(result, rulesVersion, note)
    case "sarif":
      return renderSarifReport(result, { rulesVersion, yaraRules })
    case "text":
      return renderRepoResult(result, rulesVersion)
  }
}

/** `flagrix scan <url|owner/repo|dir|archive>` — returns the process exit code. */
export async function runScan(target: string, options: ScanOptions): Promise<number> {
  let format: OutputFormat
  try {
    format = resolveOutputFormat(options.format, options.json)
  } catch (error) {
    console.error(`flagrix: ${(error as Error).message}`)
    return EXIT.ERROR
  }

  if (isLocalScanTarget(target, { ref: options.ref })) {
    if (options.ref) {
      console.error("flagrix: --ref is only supported for GitHub repositories")
      return EXIT.ERROR
    }
    try {
      const local = await readLocalTarget(target)
      if (local.disambiguationNote) {
        console.error(`flagrix: ${local.disambiguationNote}`)
      }
      if (local.projectRootNote) {
        console.error(`flagrix: ${local.projectRootNote}`)
      }
      if (local.listingNote) {
        console.error(`flagrix: ${local.listingNote}`)
      }
      const loaded = await loadSignatures({ offline: true })
      const note = describeSource(loaded)
      if (note) console.error(`flagrix: ${note}`)

      const osvFeed = await loadOsvFeed({ offline: true })
      const result = await scanFileTree(local.entries, local.readFile, {
        signatures: loaded.signatures,
        osvFeed,
        offline: true,
        budgetMode: "snapshot",
        readMode: local.readMode,
        treeTruncated: local.treeTruncated,
        source: local.source,
        extraFindings: local.extraFindings,
        symlinks: local.symlinks,
        ...(local.projectRoots.length > 0 ? { projectRoots: local.projectRoots } : {}),
      })

      console.log(
        formatScanOutput(result, format, loaded.signatures.version, loaded.signatures.yaraRules, note)
      )
      return exitCodeForScan(result)
    } catch (error) {
      console.error(`flagrix: scan failed — ${displayText((error as Error).message)}`)
      return EXIT.ERROR
    }
  }

  let parsed
  try {
    parsed = parseRepoTargetWithTail(target, options.ref)
  } catch (error) {
    console.error(`flagrix: ${(error as Error).message}`)
    return EXIT.ERROR
  }

  try {
    const githubToken = resolveToken(options.token)
    const repo = await resolveRepoBranch(parsed.repo, parsed.treeTail, { githubToken })
    const loaded = await loadSignatures()
    const note = describeSource(loaded)
    if (note) console.error(`flagrix: ${note}`)

    const scanOptions = {
      signatures: loaded.signatures,
      githubToken,
      osvFeed: await loadOsvFeed(),
      tarball: options.tarball ?? READ_WHOLE_SNAPSHOT_BY_DEFAULT,
    }
    const result = await scanGitHubRepo(repo, scanOptions)

    console.log(formatScanOutput(result, format, loaded.signatures.version, loaded.signatures.yaraRules))
    return exitCodeForScan(result)
  } catch (error) {
    console.error(`flagrix: scan failed — ${displayText(failureText(error))}`)
    return EXIT.ERROR
  }
}
