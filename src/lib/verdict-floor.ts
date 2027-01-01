import {
  raisesExecutedConfigFloor,
  raisesTargetedMediumFloor,
  RISK_THRESHOLDS,
} from "@flagrix/scanner-core"
import type { GitHubScanResult } from "@flagrix/scanner-core"

export interface ExecutedConfigFloor {
  files: string[]
  reason: string
}

/**
 * Format a clear one-sentence explanation when the executed-config floor
 * lifted a `< low` risk score to `medium`.
 */
export function describeExecutedConfigFloor(files: readonly string[]): string {
  if (files.length === 0) {
    return "The score alone would read low, but a strong finding sits in a config that runs as code."
  }
  const shown = files.slice(0, 3)
  const extra = files.length - shown.length
  const list = extra > 0 ? `${shown.join(", ")}, +${extra} more` : shown.join(", ")
  return `The score alone would read low, but a strong finding sits in a config that runs as code (${list}).`
}

/**
 * Whether the verdict was raised to `medium` by scanner-core's executed-config
 * floor, along with the files that triggered it and a human/agent explanation.
 *
 * Prefers `result.executedConfigFloor` when scanner-core >= 0.11.0 supplies it
 * (which also captures dynamic executed configs like `core.hooksPath` hooks
 * and `.npmrc` `extension-file` targets), and falls back to deriving the files
 * from `getRiskLevel(0, [finding])` on scanner-core 0.10.x.
 */
export function executedConfigFloor(
  result: Pick<GitHubScanResult, "riskLevel" | "riskScore" | "findings"> & {
    executedConfigFloor?: { files: string[] } | null
  }
): ExecutedConfigFloor | null {
  if (result.riskLevel !== "medium" || result.riskScore >= RISK_THRESHOLDS.low) return null
  if (result.executedConfigFloor && Array.isArray(result.executedConfigFloor.files)) {
    const files = [...new Set(result.executedConfigFloor.files)]
    return { files, reason: describeExecutedConfigFloor(files) }
  }
  const files = new Set<string>()
  for (const finding of result.findings) {
    if (finding.file && raisesExecutedConfigFloor(finding)) files.add(finding.file)
  }
  if (files.size === 0 && result.findings.some((finding) => raisesTargetedMediumFloor(finding))) {
    return null
  }
  const list = [...files]
  return { files: list, reason: describeExecutedConfigFloor(list) }
}
