/**
 * Redact raw credential/secret excerpts before embedding findings into
 * Markdown/SARIF reports or MCP tool responses.
 */

import type { GitHubFinding } from "@flagrix/scanner-core"

export const REDACTED_SECRET_PLACEHOLDER = "[REDACTED SECRET]"

export function isSecretFinding(finding: Pick<GitHubFinding, "type" | "pattern">): boolean {
  return (
    finding.type === "HARDCODED_SECRETS" ||
    Boolean(finding.pattern?.startsWith("HARDCODED_"))
  )
}

export function redactFindingSecrets(finding: GitHubFinding): GitHubFinding {
  if (!isSecretFinding(finding)) return finding
  return {
    ...finding,
    ...(finding.codeSnippet ? { codeSnippet: REDACTED_SECRET_PLACEHOLDER } : {}),
    ...(finding.evidence
      ? {
          evidence: finding.evidence.map((e) => ({
            line: e.line,
            code: REDACTED_SECRET_PLACEHOLDER,
          })),
        }
      : {}),
  }
}
