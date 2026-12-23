/**
 * SARIF 2.1.0 report renderer for GitHub Code Scanning and other SARIF tools.
 */

import { createHash } from "node:crypto"

import type { GitHubFinding, YaraRule } from "@flagrix/scanner-core"

import { VERSION } from "../commands/shared.js"
import {
  coverageOf,
  describeCoverage,
  isFileTreeScanResult,
  type ScanResultLike,
} from "./coverage.js"
import { redactFindingSecrets } from "./redact.js"
import { securityScore } from "./render.js"
import { executedConfigFloor } from "./verdict-floor.js"

const SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

type SarifLevel = "error" | "warning" | "note"

const SEVERITY_RANK: Record<GitHubFinding["severity"], number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
}

const CONFIDENCE_RANK: Record<NonNullable<GitHubFinding["confidence"]>, number> = {
  low: 0,
  medium: 1,
  high: 2,
}

const GENERIC_TYPE_DESCRIPTIONS: Record<string, { short: string; full: string }> = {
  HARDCODED_SECRETS: {
    short: "Hardcoded secrets or credentials detected",
    full: "Source files contain patterns matching API keys, private keys, tokens, or other embedded credentials.",
  },
  SUSPICIOUS_DEPENDENCY: {
    short: "Suspicious or known-malicious dependency declared",
    full: "A package manifest declares a known-malicious, compromised, or suspicious dependency.",
  },
  TYPOSQUAT_PACKAGE: {
    short: "Potential typosquat package dependency",
    full: "A package manifest declares a dependency name closely resembling a popular package.",
  },
  POSTINSTALL_SCRIPT: {
    short: "Suspicious package lifecycle script",
    full: "A package manifest defines an install-time lifecycle script with risky behavior.",
  },
  OBFUSCATED_CODE: {
    short: "Obfuscated or encoded code detected",
    full: "Source files contain obfuscated, heavily encoded, or hidden code structures.",
  },
  HIDDEN_FILE: {
    short: "Suspicious hidden file detected",
    full: "The file tree contains a dotfile matching known payload or backdoor naming patterns.",
  },
  NETWORK_COMMUNICATION: {
    short: "Suspicious network communication pattern",
    full: "Code performs suspicious outbound network requests or socket operations.",
  },
  DATA_EXFILTRATION: {
    short: "Potential data exfiltration pattern",
    full: "Code reads sensitive local files or environment data and transmits it externally.",
  },
  BACKDOOR: {
    short: "Potential backdoor or remote code execution pattern",
    full: "Code contains patterns indicative of a backdoor, reverse shell, or remote command execution.",
  },
  CRYPTO_MINER: {
    short: "Cryptocurrency miner indicator",
    full: "Code contains patterns associated with unauthorized cryptocurrency mining.",
  },
  SUPPLY_CHAIN_RISK: {
    short: "Supply-chain or execution-vector risk",
    full: "A repository configuration, hook, lifecycle target, or archive structure introduces execution risk.",
  },
  SOCIAL_ENGINEERING: {
    short: "Social engineering or prompt-injection indicator",
    full: "Documentation or instructions contain lures or prompt-injection directives.",
  },
  CODE_INTEGRITY_ISSUE: {
    short: "Code integrity anomaly",
    full: "The repository exhibits integrity anomalies such as unexpected minified bundles or missing standard metadata.",
  },
  INSECURE_CONFIGURATION: {
    short: "Insecure configuration detected",
    full: "A configuration file enables insecure runtime or agent permissions.",
  },
  GIT_HISTORY_TAMPERING: {
    short: "Git history anomaly detected",
    full: "Repository commit history shows signs of suspicious timestamp manipulation or anomalies.",
  },
}

export interface SarifRenderOptions {
  rulesVersion?: string
  yaraRules?: readonly YaraRule[]
  toolVersion?: string
}

function sarifLevel(severity: GitHubFinding["severity"]): SarifLevel {
  if (severity === "critical" || severity === "high") return "error"
  if (severity === "medium") return "warning"
  return "note"
}

function securitySeverityScore(severity: GitHubFinding["severity"]): string {
  switch (severity) {
    case "critical":
      return "9.0"
    case "high":
      return "7.5"
    case "medium":
      return "5.0"
    case "low":
      return "3.0"
    case "info":
      return "1.0"
  }
}

function toArtifactUri(rawPath: string): string {
  const normalized = rawPath.replace(/\\/g, "/").replace(/^\/+/, "")
  return normalized
    .split("/")
    .filter(Boolean)
    .map((segment) => encodeURIComponent(segment))
    .join("/")
}

function fingerprintFor(
  ruleId: string,
  uri: string | undefined,
  startLine: number | undefined,
  description: string,
  snippet: string | undefined
): string {
  return createHash("sha256")
    .update(`${ruleId}\0${uri ?? ""}\0${startLine ?? 0}\0${description}\0${snippet ?? ""}`)
    .digest("hex")
    .slice(0, 32)
}

function toPascalName(ruleId: string): string {
  return ruleId
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1).toLowerCase())
    .join("")
}

function humanizeRuleId(ruleId: string): string {
  return ruleId
    .split(/[_-]+/)
    .filter(Boolean)
    .map((part, idx) =>
      idx === 0
        ? part.charAt(0).toUpperCase() + part.slice(1).toLowerCase()
        : part.toLowerCase()
    )
    .join(" ")
}

export function renderSarifReport(
  result: ScanResultLike,
  options: SarifRenderOptions = {}
): string {
  const toolVersion = options.toolVersion ?? VERSION
  const coverage = coverageOf(result)
  const floor = coverage.unreliableClear ? null : executedConfigFloor(result)
  const yaraById = new Map((options.yaraRules ?? []).map((rule) => [rule.id, rule]))

  const sanitizedFindings = result.findings.map(redactFindingSecrets)

  // Aggregate rules across all findings so rule-level severity and precision
  // reflect the strongest finding for that ruleId rather than the first seen,
  // and type-keyed rules use generic descriptions instead of one finding's text.
  interface RuleAggregate {
    ruleId: string
    isTypeKeyed: boolean
    maxSeverity: GitHubFinding["severity"]
    maxConfidence: NonNullable<GitHubFinding["confidence"]>
    firstFinding: GitHubFinding
  }

  const ruleAggs = new Map<string, RuleAggregate>()
  for (const finding of sanitizedFindings) {
    const ruleId = finding.pattern ?? finding.type
    const conf = finding.confidence ?? "high"
    const existing = ruleAggs.get(ruleId)
    if (!existing) {
      ruleAggs.set(ruleId, {
        ruleId,
        isTypeKeyed: !finding.pattern,
        maxSeverity: finding.severity,
        maxConfidence: conf,
        firstFinding: finding,
      })
    } else {
      if (SEVERITY_RANK[finding.severity] > SEVERITY_RANK[existing.maxSeverity]) {
        existing.maxSeverity = finding.severity
      }
      if (CONFIDENCE_RANK[conf] > CONFIDENCE_RANK[existing.maxConfidence]) {
        existing.maxConfidence = conf
      }
    }
  }

  const ruleIndexById = new Map<string, number>()
  const rules: Array<Record<string, unknown>> = []

  for (const agg of ruleAggs.values()) {
    ruleIndexById.set(agg.ruleId, rules.length)
    const meta = yaraById.get(agg.ruleId)
    const generic = agg.isTypeKeyed ? GENERIC_TYPE_DESCRIPTIONS[agg.ruleId] : undefined
    const tags = new Set<string>(["security", ...(meta?.tags ?? [])])
    const shortText =
      meta?.name ??
      generic?.short ??
      (agg.isTypeKeyed ? humanizeRuleId(agg.ruleId) : agg.firstFinding.description)
    const fullText =
      meta?.description?.trim() ??
      generic?.full ??
      agg.firstFinding.codeExplanation?.trim() ??
      agg.firstFinding.description.trim()

    rules.push({
      id: agg.ruleId,
      name: toPascalName(agg.ruleId),
      shortDescription: { text: shortText },
      fullDescription: { text: fullText },
      defaultConfiguration: { level: sarifLevel(agg.maxSeverity) },
      properties: {
        tags: [...tags],
        precision: agg.maxConfidence,
        "security-severity": securitySeverityScore(agg.maxSeverity),
      },
    })
  }

  const sarifResults = sanitizedFindings.map((finding) => {
    const ruleId = finding.pattern ?? finding.type
    const ruleIndex = ruleIndexById.get(ruleId) ?? 0
    const primaryFile = finding.file || finding.files?.[0]
    const uri = primaryFile ? toArtifactUri(primaryFile) : undefined
    const rawLine = finding.evidence?.[0]?.line ?? finding.line
    const startLine =
      typeof rawLine === "number" && Number.isInteger(rawLine) && rawLine >= 1
        ? rawLine
        : undefined
    // Emit only the primary line's snippet under `startLine` so the SARIF
    // region accurately matches the reported line number.
    const primarySnippet =
      finding.evidence && finding.evidence.length > 0
        ? finding.evidence[0]!.code
        : finding.codeSnippet?.split(/\r?\n/)[0]

    let locations: Array<Record<string, unknown>> | undefined
    if (uri) {
      const physicalLocation: Record<string, unknown> = {
        artifactLocation: { uri },
      }
      if (startLine !== undefined) {
        physicalLocation.region = {
          startLine,
          ...(primarySnippet ? { snippet: { text: primarySnippet } } : {}),
        }
      }
      locations = [{ physicalLocation }]
    }

    const relatedFiles = (finding.files ?? []).filter((f) => f !== primaryFile)
    const relatedLocations =
      relatedFiles.length > 0
        ? relatedFiles.map((file, idx) => ({
            id: idx + 1,
            physicalLocation: { artifactLocation: { uri: toArtifactUri(file) } },
            message: { text: `Related file referenced by ${ruleId}` },
          }))
        : undefined

    return {
      ruleId,
      ruleIndex,
      level: sarifLevel(finding.severity),
      message: {
        text: finding.codeExplanation
          ? `${finding.description.trim()}\n\n${finding.codeExplanation.trim()}`
          : finding.description.trim(),
      },
      ...(locations ? { locations } : {}),
      ...(relatedLocations ? { relatedLocations } : {}),
      partialFingerprints: {
        "flagrix/v1": fingerprintFor(ruleId, uri, startLine, finding.description, primarySnippet),
      },
      properties: {
        severity: finding.severity,
        confidence: finding.confidence ?? "high",
        findingType: finding.type,
        ...(finding.package ? { package: finding.package } : {}),
        ...(finding.cloneBlocking === false ? { cloneBlocking: false } : {}),
      },
    }
  })

  const scannedAt =
    result.scannedAt instanceof Date
      ? result.scannedAt.toISOString()
      : new Date(result.scannedAt).toISOString()

  const toolExecutionNotifications = !coverage.complete
    ? [
        {
          level: "warning" as const,
          message: { text: describeCoverage(coverage, result.findings.length) },
        },
      ]
    : undefined

  const invocation: Record<string, unknown> = {
    executionSuccessful: true,
    endTimeUtc: scannedAt,
    ...(toolExecutionNotifications ? { toolExecutionNotifications } : {}),
    properties: {
      verdict: coverage.unreliableClear ? "incomplete" : result.riskLevel,
      riskLevel: result.riskLevel,
      riskScore: result.riskScore,
      ...(!coverage.unreliableClear && { securityScore: securityScore(result.riskScore) }),
      ...(options.rulesVersion ? { rulesVersion: options.rulesVersion } : {}),
      coverage,
      ...(floor ? { executedConfigFloor: floor } : {}),
      ...(isFileTreeScanResult(result) ? { source: result.source } : { repo: result.repo }),
    },
  }

  const run: Record<string, unknown> = {
    tool: {
      driver: {
        name: "Flagrix",
        informationUri: "https://flagrix.io",
        version: toolVersion,
        semanticVersion: toolVersion,
        rules,
      },
    },
    invocations: [invocation],
    results: sarifResults,
  }

  if (!isFileTreeScanResult(result) && result.commitSha) {
    run.versionControlProvenance = [
      {
        repositoryUri: result.repo.url,
        revisionId: result.commitSha,
        ...(result.repo.branch ? { branch: result.repo.branch } : {}),
      },
    ]
  }

  const sarifLog = {
    $schema: SARIF_SCHEMA,
    version: "2.1.0",
    runs: [run],
  }

  return JSON.stringify(sarifLog, null, 2)
}
