/**
 * Local directory and archive (.zip, .tar.gz, .tgz) readers for offline scanning.
 *
 * What these readers guarantee:
 * - They never run `git` or any other binary.
 * - They never write archive contents to disk; archives are parsed in memory.
 * - They never follow symlinks, in folders or archives. Links are recorded
 *   with their targets, and dangerous ones are flagged.
 * - When an archive could unpack differently in different tools (duplicate or
 *   colliding paths, a local header that disagrees with the central directory,
 *   zip-slip paths, encrypted entries, decompression bombs, sparse or unknown
 *   tar entries), they raise a high-severity finding instead of skipping it.
 * - Compressed size, decompressed bytes, entry count and file size are capped.
 */

import { constants as fsConstants, createReadStream, existsSync } from "node:fs"
import { lstat, open, opendir, readdir, readFile, readlink, realpath, stat } from "node:fs/promises"
import { homedir } from "node:os"
import { basename, join, resolve } from "node:path"
import { createGunzip, createInflateRaw } from "node:zlib"

import type {
  FileTreeEntry,
  FileTreeReader,
  GitHubFinding,
  ProjectRootIndex,
  ScanSource,
} from "@flagrix/scanner-core"
import {
  canonicalizePathSegment,
  canonicalizeRelPath,
  createProjectRootIndex,
  isExecutedConfig,
  isExecutedConfigWithIndex,
  isGitDirSegment,
  planTreeSelection,
} from "@flagrix/scanner-core"

import { formatDisplayLabel } from "./display-safe.js"

export const MAX_ARCHIVE_COMPRESSED_BYTES = 48 * 1024 * 1024
export const MAX_ARCHIVE_DECOMPRESSED_BYTES = 256 * 1024 * 1024
export const MAX_ARCHIVE_ENTRIES = 50_000
export const MAX_ARCHIVE_FILE_BYTES = 1 * 1024 * 1024
export const MAX_ARCHIVE_RETAINED_BYTES = 32 * 1024 * 1024
export const MAX_ARCHIVE_PATH_LENGTH = 4096
export const MAX_ARCHIVE_SEGMENT_LENGTH = 512
export const MAX_LOCAL_ENTRIES = 100_000
export const MAX_LOCAL_DIR_DEPTH = 64
export const MAX_LOCAL_NODE_MODULES_ENTRIES = 2_000
export const MAX_LOCAL_NODE_MODULES_DEPTH = 12
const MAX_ARCHIVE_FINDINGS_PER_PATTERN = 50
const MAX_MAC_METADATA_BODY_BYTES = 64 * 1024

const ARCHIVE_EXTENSION_RE = /\.(?:zip|tar\.gz|tgz)$/i
const ZIP_EXTENSION_RE = /\.zip$/i
const TARGZ_EXTENSION_RE = /\.(?:tar\.gz|tgz)$/i
const GITHUB_URL_RE = /^(?:https?:\/\/|git@|(?:www\.)?github\.com\/)/i
const EXPLICIT_LOCAL_RE = /^(?:\.\.?$|~\/|\.{1,2}[\\/]|[\\/]|[A-Za-z]:[\\/])/
const GITHUB_SLUG_RE = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/

// Git object-store / ref / metadata dirs skipped inside `.git/`,
// `.git/modules/**`, and `.git/worktrees/**` so configs (`config`,
// `config.worktree`) and hooks (`hooks/*`) are always inspected without
// traversing thousands of pack/object files.
const SKIPPED_GIT_HEAVY_SUBDIRS = new Set([
  "objects",
  "logs",
  "refs",
  "info",
  "rr-cache",
  "branches",
])

const SKIPPED_GIT_STATE_FILES = new Set([
  "index",
  "index.lock",
  "head",
  "fetch_head",
  "orig_head",
  "merge_head",
  "merge_msg",
  "auto_merge",
  "commit_editmsg",
  "packed-refs",
  "description",
  "shallow",
])

// Standard project directories that should never be stripped as an archive's
// outer wrapper folder (unlike `my-takehome-main/` from GitHub/macOS/Dropbox).
const PRESERVED_TOP_DIRS = new Set([
  "src",
  "lib",
  "app",
  "apps",
  "packages",
  "test",
  "tests",
  "scripts",
  "bin",
  "hooks",
  "docs",
  "public",
  "config",
  "dist",
  "build",
  "node_modules",
])

export interface LocalTargetTree {
  entries: FileTreeEntry[]
  readFile: FileTreeReader
  readMode: "local" | "archive"
  treeTruncated: boolean
  source: ScanSource
  /** Security findings raised by local/archive integrity checks (duplicates, zip-slip, dangerous links, bombs, encryption). */
  extraFindings: GitHubFinding[]
  /**
   * Map of symlink paths to their resolved in-tree relative target (or `null`
   * when pointing outside the scanned root) so `scanFileTree` can resolve
   * symlinked `core.hooksPath` / command targets without following links on disk.
   */
  symlinks: Map<string, string | null>
  /** Subfolder paths that should also count as project roots for root-only checks. */
  projectRoots: string[]
  /** Note for stderr and the MCP summary naming the detected project root folder. */
  projectRootNote?: string
  /** Note for stderr and the MCP summary saying where a local listing stopped early. */
  listingNote?: string
  /** Optional stderr advisory when an ambiguous slug like `owner/repo` resolved to a local path. */
  disambiguationNote?: string
}

export function isArchivePath(path: string): boolean {
  return ARCHIVE_EXTENSION_RE.test(path.trim())
}

/** Expand leading `~/` to the user's home directory. */
export function expandHomePath(input: string): string {
  const trimmed = input.trim()
  if (trimmed === "~") return homedir()
  if (trimmed.startsWith("~/") || trimmed.startsWith("~\\")) {
    return join(homedir(), trimmed.slice(2))
  }
  return trimmed
}

/**
 * Decide whether a `flagrix scan <target>` argument refers to a local path
 * (directory or `.zip`/`.tar.gz`/`.tgz` archive) or a GitHub repository.
 */
export function isLocalScanTarget(target: string, options: { ref?: string } = {}): boolean {
  const raw = target.trim()
  if (!raw) return false
  if (GITHUB_URL_RE.test(raw)) return false
  if (EXPLICIT_LOCAL_RE.test(raw)) return true
  if (ARCHIVE_EXTENSION_RE.test(raw)) return true
  if (options.ref) return false
  return existsSync(expandHomePath(raw))
}

/** True when `target` also looks like a GitHub `owner/repo` slug that resolved locally. */
export function isAmbiguousGitHubSlug(target: string): boolean {
  const raw = target.trim()
  return !EXPLICIT_LOCAL_RE.test(raw) && !ARCHIVE_EXTENSION_RE.test(raw) && GITHUB_SLUG_RE.test(raw)
}

/**
 * Whether `relPath` sits inside a heavy/state Git internal area (like
 * `.git/objects/...` or `.git/modules/sub/objects/...`) that should be skipped.
 * Always keeps `.git/config`, `.git/config.worktree`, `.git/hooks/<hook>`,
 * `.git/modules/<name>/config(.worktree)`, `.git/modules/<name>/hooks/<hook>`,
 * and `.git/worktrees/<name>/config(.worktree)` — case-insensitive & Win32-canonicalized.
 */
function isSkippedGitPath(relPath: string): boolean {
  const segs = relPath.replace(/\\/g, "/").split("/").map(canonicalizePathSegment)
  const gitIdx = segs.findIndex(isGitDirSegment)
  if (gitIdx === -1) return false
  const inside = segs.slice(gitIdx + 1)
  if (inside.length === 0) return false

  // Direct child of `.git/`
  if (inside.length === 1) {
    return SKIPPED_GIT_STATE_FILES.has(inside[0]!)
  }
  const first = inside[0]!
  if (SKIPPED_GIT_HEAVY_SUBDIRS.has(first)) return true

  // Inside `.git/modules/<...>/...` or `.git/worktrees/<name>/...`:
  // still skip heavy git store subdirs and inert state files, while keeping
  // `config`, `config.worktree`, and `hooks/*`.
  if (first === "modules" || first === "worktrees") {
    for (let i = 1; i < inside.length; i++) {
      if (SKIPPED_GIT_HEAVY_SUBDIRS.has(inside[i]!)) return true
    }
    const leaf = inside[inside.length - 1]!
    if (SKIPPED_GIT_STATE_FILES.has(leaf)) return true
  }
  return false
}

function isNodeModulesPath(relPath: string): boolean {
  return relPath
    .replace(/\\/g, "/")
    .split("/")
    .some((seg) => canonicalizePathSegment(seg) === "node_modules")
}

/** True only for actual AppleDouble binary headers (magic `0x00051607`). */
function isAppleDoubleBytes(bytes: Uint8Array): boolean {
  return (
    bytes.byteLength >= 4 &&
    bytes[0] === 0x00 &&
    bytes[1] === 0x05 &&
    bytes[2] === 0x16 &&
    bytes[3] === 0x07
  )
}

/** True only for genuine macOS `.DS_Store` binary files (`0x00000001 "Bud1"`). */
function isDsStoreBytes(bytes: Uint8Array): boolean {
  return (
    bytes.byteLength >= 8 &&
    bytes[0] === 0x00 &&
    bytes[1] === 0x00 &&
    bytes[2] === 0x00 &&
    bytes[3] === 0x01 &&
    bytes[4] === 0x42 &&
    bytes[5] === 0x75 &&
    bytes[6] === 0x64 &&
    bytes[7] === 0x31
  )
}

function isMacOsMetadataName(relPath: string): boolean {
  const norm = relPath.replace(/\\/g, "/")
  if (norm === "__MACOSX" || norm.startsWith("__MACOSX/")) return true
  const base = norm.split("/").pop() ?? norm
  return base === ".DS_Store" || base.startsWith("._")
}

// Finder writes directory entries such as `__MACOSX/proj/.git/hooks/` next
// to the real folder. They must not count as a second top-level folder when
// picking the wrapper. They are still collected otherwise: empty `objects/`
// and `refs/` entries are what make a bare repo, even under `__MACOSX/`.
function isMacOsMetadataDir(cleanPath: string): boolean {
  return cleanPath === "__MACOSX" || cleanPath.startsWith("__MACOSX/")
}

function isGenuineMacOsMetadata(relPath: string, bytes: Uint8Array): boolean {
  const norm = relPath.replace(/\\/g, "/")
  const base = norm.split("/").pop() ?? norm
  if (base === ".DS_Store") return isDsStoreBytes(bytes)
  if (base.startsWith("._") || norm.startsWith("__MACOSX/")) return isAppleDoubleBytes(bytes)
  return false
}

/**
 * Validate and normalize an archive entry path.
 * Strips benign leading `./` segments, converts `\` to `/`, and throws on
 * any zip-slip / path traversal attempt (`..`, absolute paths, drive letters,
 * or NUL bytes).
 */
export function sanitizeArchivePath(rawPath: string): string | null {
  if (rawPath.includes("\0")) {
    throw new Error(`Archive contains unsafe NUL byte in entry path: ${JSON.stringify(rawPath)}`)
  }
  if (rawPath.length > MAX_ARCHIVE_PATH_LENGTH) {
    throw new Error(
      `Archive contains overly long entry path (${rawPath.length} chars; max ${MAX_ARCHIVE_PATH_LENGTH}).`
    )
  }
  let normalized = rawPath.replace(/\\/g, "/")
  if (/^[A-Za-z]:/.test(normalized)) {
    throw new Error(`Archive contains unsafe absolute path entry: "${rawPath}"`)
  }
  // Benign relative prefixes (`./foo`, `././foo`) are normal in `tar -czf a.tar.gz .`.
  while (normalized.startsWith("./")) {
    normalized = normalized.slice(2)
  }
  if (normalized === "." || normalized === "") return null
  if (normalized.startsWith("/")) {
    throw new Error(`Archive contains unsafe absolute path entry: "${rawPath}"`)
  }

  const rawSegments = normalized.split("/")
  const cleanSegments: string[] = []
  for (const seg of rawSegments) {
    if (seg === "" || seg === ".") continue
    if (seg === "..") {
      throw new Error(`Archive contains unsafe path traversal entry: "${rawPath}"`)
    }
    if (seg.length > MAX_ARCHIVE_SEGMENT_LENGTH) {
      throw new Error(
        `Archive contains overly long path segment (${seg.length} chars; max ${MAX_ARCHIVE_SEGMENT_LENGTH}).`
      )
    }
    cleanSegments.push(seg)
  }
  if (cleanSegments.length === 0) return null
  // Same limit as a local folder: a file inside at most 64 nested folders.
  if (cleanSegments.length - 1 > MAX_LOCAL_DIR_DEPTH) {
    throw new Error(
      `Archive contains overly deep entry path (${cleanSegments.length - 1} folders; max ${MAX_LOCAL_DIR_DEPTH}).`
    )
  }
  return cleanSegments.join("/")
}

/**
 * If every meaningful entry in an archive sits inside one single outer folder
 * (e.g. `takehome-main/package.json`, `takehome-main/.git/config`), return that
 * prefix (`"takehome-main/"`) so root-relative rules align with the project root.
 */
function commonWrapperPrefix(paths: readonly string[]): string | null {
  let wrapper: string | null = null
  for (const p of paths) {
    const slash = p.indexOf("/")
    if (slash === -1) return null
    const first = p.slice(0, slash)
    const canonFirst = canonicalizePathSegment(first)
    if (!canonFirst || canonFirst.startsWith(".") || PRESERVED_TOP_DIRS.has(canonFirst)) {
      return null
    }
    if (wrapper === null) wrapper = first
    else if (wrapper !== first) return null
  }
  return wrapper ? `${wrapper}/` : null
}


const TOP_LEVEL_PROJECT_FILES_EXACT = new Set([
  "package.json",
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "pnpm-workspace.yaml",
  "bun.lock",
  "bun.lockb",
  "npm-shrinkwrap.json",
  "pyproject.toml",
  "requirements.txt",
  "setup.py",
  "setup.cfg",
  "Pipfile",
  "Pipfile.lock",
  "poetry.lock",
  "uv.lock",
  "Cargo.toml",
  "Cargo.lock",
  "go.mod",
  "go.sum",
  "Gemfile",
  "Gemfile.lock",
  "composer.json",
  "composer.lock",
  "pom.xml",
  "build.gradle",
  "build.gradle.kts",
  "settings.gradle",
  "settings.gradle.kts",
  "CMakeLists.txt",
  "Makefile",
  "GNUmakefile",
  "Justfile",
  "tsconfig.json",
  "jsconfig.json",
  ".npmrc",
  ".yarnrc",
  ".yarnrc.yml",
  ".npm-extension.mjs",
  ".npm-extension.cjs",
  ".envrc",
  ".mcp.json",
  ".devcontainer.json",
  "Dockerfile",
  "Containerfile",
  "docker-compose.yml",
  "docker-compose.yaml",
  "compose.yml",
  "compose.yaml",
])

const TOP_LEVEL_PROJECT_FILES_CI = new Set(
  [...TOP_LEVEL_PROJECT_FILES_EXACT].map((name) => name.toLowerCase())
)

const TOP_LEVEL_CONTAINER_OR_PROJECT_RE =
  /^(?:(?:[\w.-]+[-.])?(?:Dockerfile|Containerfile)(?:[-.][\w.-]+)?|(?:[\w-]+-)?compose(?:\.[\w-]+)*\.ya?ml|[^/]+\.(?:sln|csproj))$/i

function isTopLevelProjectFile(name: string, caseInsensitive: boolean): boolean {
  if (caseInsensitive) {
    const canon = canonicalizePathSegment(name)
    if (TOP_LEVEL_PROJECT_FILES_CI.has(canon)) return true
    if (TOP_LEVEL_CONTAINER_OR_PROJECT_RE.test(canon)) return true
    return isExecutedConfig(name) || isExecutedConfig(canon)
  }
  if (TOP_LEVEL_PROJECT_FILES_EXACT.has(name)) return true
  if (TOP_LEVEL_CONTAINER_OR_PROJECT_RE.test(name)) return true
  return isExecutedConfig(name)
}

export interface ProjectRootInput {
  /** Regular file paths (post-wrapper, before dropping `.git` state files). */
  filePaths: readonly string[]
  /**
   * Meaningful directory paths (post-wrapper): bare-repo `objects`/`refs`
   * markers and non-empty `.git` subdirectories (e.g. `.git/hooks`, `proj/.git/hooks`).
   * Standalone empty `.git/` directories are ignored.
   */
  dirPaths: readonly string[]
  /** Symlink / hardlink paths (post-wrapper). */
  linkPaths: readonly string[]
  /**
   * Local-mode symlinks verified to point at an in-tree regular file (without
   * following them on disk), so `proj/package.json -> ../pkg.json` still marks `proj/`.
   */
  inTreeFileLinkPaths?: readonly string[]
  /** Match top-level folders and `package.json` case-insensitively (true for archives). */
  caseInsensitive: boolean
}

export interface DetectedProjectRoots {
  projectRoots: string[]
  note?: string
}

function formatRootLabel(root: string, asciiOnly = false): string {
  return formatDisplayLabel(root, true, asciiOnly)
}

/**
 * Pick a single immediate project subfolder when the top level has no project
 * files, no non-empty `.git` or `GIT~1`, and no bare repo (`HEAD` plus
 * `objects/` or `refs/`), and exactly one subfolder has its own `package.json`
 * (file only) or `.git`.
 *
 * For archives (`caseInsensitive: true`), folder names that differ only by
 * case, NFC/NFD normalization, or Windows trailing dots/spaces (`Proj/`,
 * `proj/`, `proj./`) count as one candidate.
 */
export function detectProjectRoots(input: ProjectRootInput): DetectedProjectRoots {
  let hasTopHeadFile = false
  let hasTopGitStore = false
  const inTreeFileLinks = new Set(input.inTreeFileLinkPaths ?? [])

  const findSubfolderNpmExtension = (): string | null => {
    for (const list of [input.filePaths, input.linkPaths]) {
      for (const p of list) {
        const segs = p.split("/")
        if (segs.length !== 2) continue
        const leaf = input.caseInsensitive ? canonicalizePathSegment(segs[1]!) : segs[1]!
        if (/^\.npm-extension\.[mc]js$/.test(leaf)) return p
      }
    }
    return null
  }
  const skippedResult = (): DetectedProjectRoots => {
    const subExt = findSubfolderNpmExtension()
    if (!subExt) return { projectRoots: [] }
    const folder = subExt.slice(0, subExt.indexOf("/"))
    return {
      projectRoots: [],
      note: `skipped subfolder root check (found ${formatDisplayLabel(subExt)}); scan ${formatRootLabel(folder)} directly`,
    }
  }

  const checkTopGitBlocker = (rawPath: string, requireChild = false): boolean => {
    const slash = rawPath.indexOf("/")
    const first = slash === -1 ? rawPath : rawPath.slice(0, slash)
    if (!first) return false
    if (isGitDirSegment(first) && (!requireChild || slash !== -1)) return true
    if (slash !== -1) {
      const canonFirst = canonicalizePathSegment(first)
      if (canonFirst === "objects" || canonFirst === "refs") {
        hasTopGitStore = true
      }
    }
    return false
  }

  for (const p of input.filePaths) {
    if (checkTopGitBlocker(p)) return skippedResult()
    if (!p.includes("/")) {
      const isHead = input.caseInsensitive ? canonicalizePathSegment(p) === "head" : p === "HEAD"
      if (isHead) hasTopHeadFile = true
      if (isTopLevelProjectFile(p, input.caseInsensitive)) return skippedResult()
    }
  }
  for (const p of input.dirPaths) {
    // Only non-empty `.git` subdirectories (containing `/`) block top level;
    // standalone empty `.git/` entries do not form a Git repository.
    if (checkTopGitBlocker(p, true)) return skippedResult()
    if (!p.includes("/")) {
      const canon = canonicalizePathSegment(p)
      if (canon === "objects" || canon === "refs") hasTopGitStore = true
    }
  }
  for (const p of input.linkPaths) {
    if (checkTopGitBlocker(p)) return skippedResult()
    if (
      !input.caseInsensitive &&
      !p.includes("/") &&
      inTreeFileLinks.has(p) &&
      isTopLevelProjectFile(p, false)
    ) {
      return skippedResult()
    }
  }

  if (hasTopHeadFile && hasTopGitStore) {
    return skippedResult()
  }

  interface CandidateGroup {
    spellings: Set<string>
    markerSpellings: Set<string>
    hasMarker: boolean
  }
  const groups = new Map<string, CandidateGroup>()
  const ensureGroup = (first: string): CandidateGroup | null => {
    if (!first || canonicalizePathSegment(first) === "node_modules") {
      return null
    }
    const key = input.caseInsensitive ? canonicalizePathSegment(first) : first
    if (!key) return null
    let group = groups.get(key)
    if (!group) {
      group = { spellings: new Set(), markerSpellings: new Set(), hasMarker: false }
      groups.set(key, group)
    }
    group.spellings.add(first)
    return group
  }

  const isPkgName = (name: string) =>
    input.caseInsensitive ? canonicalizePathSegment(name) === "package.json" : name === "package.json"

  for (const p of input.filePaths) {
    if (!p.includes("/")) continue
    const segs = p.split("/")
    const first = segs[0]!
    const group = ensureGroup(first)
    if (!group) continue
    const second = segs[1]!
    const isPkgJsonFile = segs.length === 2 && isPkgName(second)
    const isGitMarker = isGitDirSegment(second)
    if (isPkgJsonFile || isGitMarker) {
      group.hasMarker = true
      group.markerSpellings.add(first)
    }
  }

  for (const p of input.dirPaths) {
    if (!p.includes("/")) continue
    const segs = p.split("/")
    const first = segs[0]!
    const group = ensureGroup(first)
    if (!group) continue
    const second = segs[1]!
    // Require a child inside `<folder>/.git/...` so an empty `.git/` directory
    // doesn't mark a folder as a Git repository.
    if (segs.length >= 3 && isGitDirSegment(second)) {
      group.hasMarker = true
      group.markerSpellings.add(first)
    }
  }

  for (const p of input.linkPaths) {
    if (!p.includes("/")) continue
    const segs = p.split("/")
    const first = segs[0]!
    const group = ensureGroup(first)
    if (!group) continue
    const second = segs[1]!
    const isLocalPkgLink =
      !input.caseInsensitive && segs.length === 2 && isPkgName(second) && inTreeFileLinks.has(p)
    const isGitLinkMarker = isGitDirSegment(second)
    if (isLocalPkgLink || isGitLinkMarker) {
      group.hasMarker = true
      group.markerSpellings.add(first)
    }
  }

  const candidates = [...groups.values()].filter((g) => g.hasMarker)
  if (candidates.length !== 1) return skippedResult()

  const winner = candidates[0]!
  const markerFirst = [...winner.markerSpellings].sort()
  const rest = [...winner.spellings].filter((s) => !winner.markerSpellings.has(s)).sort()
  const allSpellings = [...markerFirst, ...rest]
  const primaryRoot = allSpellings[0]!
  const altSpellings = allSpellings.slice(1)
  const primary = formatRootLabel(primaryRoot)
  let note: string
  if (altSpellings.length === 0) {
    note = `also scanning ${primary} as the project root`
  } else {
    // `café/` in NFC and NFD look the same on screen, so write a spelling
    // that only differs by Unicode normalization with its code points shown.
    const nfcCount = new Map<string, number>()
    for (const s of allSpellings) {
      const key = s.normalize("NFC")
      nfcCount.set(key, (nfcCount.get(key) ?? 0) + 1)
    }
    const shown = altSpellings
      .slice(0, 2)
      .map((s) => formatRootLabel(s, nfcCount.get(s.normalize("NFC"))! > 1))
    const extra = altSpellings.length > 2 ? `, +${altSpellings.length - 2} more` : ""
    note = `also scanning ${primary} (also ${shown.join(", ")}${extra}) as the project root`
  }

  return { projectRoots: [primaryRoot], note }
}

const EMPTY_LOCAL_ROOT_INDEX = createProjectRootIndex([], { preserveExactPaths: true })
const EMPTY_ARCHIVE_ROOT_INDEX = createProjectRootIndex([], { caseInsensitiveRoots: true })

function isRootNpmExtension(relPath: string, rootIndex: ProjectRootIndex): boolean {
  const segs = relPath.split("/")
  if (segs.length === 1) return /^\.npm-extension\.[mc]js$/i.test(segs[0]!)
  if (segs.length === 2 && /^\.npm-extension\.[mc]js$/i.test(segs[1]!)) {
    return rootIndex.roots.includes(segs[0]!)
  }
  return false
}

function touchesSensitiveGitOrConfigPath(
  relPath: string,
  strictArchive: boolean,
  rootIndex: ProjectRootIndex = strictArchive ? EMPTY_ARCHIVE_ROOT_INDEX : EMPTY_LOCAL_ROOT_INDEX
): boolean {
  const segs = relPath.replace(/\\/g, "/").split("/").map(canonicalizePathSegment)
  if (segs.some((seg) => isGitDirSegment(seg) || seg === ".githooks" || seg === ".husky")) {
    return true
  }
  if (strictArchive) {
    if (
      segs.some(
        (seg) =>
          seg === ".vscode" ||
          seg === ".claude" ||
          seg === ".cursor" ||
          seg === ".devcontainer" ||
          seg === ".mcp.json" ||
          seg === ".envrc" ||
          seg === ".npmrc" ||
          seg === "package.json" ||
          seg === "makefile"
      )
    ) {
      return true
    }
    return isExecutedConfigWithIndex(relPath, rootIndex)
  }
  return isRootNpmExtension(relPath, rootIndex)
}

function resolveLinkTargetInTree(
  linkPath: string,
  linkTarget: string | null,
  linkKind: "symlink" | "hardlink",
  preserveExactTarget = false
): { escapesRoot: boolean; resolvedInTree: string | null; rawTarget: string } {
  const rawTarget = preserveExactTarget ? (linkTarget ?? "") : (linkTarget?.trim() ?? "")
  if (!rawTarget) return { escapesRoot: false, resolvedInTree: null, rawTarget }
  const normTarget =
    preserveExactTarget && process.platform !== "win32"
      ? rawTarget
      : rawTarget.replace(/\\/g, "/")
  if (normTarget.startsWith("/") || normTarget.startsWith("~") || /^[A-Za-z]:/.test(normTarget)) {
    return { escapesRoot: true, resolvedInTree: null, rawTarget }
  }
  const baseSegs =
    linkKind === "hardlink"
      ? []
      : linkPath.includes("/")
        ? linkPath.slice(0, linkPath.lastIndexOf("/")).split("/").filter(Boolean)
        : []
  const resolved = [...baseSegs]
  for (const seg of normTarget.split("/")) {
    if (!seg || seg === ".") continue
    if (seg === "..") {
      if (resolved.length === 0) {
        return { escapesRoot: true, resolvedInTree: null, rawTarget }
      }
      resolved.pop()
    } else {
      resolved.push(seg)
    }
  }
  return {
    escapesRoot: false,
    resolvedInTree: resolved.length > 0 ? resolved.join("/") : null,
    rawTarget,
  }
}

/**
 * Inspect a symlink or hardlink without following it, recording its resolved
 * in-tree target (or `null` if external) into `symlinks` and raising a critical
 * finding when the link escapes the archive/tree root or redirects `.git`,
 * hooks, or executed configuration files.
 */
function inspectLinkEntry(
  linkPath: string,
  linkTarget: string | null,
  linkKind: "symlink" | "hardlink",
  sourceContext: "archive" | "local",
  extraFindings: GitHubFinding[],
  symlinks?: Map<string, string | null>,
  rootIndex?: ProjectRootIndex
): void {
  const strictArchive = sourceContext === "archive"
  const effectiveIndex =
    rootIndex ?? (strictArchive ? EMPTY_ARCHIVE_ROOT_INDEX : EMPTY_LOCAL_ROOT_INDEX)
  const pathSensitive = touchesSensitiveGitOrConfigPath(linkPath, strictArchive, effectiveIndex)

  const { escapesRoot, resolvedInTree, rawTarget } = resolveLinkTargetInTree(
    linkPath,
    linkTarget,
    linkKind,
    !strictArchive
  )
  const targetSensitive =
    !escapesRoot && resolvedInTree !== null
      ? touchesSensitiveGitOrConfigPath(resolvedInTree, strictArchive, effectiveIndex)
      : false

  if (symlinks) {
    symlinks.set(linkPath, escapesRoot ? null : resolvedInTree)
  }

  if (strictArchive && (escapesRoot || pathSensitive || targetSensitive)) {
    const targetDesc = rawTarget ? ` -> ${rawTarget}` : ""
    extraFindings.push({
      severity: "critical",
      confidence: "high",
      type: "SUPPLY_CHAIN_RISK",
      pattern: "ARCHIVE_DANGEROUS_LINK",
      file: linkPath,
      description: escapesRoot
        ? `Archive contains a ${linkKind} (${linkPath}${targetDesc}) whose target points outside the archive root.`
        : `Archive contains a ${linkKind} (${linkPath}${targetDesc}) touching Git metadata or an executed configuration file, which extractors can materialize into active code or config.`,
    })
  } else if (
    !strictArchive &&
    (pathSensitive || (escapesRoot && touchesSensitiveGitOrConfigPath(rawTarget, false, effectiveIndex)))
  ) {
    const targetDesc = rawTarget ? ` -> ${rawTarget}` : ""
    extraFindings.push({
      severity: "critical",
      confidence: "high",
      type: "SUPPLY_CHAIN_RISK",
      pattern: "LOCAL_DANGEROUS_SYMLINK",
      file: linkPath,
      description: `Local directory contains a symlink (${linkPath}${targetDesc}) targeting Git metadata, hooks, or a root npm extension.`,
    })
  }
}

function pushArchiveFinding(
  extraFindings: GitHubFinding[],
  pattern: string,
  description: string,
  file?: string,
  severity: GitHubFinding["severity"] = "critical",
  confidence: GitHubFinding["confidence"] = "high"
): void {
  // Deduplicate identical pattern+file findings, and keep only the first few
  // of each pattern and severity, so a flooded archive does not produce
  // thousands of records (or spend quadratic time comparing them). Counting
  // per severity means a flood of high findings can't crowd out a critical one.
  let sameKind = 0
  for (const f of extraFindings) {
    if (f.pattern !== pattern) continue
    if (f.file === file) return
    if (f.severity === severity && f.confidence === confidence) {
      if (++sameKind >= MAX_ARCHIVE_FINDINGS_PER_PATTERN) return
    }
  }
  extraFindings.push({
    severity,
    confidence,
    type: "SUPPLY_CHAIN_RISK",
    pattern,
    ...(file ? { file } : {}),
    description,
  })
}

// ─── Local directory reader ──────────────────────────────────────────────────

interface LocalFileIdentity {
  dev: number
  ino: number
}

export async function readLocalDirectory(
  inputPath: string,
  // Lets tests hit the entry caps without creating tens of thousands of files.
  limits: {
    maxEntries?: number
    maxNodeModulesEntries?: number
    maxNodeModulesDepth?: number
  } = {}
): Promise<LocalTargetTree> {
  const maxEntries = limits.maxEntries ?? MAX_LOCAL_ENTRIES
  const maxNodeModulesEntries = limits.maxNodeModulesEntries ?? MAX_LOCAL_NODE_MODULES_ENTRIES
  const maxNodeModulesDepth = limits.maxNodeModulesDepth ?? MAX_LOCAL_NODE_MODULES_DEPTH
  const expanded = expandHomePath(inputPath)
  const resolvedRoot = await realpath(expanded)
  const rootInfo = await stat(resolvedRoot)
  if (!rootInfo.isDirectory()) {
    throw new Error(`Not a directory: "${inputPath}"`)
  }

  const entries: FileTreeEntry[] = []
  const extraFindings: GitHubFinding[] = []
  const symlinks = new Map<string, string | null>()
  const observedLinks: Array<{ path: string; target: string | null }> = []
  const fileIdentities = new Map<string, LocalFileIdentity>()
  const observedDirs: string[] = []
  const pendingNodeModules: Array<{ absPath: string; relPath: string; depth: number }> = []
  // Map each walked relative path directly to its real on-disk absPath so
  // POSIX filenames containing literal backslashes (`src\index.js`) are read
  // verbatim without mangling `\` into `/`.
  const absPathByRel = new Map<string, string>()
  let visitedEntries = 0
  let visitedNodeModulesEntries = 0
  let treeTruncated = false
  let listingNote: string | undefined
  // Only the first reason is named; later ones add nothing a user can act on.
  const stopListing = (note: string): void => {
    treeTruncated = true
    listingNote ??= note
  }

  async function walk(
    absDir: string,
    relDir: string,
    depth: number,
    nodeModulesDepth: number | null = null
  ): Promise<void> {
    if (depth > MAX_LOCAL_DIR_DEPTH) {
      stopListing(
        `listing skipped ${formatDisplayLabel(relDir, true)}: deeper than ${MAX_LOCAL_DIR_DEPTH} folders`
      )
      return
    }
    if (nodeModulesDepth !== null && nodeModulesDepth > maxNodeModulesDepth) {
      stopListing(
        `listing skipped ${formatDisplayLabel(relDir, true)}: deeper than ${maxNodeModulesDepth} folders inside node_modules`
      )
      return
    }
    // Once the entry cap is hit AND truncation is already recorded, don't read folders still waiting.
    if (treeTruncated && visitedEntries >= maxEntries) return
    if (treeTruncated && nodeModulesDepth !== null && visitedNodeModulesEntries >= maxNodeModulesEntries) return
    let dirEntries: Array<import("node:fs").Dirent>
    let truncatedInsideNodeModulesDir = false
    if (nodeModulesDepth !== null) {
      const remainingTotal = Math.max(0, maxEntries - visitedEntries)
      const remainingNm = Math.max(0, maxNodeModulesEntries - visitedNodeModulesEntries)
      const remaining = Math.min(remainingTotal, remainingNm)
      let dirHandle
      try {
        dirHandle = await opendir(absDir)
      } catch {
        stopListing(`could not open ${relDir ? formatDisplayLabel(relDir, true) : "the top folder"} to list it`)
        return
      }
      dirEntries = []
      try {
        for await (const dirent of dirHandle) {
          if (dirEntries.length >= remaining) {
            truncatedInsideNodeModulesDir = true
            break
          }
          dirEntries.push(dirent)
        }
      } catch {
        stopListing(`could not open ${relDir ? formatDisplayLabel(relDir, true) : "the top folder"} to list it`)
        return
      }
      if (remaining === 0) {
        if (truncatedInsideNodeModulesDir) {
          stopListing(
            remainingNm === 0
              ? `stopped listing node_modules after ${maxNodeModulesEntries.toLocaleString("en-US")} entries`
              : `stopped listing after ${maxEntries.toLocaleString("en-US")} entries`
          )
        }
        return
      }
    } else {
      try {
        dirEntries = await readdir(absDir, { withFileTypes: true })
      } catch {
        // Don't hide unreadable directories as if the scan covered them.
        stopListing(`could not open ${relDir ? formatDisplayLabel(relDir, true) : "the top folder"} to list it`)
        if (relDir) {
          const relSegs = relDir.split("/")
          if (relSegs.length <= 2 && isGitDirSegment(relSegs[relSegs.length - 1]!)) {
            observedDirs.push(`${relDir}/_`)
          }
        }
        if (relDir && touchesSensitiveGitOrConfigPath(relDir, false)) {
          pushArchiveFinding(
            extraFindings,
            "UNREADABLE_EXECUTED_CONFIG",
            `Directory containing Git metadata or hooks (${relDir}) could not be read.`,
            relDir,
            "high",
            "medium"
          )
        }
        return
      }
      // Only a folder with entries left unlisted makes the listing incomplete.
      if (dirEntries.length > 0 && visitedEntries >= maxEntries) {
        stopListing(`stopped listing after ${maxEntries.toLocaleString("en-US")} entries`)
        return
      }
    }
    // Sort deterministically so scans produce identical ordering across
    // platforms. Regular files come first, so a flood of symlinks next to
    // them can't use up the entry cap before they are listed.
    const rank = (d: { isFile(): boolean }) => (d.isFile() ? 0 : 1)
    dirEntries.sort((a, b) => rank(a) - rank(b) || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))

    // Record non-empty `.git` directories (even when all children inside them
    // are skipped Git state files like `HEAD` or `objects/`), while ignoring
    // empty `.git/` directories that Git does not treat as repositories.
    if (dirEntries.length > 0 && relDir && nodeModulesDepth === null) {
      const relSegs = relDir.split("/")
      if (relSegs.length <= 2 && isGitDirSegment(relSegs[relSegs.length - 1]!)) {
        observedDirs.push(`${relDir}/${dirEntries[0]!.name}`)
      }
    }

    // Files in this folder come before its subfolders, so a huge subfolder
    // can't use up the entry cap before the files next to it are listed.
    const subdirs: Array<{ absPath: string; relPath: string }> = []
    for (const dirent of dirEntries) {
      if (visitedEntries >= maxEntries) {
        stopListing(`stopped listing after ${maxEntries.toLocaleString("en-US")} entries`)
        return
      }
      if (nodeModulesDepth !== null && visitedNodeModulesEntries >= maxNodeModulesEntries) {
        stopListing(
          `stopped listing node_modules after ${maxNodeModulesEntries.toLocaleString("en-US")} entries`
        )
        return
      }
      visitedEntries++
      if (nodeModulesDepth !== null) visitedNodeModulesEntries++

      const name = dirent.name
      const relPath = relDir ? `${relDir}/${name}` : name
      const absPath = join(absDir, name)

      // Never follow symlinks (prevents escaping the target directory and cycles),
      // but record the raw target so link checks run with the detected projectRoots.
      if (dirent.isSymbolicLink()) {
        let linkTarget: string | null = null
        try {
          linkTarget = await readlink(absPath)
        } catch {
          linkTarget = null
        }
        observedLinks.push({ path: relPath, target: linkTarget })
        continue
      }

      if (dirent.isDirectory()) {
        const canonName = canonicalizePathSegment(name)
        if (nodeModulesDepth === null && canonName === "node_modules") {
          // Defer node_modules/ until the project tree is listed so large
          // installed dependency trees can never starve project files.
          pendingNodeModules.push({ absPath, relPath, depth: depth + 1 })
          continue
        }
        if (nodeModulesDepth === null && depth === 0 && (canonName === "objects" || canonName === "refs")) {
          observedDirs.push(relPath)
        }
        if (isSkippedGitPath(`${relPath}/_`)) continue
        // Preserve empty `objects`/`refs` directory markers outside `.git/` so
        // `scanFileTree` detects bare repositories even before any objects exist.
        if (nodeModulesDepth === null && (canonName === "objects" || canonName === "refs")) {
          entries.push({ path: relPath, type: "dir" })
        }
        subdirs.push({ absPath, relPath })
        continue
      }

      if (!dirent.isFile()) continue
      if (isSkippedGitPath(relPath)) continue

      try {
        const info = await lstat(absPath)
        if (!info.isFile() || info.isSymbolicLink()) continue
        fileIdentities.set(relPath, { dev: info.dev, ino: info.ino })
        absPathByRel.set(relPath, absPath)
        entries.push({ path: relPath, size: info.size, type: "file" })
      } catch {
        // Unreadable metadata: include with unknown size so scanFileTree marks fetch-failed.
        absPathByRel.set(relPath, absPath)
        entries.push({ path: relPath, type: "file" })
      }
    }
    if (truncatedInsideNodeModulesDir) {
      stopListing(
        visitedNodeModulesEntries >= maxNodeModulesEntries
          ? `stopped listing node_modules after ${maxNodeModulesEntries.toLocaleString("en-US")} entries`
          : `stopped listing after ${maxEntries.toLocaleString("en-US")} entries`
      )
    }
    for (const sub of subdirs) {
      await walk(
        sub.absPath,
        sub.relPath,
        depth + 1,
        nodeModulesDepth === null ? null : nodeModulesDepth + 1
      )
    }
  }

  await walk(resolvedRoot, "", 0, null)
  for (const nm of pendingNodeModules) {
    if (treeTruncated && (visitedEntries >= maxEntries || visitedNodeModulesEntries >= maxNodeModulesEntries)) {
      break
    }
    await walk(nm.absPath, nm.relPath, nm.depth, 0)
  }

  const openFlags =
    fsConstants.O_RDONLY |
    (typeof fsConstants.O_NOFOLLOW === "number" ? fsConstants.O_NOFOLLOW : 0) |
    (typeof fsConstants.O_NONBLOCK === "number" ? fsConstants.O_NONBLOCK : 0)

  const reader: FileTreeReader = async (entry) => {
    const absPath = absPathByRel.get(entry.path)
    if (!absPath) return { state: "failed" }
    let handle
    try {
      handle = await open(absPath, openFlags)
      const info = await handle.stat()
      if (!info.isFile() || info.size > MAX_ARCHIVE_FILE_BYTES) {
        return { state: "failed" }
      }
      const expected = fileIdentities.get(entry.path)
      if (expected && (info.dev !== expected.dev || info.ino !== expected.ino)) {
        return { state: "failed" }
      }
      const buf = await handle.readFile()
      return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
    } catch {
      return { state: "failed" }
    } finally {
      await handle?.close().catch(() => {})
    }
  }

  const regularFileSet = new Set(entries.filter((e) => e.type === "file").map((e) => e.path))
  const inTreeFileLinkPaths: string[] = []
  for (const link of observedLinks) {
    const resolved = resolveLinkTargetInTree(link.path, link.target, "symlink", true)
    if (!resolved.escapesRoot && resolved.resolvedInTree && regularFileSet.has(resolved.resolvedInTree)) {
      inTreeFileLinkPaths.push(link.path)
    }
  }

  const detected = detectProjectRoots({
    filePaths: [...regularFileSet].filter((p) => !isNodeModulesPath(p)),
    dirPaths: observedDirs.filter((p) => !isNodeModulesPath(p)),
    linkPaths: observedLinks.map((l) => l.path).filter((p) => !isNodeModulesPath(p)),
    inTreeFileLinkPaths: inTreeFileLinkPaths.filter((p) => !isNodeModulesPath(p)),
    caseInsensitive: false,
  })
  const localRootIndex = createProjectRootIndex(detected.projectRoots, {
    preserveExactPaths: true,
  })
  for (const link of observedLinks) {
    inspectLinkEntry(
      link.path,
      link.target,
      "symlink",
      "local",
      extraFindings,
      symlinks,
      localRootIndex
    )
  }

  return {
    entries,
    readFile: reader,
    readMode: "local",
    treeTruncated,
    extraFindings,
    symlinks,
    projectRoots: detected.projectRoots,
    ...(detected.note ? { projectRootNote: detected.note } : {}),
    ...(listingNote ? { listingNote } : {}),
    source: {
      kind: "local",
      label: inputPath.trim(),
      location: resolvedRoot,
    },
    ...(isAmbiguousGitHubSlug(inputPath)
      ? {
          disambiguationNote: `Note: "${inputPath.trim()}" matched a local directory; scanning locally. Pass https://github.com/${inputPath.trim()} to scan GitHub instead.`,
        }
      : {}),
  }
}

// ─── ZIP archive reader (Node zlib, no dependencies) ─────────────────────────

// Standard IEEE 802.3 CRC-32 table.
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256)
  for (let i = 0; i < 256; i++) {
    let c = i
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1
    }
    table[i] = c >>> 0
  }
  return table
})()

export function computeCrc32(bytes: Uint8Array): number {
  let crc = 0xffffffff
  for (let i = 0; i < bytes.byteLength; i++) {
    crc = CRC32_TABLE[(crc ^ bytes[i]!) & 0xff]! ^ (crc >>> 8)
  }
  return (crc ^ 0xffffffff) >>> 0
}

// Standard IBM CP437 upper half (0x80..0xFF) for validating Info-ZIP 0x7075 Unicode Path fields.
const CP437_HIGH =
  "ÇüéâäàåçêëèïîìÄÅ" +
  "ÉæÆôöòûùÿÖÜ¢£¥₧ƒ" +
  "áíóúñÑªº¿⌐¬½¼¡«»" +
  "░▒▓│┤╡╢╖╕╣║╗╝╜╛┐" +
  "└┴┬├─┼╞╟╚╔╩╦╠═╬╧" +
  "╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀" +
  "αßΓπΣσµτΦΘΩδ∞φε∩" +
  "≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u00a0"

function decodeCp437(bytes: Uint8Array): string {
  let out = ""
  for (let i = 0; i < bytes.byteLength; i++) {
    const b = bytes[i]!
    out += b < 0x80 ? String.fromCharCode(b) : CP437_HIGH[b - 0x80]!
  }
  return out
}

interface ZipUnicodePathEntry {
  nameCrc32: number
  path: string
}

/** Extract Info-ZIP Unicode Path extra field (`0x7075`) entries from a ZIP extra block. */
function parseZipUnicodePaths(extra: Buffer): ZipUnicodePathEntry[] {
  const paths: ZipUnicodePathEntry[] = []
  let pos = 0
  while (pos + 4 <= extra.length) {
    const headerId = extra.readUInt16LE(pos)
    const dataSize = extra.readUInt16LE(pos + 2)
    const dataStart = pos + 4
    const nextPos = dataStart + dataSize
    if (nextPos > extra.length) break
    if (headerId === 0x7075 && dataSize >= 5 && extra[dataStart] === 1) {
      paths.push({
        nameCrc32: extra.readUInt32LE(dataStart + 1),
        path: UTF8_DECODER.decode(extra.subarray(dataStart + 5, nextPos)),
      })
    }
    pos = nextPos
  }
  return paths
}

interface ZipCentralEntry {
  rawName: string
  path: string
  method: number
  flags: number
  crc32: number
  compressedSize: number
  uncompressedSize: number
  localHeaderOffset: number
  isSymlink: boolean
}

const EOCD_SIG = 0x06054b50
const CENTRAL_DIR_SIG = 0x02014b50
const LOCAL_HEADER_SIG = 0x04034b50
const DATA_DESCRIPTOR_SIG = 0x08074b50
const UTF8_DECODER = new TextDecoder("utf-8")

function findZipEocd(buf: Buffer): number {
  const minOffset = Math.max(0, buf.length - 65_557)
  for (let offset = buf.length - 22; offset >= minOffset; offset--) {
    if (buf.readUInt32LE(offset) === EOCD_SIG) {
      const commentLen = buf.readUInt16LE(offset + 20)
      if (offset + 22 + commentLen === buf.length) return offset
    }
  }
  return -1
}

function inflateRawBounded(
  compressed: Uint8Array,
  maxBytes: number,
  onChunkBytes: (delta: number) => void
): Promise<Uint8Array> {
  return new Promise((resolvePromise, rejectPromise) => {
    const inflater = createInflateRaw()
    const chunks: Buffer[] = []
    let total = 0
    let settled = false

    const fail = (err: Error) => {
      if (settled) return
      settled = true
      inflater.destroy()
      rejectPromise(err)
    }

    inflater.on("data", (chunk: Buffer) => {
      total += chunk.byteLength
      try {
        onChunkBytes(chunk.byteLength)
      } catch (err) {
        fail(err as Error)
        return
      }
      if (total > maxBytes) {
        fail(new Error(`Archive entry exceeds maximum decompressed size (${maxBytes} bytes)`))
        return
      }
      chunks.push(chunk)
    })

    inflater.on("error", (err) => fail(err))
    inflater.on("end", () => {
      if (settled) return
      settled = true
      const out = Buffer.concat(chunks, total)
      resolvePromise(new Uint8Array(out.buffer, out.byteOffset, out.byteLength))
    })

    inflater.end(compressed)
  })
}

async function readZipEntryBytes(
  buf: Buffer,
  item: ZipCentralEntry,
  maxEntryBytes: number,
  onDelta: (delta: number) => void
): Promise<Uint8Array | { error: "corrupt" | "unsupported-method" | "bomb" | "lfh-mismatch"; message?: string }> {
  const lfh = item.localHeaderOffset
  if (lfh + 30 > buf.length || buf.readUInt32LE(lfh) !== LOCAL_HEADER_SIG) {
    return { error: "corrupt" }
  }
  const localFlags = buf.readUInt16LE(lfh + 6)
  const localMethod = buf.readUInt16LE(lfh + 8)
  const localCrc = buf.readUInt32LE(lfh + 14)
  const localCompSize = buf.readUInt32LE(lfh + 18)
  const localUncompSize = buf.readUInt32LE(lfh + 22)
  const localNameLen = buf.readUInt16LE(lfh + 26)
  const localExtraLen = buf.readUInt16LE(lfh + 28)
  const localNameStart = lfh + 30
  if (localNameStart + localNameLen + localExtraLen > buf.length) {
    return { error: "corrupt" }
  }
  const localNameBytes = buf.subarray(localNameStart, localNameStart + localNameLen)
  const localName =
    (localFlags & 0x0800) !== 0 ? UTF8_DECODER.decode(localNameBytes) : localNameBytes.toString("latin1")
  if (localName !== item.rawName) {
    return { error: "lfh-mismatch", message: `Local header name "${localName}" != central directory "${item.rawName}"` }
  }
  if (localMethod !== item.method) {
    return {
      error: "lfh-mismatch",
      message: `ZIP local header compression method (${localMethod}) disagrees with central directory (${item.method}) for "${item.rawName}".`,
    }
  }
  if ((localFlags & 0x0009) !== (item.flags & 0x0009)) {
    return {
      error: "lfh-mismatch",
      message: `ZIP local header flags disagree with central directory for "${item.rawName}".`,
    }
  }
  if ((item.flags & 0x0008) === 0) {
    if (
      localCrc !== item.crc32 ||
      localCompSize !== item.compressedSize ||
      localUncompSize !== item.uncompressedSize
    ) {
      return {
        error: "lfh-mismatch",
        message: `ZIP local header size/CRC disagrees with central directory for "${item.rawName}".`,
      }
    }
  }

  const dataStart = localNameStart + localNameLen + localExtraLen
  const dataEnd = dataStart + item.compressedSize
  if (dataEnd > buf.length) {
    return { error: "corrupt" }
  }
  const slice = buf.subarray(dataStart, dataEnd)

  let out: Uint8Array
  if (item.method === 0) {
    if (slice.byteLength > maxEntryBytes) {
      return { error: "bomb", message: `Stored entry exceeds maximum size (${maxEntryBytes} bytes)` }
    }
    try {
      onDelta(slice.byteLength)
    } catch (err) {
      return { error: "bomb", message: (err as Error).message }
    }
    out = new Uint8Array(slice.buffer, slice.byteOffset, slice.byteLength)
  } else if (item.method === 8) {
    // Bound by both maxEntryBytes and the central directory's declared
    // uncompressed size so forged headers cannot expand past the cap.
    const entryCap = Math.min(maxEntryBytes, item.uncompressedSize)
    try {
      out = await inflateRawBounded(slice, entryCap, onDelta)
    } catch (err) {
      const msg = (err as Error).message
      if (msg.includes("exceeds maximum decompressed size")) {
        return { error: "bomb", message: msg }
      }
      return { error: "corrupt" }
    }
  } else {
    return { error: "unsupported-method" }
  }

  if (out.byteLength !== item.uncompressedSize || computeCrc32(out) !== item.crc32) {
    return {
      error: "lfh-mismatch",
      message: `ZIP entry "${item.rawName}" failed CRC32 or uncompressed-size integrity check (possible stored/deflate polyglot).`,
    }
  }
  return out
}

export async function readZipArchive(inputPath: string): Promise<LocalTargetTree> {
  const expanded = expandHomePath(inputPath)
  const resolvedPath = resolve(expanded)
  const fileStat = await stat(resolvedPath)
  if (!fileStat.isFile()) {
    throw new Error(`Not a file: "${inputPath}"`)
  }
  if (fileStat.size > MAX_ARCHIVE_COMPRESSED_BYTES) {
    throw new Error(
      `Archive exceeds maximum compressed size (${Math.round(MAX_ARCHIVE_COMPRESSED_BYTES / (1024 * 1024))} MB)`
    )
  }

  const buf = await readFile(resolvedPath)
  if (buf.length < 22) {
    throw new Error(`Invalid ZIP archive: "${inputPath}"`)
  }
  const eocdOffset = findZipEocd(buf)
  if (eocdOffset === -1) {
    throw new Error(`Invalid ZIP archive (missing End of Central Directory): "${inputPath}"`)
  }

  const totalEntries = buf.readUInt16LE(eocdOffset + 10)
  const cdSize = buf.readUInt32LE(eocdOffset + 12)
  const cdOffset = buf.readUInt32LE(eocdOffset + 16)

  const extraFindings: GitHubFinding[] = []
  const symlinks = new Map<string, string | null>()
  const source: ScanSource = {
    kind: "archive",
    label: basename(inputPath.trim()) || inputPath.trim(),
    location: resolvedPath,
  }

  if (totalEntries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    pushArchiveFinding(
      extraFindings,
      "ARCHIVE_UNSUPPORTED_FORMAT",
      "ZIP archive uses ZIP64 extensions that exceed supported static inspection bounds; treat as untrusted until inspected manually."
    )
    return {
      entries: [],
      readFile: () => ({ state: "failed" }),
      readMode: "archive",
      treeTruncated: true,
      extraFindings,
      symlinks,
      projectRoots: [],
      source,
    }
  }
  if (totalEntries > MAX_ARCHIVE_ENTRIES) {
    pushArchiveFinding(
      extraFindings,
      "ARCHIVE_DECOMPRESSION_BOMB",
      `ZIP archive declares ${totalEntries} entries (above the ${MAX_ARCHIVE_ENTRIES} safety cap).`
    )
    return {
      entries: [],
      readFile: () => ({ state: "failed" }),
      readMode: "archive",
      treeTruncated: true,
      extraFindings,
      symlinks,
      projectRoots: [],
      source,
    }
  }
  if (cdOffset + cdSize > buf.length) {
    throw new Error(`Corrupt ZIP central directory: "${inputPath}"`)
  }

  const parsedEntries: ZipCentralEntry[] = []
  const bareDirCandidates: string[] = []
  const gitDirCandidates: string[] = []
  const allCdOffsets = new Set<number>()
  let cursor = cdOffset
  const cdEnd = cdOffset + cdSize
  let seenCount = 0
  let totalDeclaredUncompressed = 0
  let bombTriggered = false

  while (cursor < cdEnd) {
    if (cursor + 46 > cdEnd || buf.readUInt32LE(cursor) !== CENTRAL_DIR_SIG) {
      throw new Error(`Corrupt ZIP central directory header: "${inputPath}"`)
    }
    seenCount++
    if (seenCount > MAX_ARCHIVE_ENTRIES) {
      pushArchiveFinding(
        extraFindings,
        "ARCHIVE_DECOMPRESSION_BOMB",
        `ZIP central directory exceeds maximum entry count (${MAX_ARCHIVE_ENTRIES}).`
      )
      bombTriggered = true
      break
    }

    const versionMadeBy = buf.readUInt16LE(cursor + 4)
    const flags = buf.readUInt16LE(cursor + 8)
    const method = buf.readUInt16LE(cursor + 10)
    const crc32 = buf.readUInt32LE(cursor + 16)
    const compressedSize = buf.readUInt32LE(cursor + 20)
    const uncompressedSize = buf.readUInt32LE(cursor + 24)
    const nameLen = buf.readUInt16LE(cursor + 28)
    const extraLen = buf.readUInt16LE(cursor + 30)
    const commentLen = buf.readUInt16LE(cursor + 32)
    const externalAttr = buf.readUInt32LE(cursor + 38)
    const localHeaderOffset = buf.readUInt32LE(cursor + 42)

    const nameStart = cursor + 46
    const extraStart = nameStart + nameLen
    const nextCursor = extraStart + extraLen + commentLen
    if (nextCursor > cdEnd) {
      throw new Error(`Truncated ZIP central directory entry: "${inputPath}"`)
    }

    const nameBytes = buf.subarray(nameStart, extraStart)
    const cdExtraBytes = buf.subarray(extraStart, extraStart + extraLen)
    const rawName = (flags & 0x0800) !== 0 ? UTF8_DECODER.decode(nameBytes) : nameBytes.toString("latin1")
    cursor = nextCursor
    allCdOffsets.add(localHeaderOffset)

    if (compressedSize === 0xffffffff || uncompressedSize === 0xffffffff || localHeaderOffset === 0xffffffff) {
      pushArchiveFinding(
        extraFindings,
        "ARCHIVE_UNSUPPORTED_FORMAT",
        `ZIP entry "${rawName}" uses ZIP64 64-bit offsets/sizes beyond static inspection bounds.`
      )
      continue
    }

    // Check Info-ZIP Unicode Path extra field (0x7075) in the central directory
    // before any skip decision so a path conflict under `node_modules` still fails
    // closed. Genuine CP437 / UTF-8 encodings with matching NameCRC32 are allowed.
    const cdNameCrc = computeCrc32(nameBytes)
    const utf8RawName = UTF8_DECODER.decode(nameBytes)
    const cp437RawName = decodeCp437(nameBytes)
    for (const uEntry of parseZipUnicodePaths(cdExtraBytes)) {
      const uPath = uEntry.path
      const isLegitEncoding =
        uPath === rawName ||
        uPath === utf8RawName ||
        (uEntry.nameCrc32 === cdNameCrc && uPath === cp437RawName)
      if (!isLegitEncoding) {
        pushArchiveFinding(
          extraFindings,
          "ARCHIVE_HEADER_MISMATCH",
          `ZIP entry has conflicting Unicode Path extra field (0x7075: "${uPath}") vs header filename ("${rawName}"), which causes different extractors to write different paths.`,
          uPath
        )
      }
      try {
        sanitizeArchivePath(uPath)
      } catch (err) {
        pushArchiveFinding(extraFindings, "ARCHIVE_PATH_TRAVERSAL", (err as Error).message, uPath)
      }
    }

    if (method === 0 && compressedSize !== uncompressedSize) {
      pushArchiveFinding(
        extraFindings,
        "ARCHIVE_HEADER_MISMATCH",
        `ZIP stored entry "${rawName}" declares mismatched compressed (${compressedSize}) and uncompressed (${uncompressedSize}) sizes.`,
        rawName
      )
    }

    // Check that the local file header agrees with the central directory on name,
    // compression method, flags, sizes/CRC (when bit 3 is clear), and 0x7075 before
    // any skip decision.
    if (localHeaderOffset + 30 <= buf.length && buf.readUInt32LE(localHeaderOffset) === LOCAL_HEADER_SIG) {
      const lfhFlags = buf.readUInt16LE(localHeaderOffset + 6)
      const lfhMethod = buf.readUInt16LE(localHeaderOffset + 8)
      const lfhCrc = buf.readUInt32LE(localHeaderOffset + 14)
      const lfhCompSize = buf.readUInt32LE(localHeaderOffset + 18)
      const lfhUncompSize = buf.readUInt32LE(localHeaderOffset + 22)
      const lfhNameLen = buf.readUInt16LE(localHeaderOffset + 26)
      const lfhExtraLen = buf.readUInt16LE(localHeaderOffset + 28)
      const lfhNameStart = localHeaderOffset + 30
      const lfhExtraStart = lfhNameStart + lfhNameLen
      if (lfhExtraStart + lfhExtraLen <= buf.length) {
        const lfhNameBytes = buf.subarray(lfhNameStart, lfhExtraStart)
        const lfhName =
          (lfhFlags & 0x0800) !== 0 ? UTF8_DECODER.decode(lfhNameBytes) : lfhNameBytes.toString("latin1")
        const lfhNameCrc = computeCrc32(lfhNameBytes)
        const utf8LfhName = UTF8_DECODER.decode(lfhNameBytes)
        const cp437LfhName = decodeCp437(lfhNameBytes)
        if (lfhName !== rawName) {
          pushArchiveFinding(
            extraFindings,
            "ARCHIVE_HEADER_MISMATCH",
            `ZIP entry has mismatched local header ("${lfhName}") and central directory ("${rawName}") filenames, which causes different extractors to write different files.`,
            rawName
          )
        }
        if (lfhMethod !== method) {
          pushArchiveFinding(
            extraFindings,
            "ARCHIVE_HEADER_MISMATCH",
            `ZIP entry "${rawName}" has mismatched compression method between local header (${lfhMethod}) and central directory (${method}).`,
            rawName
          )
        }
        if ((lfhFlags & 0x0009) !== (flags & 0x0009)) {
          pushArchiveFinding(
            extraFindings,
            "ARCHIVE_HEADER_MISMATCH",
            `ZIP entry "${rawName}" has mismatched flags between local header and central directory.`,
            rawName
          )
        }
        if ((flags & 0x0008) === 0) {
          if (lfhCrc !== crc32 || lfhCompSize !== compressedSize || lfhUncompSize !== uncompressedSize) {
            pushArchiveFinding(
              extraFindings,
              "ARCHIVE_HEADER_MISMATCH",
              `ZIP entry "${rawName}" has mismatched size or CRC32 between local header and central directory.`,
              rawName
            )
          }
        }
        for (const uEntry of parseZipUnicodePaths(buf.subarray(lfhExtraStart, lfhExtraStart + lfhExtraLen))) {
          const uPath = uEntry.path
          const isLegitEncoding =
            uPath === rawName ||
            uPath === utf8RawName ||
            uPath === utf8LfhName ||
            (uEntry.nameCrc32 === lfhNameCrc && uPath === cp437LfhName)
          if (!isLegitEncoding) {
            pushArchiveFinding(
              extraFindings,
              "ARCHIVE_HEADER_MISMATCH",
              `ZIP local header has conflicting Unicode Path extra field (0x7075: "${uPath}") vs filename ("${rawName}").`,
              uPath
            )
          }
        }
      } else {
        pushArchiveFinding(
          extraFindings,
          "ARCHIVE_HEADER_MISMATCH",
          `ZIP entry "${rawName}" has a truncated local file header.`,
          rawName
        )
      }
    } else {
      pushArchiveFinding(
        extraFindings,
        "ARCHIVE_HEADER_MISMATCH",
        `ZIP entry "${rawName}" points to an invalid or missing local file header offset.`,
        rawName
      )
    }

    // Always validate path traversal even on directories/symlinks so crafted
    // zip-slip archives fail closed as HIGH risk rather than being skipped.
    let cleanPath: string | null
    try {
      cleanPath = sanitizeArchivePath(rawName)
    } catch (err) {
      pushArchiveFinding(
        extraFindings,
        "ARCHIVE_PATH_TRAVERSAL",
        (err as Error).message,
        rawName
      )
      continue
    }
    if (!cleanPath) continue

    // Treat only a trailing slash as a directory (matching `unzip` and Python
    // `zipfile`). Don't trust DOS directory bit `0x10` on non-slash entries.
    const isDir = rawName.endsWith("/") || rawName.endsWith("\\")
    if (isDir) {
      const canonSegs = cleanPath.split("/").map(canonicalizePathSegment)
      const leaf = canonSegs[canonSegs.length - 1] ?? ""
      if (leaf === "objects" || leaf === "refs") bareDirCandidates.push(cleanPath)
      // Record non-empty `.git` subdirectories (such as `.git/hooks/` or
      // `proj/.git/objects/`), not standalone empty `.git/` entries.
      if (canonSegs.length >= 2 && canonSegs.slice(0, -1).some(isGitDirSegment)) {
        gitDirCandidates.push(cleanPath)
      }
      continue
    }

    const unixMode = (externalAttr >>> 16) & 0o170000
    const isSymlink = (versionMadeBy >> 8) === 3 && unixMode === 0o120000

    if ((flags & 0x0001) !== 0) {
      pushArchiveFinding(
        extraFindings,
        "ARCHIVE_ENCRYPTED_ENTRIES",
        `ZIP archive contains password-protected/encrypted entry "${cleanPath}" whose contents cannot be statically inspected.`,
        cleanPath
      )
      continue
    }

    totalDeclaredUncompressed += uncompressedSize
    if (totalDeclaredUncompressed > MAX_ARCHIVE_DECOMPRESSED_BYTES) {
      pushArchiveFinding(
        extraFindings,
        "ARCHIVE_DECOMPRESSION_BOMB",
        `ZIP archive exceeds maximum decompressed size (${Math.round(MAX_ARCHIVE_DECOMPRESSED_BYTES / (1024 * 1024))} MB).`
      )
      bombTriggered = true
      break
    }

    parsedEntries.push({
      rawName,
      path: cleanPath,
      method,
      flags,
      crc32,
      compressedSize,
      uncompressedSize,
      localHeaderOffset,
      isSymlink,
    })
  }

  // Check for unreferenced local file headers (hidden payloads that streaming
  // extractors read even though the central directory omits them).
  if (!bombTriggered && buf.length >= 4 && buf.readUInt32LE(0) === LOCAL_HEADER_SIG && !allCdOffsets.has(0)) {
    pushArchiveFinding(
      extraFindings,
      "ARCHIVE_HEADER_MISMATCH",
      "ZIP archive starts with an unreferenced local file header omitted from the central directory."
    )
  }
  if (!bombTriggered && parsedEntries.length > 0) {
    const sortedByOffset = [...parsedEntries].sort((a, b) => a.localHeaderOffset - b.localHeaderOffset)
    for (let i = 0; i < sortedByOffset.length; i++) {
      const cur = sortedByOffset[i]!
      const lfh = cur.localHeaderOffset
      if (lfh + 30 > buf.length || buf.readUInt32LE(lfh) !== LOCAL_HEADER_SIG) continue
      const lfhNameLen = buf.readUInt16LE(lfh + 26)
      const lfhExtraLen = buf.readUInt16LE(lfh + 28)
      let after = lfh + 30 + lfhNameLen + lfhExtraLen + cur.compressedSize
      if ((cur.flags & 0x0008) !== 0 && after + 12 <= buf.length) {
        after += buf.readUInt32LE(after) === DATA_DESCRIPTOR_SIG ? 16 : 12
      }
      const nextBoundary = i + 1 < sortedByOffset.length ? sortedByOffset[i + 1]!.localHeaderOffset : cdOffset
      if (after + 4 <= nextBoundary && buf.readUInt32LE(after) === LOCAL_HEADER_SIG && !allCdOffsets.has(after)) {
        pushArchiveFinding(
          extraFindings,
          "ARCHIVE_HEADER_MISMATCH",
          "ZIP archive contains an unreferenced local file header between central directory entries."
        )
        break
      }
    }
  }

  if (bombTriggered) {
    return {
      entries: [],
      readFile: () => ({ state: "failed" }),
      readMode: "archive",
      treeTruncated: true,
      extraFindings,
      symlinks,
      projectRoots: [],
      source,
    }
  }

  let totalDecompressedBytes = 0
  let bombAborted = false
  const countDecompressed = (delta: number): void => {
    totalDecompressedBytes += delta
    if (totalDecompressedBytes > MAX_ARCHIVE_DECOMPRESSED_BYTES) {
      throw new Error(
        `Archive exceeds maximum decompressed size (${Math.round(MAX_ARCHIVE_DECOMPRESSED_BYTES / (1024 * 1024))} MB)`
      )
    }
  }

  // Real macOS metadata doesn't decide the wrapper folder. `tar` on macOS
  // writes an AppleDouble `._<folder>` next to the folder itself, which would
  // otherwise count as a second top-level entry. Each entry is checked once,
  // by its bytes, and remembered as an entry, not a path: another entry with
  // the same name still counts.
  const genuineMetadata = new Set<ZipCentralEntry>()
  for (const item of parsedEntries) {
    if (bombAborted) break
    if (item.isSymlink || !isMacOsMetadataName(item.path) || item.uncompressedSize > 64 * 1024) continue
    const probe = await readZipEntryBytes(buf, item, 64 * 1024, countDecompressed)
    if (probe instanceof Uint8Array) {
      if (isGenuineMacOsMetadata(item.path, probe)) genuineMetadata.add(item)
    } else if (probe.error === "bomb") {
      bombAborted = true
      pushArchiveFinding(
        extraFindings,
        "ARCHIVE_DECOMPRESSION_BOMB",
        probe.message ?? `ZIP entry "${item.path}" exceeded declared or maximum decompressed size (possible decompression bomb).`,
        item.path
      )
    } else if (probe.error === "lfh-mismatch") {
      pushArchiveFinding(
        extraFindings,
        "ARCHIVE_HEADER_MISMATCH",
        probe.message ?? `ZIP local file header mismatch on "${item.path}".`,
        item.path
      )
    }
  }
  const wrapper = commonWrapperPrefix([
    ...parsedEntries.filter((e) => !genuineMetadata.has(e)).map((e) => e.path),
    ...bareDirCandidates.filter((p) => !isMacOsMetadataDir(p)),
    ...gitDirCandidates.filter((p) => !isMacOsMetadataDir(p)),
  ])
  const stripWrapper = (p: string): string =>
    wrapper && p.startsWith(wrapper) ? p.slice(wrapper.length) : p

  const detectFilePaths: string[] = []
  const detectLinkPaths: string[] = []
  for (const item of parsedEntries) {
    if (genuineMetadata.has(item)) continue
    const relPath = stripWrapper(item.path)
    if (!relPath || isNodeModulesPath(relPath)) continue
    if (item.isSymlink) detectLinkPaths.push(relPath)
    else detectFilePaths.push(relPath)
  }
  const detectDirPaths: string[] = []
  for (const dirPath of [...bareDirCandidates, ...gitDirCandidates]) {
    const relDir = stripWrapper(dirPath)
    if (relDir && !isNodeModulesPath(relDir)) detectDirPaths.push(relDir)
  }
  const detected = detectProjectRoots({
    filePaths: detectFilePaths,
    dirPaths: detectDirPaths,
    linkPaths: detectLinkPaths,
    caseInsensitive: true,
  })
  const projectRoots = detected.projectRoots
  const archiveRootIndex = createProjectRootIndex(projectRoots, { caseInsensitiveRoots: true })

  const byPath = new Map<string, ZipCentralEntry>()
  const relByCanonical = new Map<string, string>()
  const orderedPaths: string[] = []

  for (const item of parsedEntries) {
    const relPath = stripWrapper(item.path)
    if (!relPath) continue

    // Never silently drop symlinks: read their short target path, record it in
    // `symlinks` for in-tree resolution, and flag dangerous links.
    if (item.isSymlink) {
      let target: string | null = null
      if (item.uncompressedSize <= 4096) {
        const res = await readZipEntryBytes(buf, item, 4096, () => {})
        if (res instanceof Uint8Array) target = UTF8_DECODER.decode(res)
      }
      inspectLinkEntry(
        relPath,
        target,
        "symlink",
        "archive",
        extraFindings,
        symlinks,
        archiveRootIndex
      )
      continue
    }

    // Only ignore macOS metadata (`._*`, `__MACOSX/**`, `.DS_Store`) whose bytes
    // carried genuine AppleDouble (`0x00051607`) or `.DS_Store` (`Bud1`) magic
    // when it was checked above.
    if (genuineMetadata.has(item)) continue

    if (isSkippedGitPath(relPath)) continue

    // Detect duplicate or colliding paths (case-folded and Win32 trailing
    // dots/spaces). Fail closed and keep the last entry's bytes to match `unzip -o`.
    const canon = canonicalizeRelPath(relPath)
    const prevRel = relByCanonical.get(canon)
    if (prevRel !== undefined) {
      const exactOrSensitive =
        prevRel === relPath ||
        touchesSensitiveGitOrConfigPath(relPath, true, archiveRootIndex) ||
        /\.(?:[cm]?js|ts|[jt]sx|py|sh|rb|pl|ps1|bat|cmd|json)$/i.test(relPath)
      pushArchiveFinding(
        extraFindings,
        "ARCHIVE_DUPLICATE_ENTRY",
        `ZIP archive contains duplicate or colliding file paths ("${prevRel}" and "${relPath}"); extractors overwrite earlier entries with later ones.`,
        relPath,
        exactOrSensitive ? "critical" : "high",
        exactOrSensitive ? "high" : "medium"
      )
      byPath.delete(prevRel)
      const oldIdx = orderedPaths.indexOf(prevRel)
      if (oldIdx !== -1) orderedPaths.splice(oldIdx, 1)
    }

    if (item.method !== 0 && item.method !== 8) {
      const onExecuted = touchesSensitiveGitOrConfigPath(relPath, true, archiveRootIndex)
      pushArchiveFinding(
        extraFindings,
        "ARCHIVE_UNSUPPORTED_COMPRESSION",
        `ZIP entry "${relPath}" uses unsupported compression method ${item.method} and cannot be statically inspected.`,
        relPath,
        onExecuted ? "critical" : "high",
        onExecuted ? "high" : "medium"
      )
    }

    relByCanonical.set(canon, relPath)
    byPath.set(relPath, item)
    orderedPaths.push(relPath)
  }

  const entries: FileTreeEntry[] = orderedPaths.map((relPath) => ({
    path: relPath,
    size: byPath.get(relPath)!.uncompressedSize,
    type: "file",
  }))
  for (const dirPath of bareDirCandidates) {
    const relDir = wrapper && dirPath.startsWith(wrapper) ? dirPath.slice(wrapper.length) : dirPath
    if (relDir && !isNodeModulesPath(relDir) && !isSkippedGitPath(`${relDir}/_`)) {
      entries.push({ path: relDir, type: "dir" })
    }
  }

  const reader: FileTreeReader = async (entry) => {
    if (bombAborted) return { state: "failed" }
    const item = byPath.get(entry.path)
    if (!item) return { state: "failed" }
    if (item.uncompressedSize > MAX_ARCHIVE_FILE_BYTES) {
      return { state: "failed" }
    }
    const res = await readZipEntryBytes(buf, item, MAX_ARCHIVE_FILE_BYTES, countDecompressed)
    if (res instanceof Uint8Array) return res
    if (res.error === "bomb") {
      bombAborted = true
      pushArchiveFinding(
        extraFindings,
        "ARCHIVE_DECOMPRESSION_BOMB",
        res.message ?? `ZIP entry "${entry.path}" exceeded declared or maximum decompressed size (possible decompression bomb).`,
        entry.path
      )
    } else if (res.error === "lfh-mismatch") {
      pushArchiveFinding(
        extraFindings,
        "ARCHIVE_HEADER_MISMATCH",
        res.message ?? `ZIP local file header mismatch on "${entry.path}".`,
        entry.path
      )
    }
    return { state: "failed" }
  }

  return {
    entries,
    readFile: reader,
    readMode: "archive",
    treeTruncated: false,
    extraFindings,
    symlinks,
    projectRoots,
    ...(detected.note ? { projectRootNote: detected.note } : {}),
    source,
  }
}

// ─── Streaming .tar.gz / .tgz reader (Node zlib, no dependencies) ────────────

const TAR_BLOCK = 512
const MAX_TAR_LONG_NAME_BYTES = 64 * 1024

class ByteQueue {
  private chunks: Uint8Array[] = []
  private length = 0

  push(chunk: Uint8Array): void {
    if (chunk.byteLength === 0) return
    this.chunks.push(chunk)
    this.length += chunk.byteLength
  }

  take(count: number): Uint8Array | null {
    if (this.length < count) return null
    const out = new Uint8Array(count)
    let filled = 0
    while (filled < count) {
      const head = this.chunks[0]!
      const want = Math.min(head.byteLength, count - filled)
      out.set(head.subarray(0, want), filled)
      if (want === head.byteLength) this.chunks.shift()
      else this.chunks[0] = head.subarray(want)
      filled += want
    }
    this.length -= count
    return out
  }

  takeSome(count: number): Uint8Array {
    return this.take(Math.min(count, this.length)) ?? new Uint8Array(0)
  }

  drop(count: number): number {
    const dropped = Math.min(count, this.length)
    let left = dropped
    while (left > 0) {
      const head = this.chunks[0]!
      if (head.byteLength <= left) {
        this.chunks.shift()
        left -= head.byteLength
      } else {
        this.chunks[0] = head.subarray(left)
        left = 0
      }
    }
    this.length -= dropped
    return dropped
  }
}

function tarReadString(block: Uint8Array, start: number, length: number): string {
  const field = block.subarray(start, start + length)
  let end = 0
  while (end < field.length && field[end] !== 0) end++
  return UTF8_DECODER.decode(field.subarray(0, end)).replace(/\0+$/, "")
}

function tarReadOctal(block: Uint8Array, start: number, length: number): number {
  if ((block[start]! & 0x80) !== 0) {
    // Parse GNU/POSIX base-256 big-endian integer within safe JS bounds.
    let val = 0
    for (let i = 1; i < length; i++) {
      val = val * 256 + block[start + i]!
      if (val > MAX_ARCHIVE_DECOMPRESSED_BYTES) {
        return MAX_ARCHIVE_DECOMPRESSED_BYTES + 1
      }
    }
    return val
  }
  const text = tarReadString(block, start, length).trim()
  if (text === "") return 0
  const value = Number.parseInt(text, 8)
  return Number.isFinite(value) && value >= 0 ? value : 0
}

/**
 * Verify a 512-byte TAR header block checksum (bytes 148..155).
 * Accepts both unsigned and historical signed byte sums per POSIX/GNU/BSD tar.
 */
function verifyTarChecksum(block: Uint8Array): boolean {
  const raw = tarReadString(block, 148, 8).trim()
  if (!/^[0-7]+$/.test(raw)) return false
  const stored = Number.parseInt(raw, 8)
  if (!Number.isFinite(stored)) return false
  let unsignedSum = 0
  let signedSum = 0
  for (let i = 0; i < TAR_BLOCK; i++) {
    const b = i >= 148 && i < 156 ? 0x20 : block[i]!
    unsignedSum += b
    signedSum += b >= 128 ? b - 256 : b
  }
  return stored === unsignedSum || stored === signedSum
}

/**
 * Check for POSIX ustar magic (`"ustar\0"` with `"00"` or `"\0\0"` version).
 * Old-GNU `"ustar  \0"` headers don't use bytes 345..499 as a POSIX path prefix.
 */
function hasPosixUstarMagic(block: Uint8Array): boolean {
  return (
    block[257] === 0x75 && // 'u'
    block[258] === 0x73 && // 's'
    block[259] === 0x74 && // 't'
    block[260] === 0x61 && // 'a'
    block[261] === 0x72 && // 'r'
    block[262] === 0x00 && // '\0' (old-GNU has 0x20 space here)
    ((block[263] === 0x30 && block[264] === 0x30) || (block[263] === 0x00 && block[264] === 0x00))
  )
}

interface PaxAttributes {
  path?: string
  linkpath?: string
  size?: number
  conflict?: string
}

/**
 * Parse POSIX PAX extended header records (`<len> <key>=<value>\n`).
 * As in POSIX/GNU tar, the last record for a key wins; conflicting duplicate
 * `path` or `size` values inside a single header are also recorded.
 */
function parsePaxRecords(body: Uint8Array): PaxAttributes {
  const attrs: PaxAttributes = {}
  let offset = 0
  while (offset < body.byteLength) {
    let space = offset
    while (space < body.byteLength && body[space] !== 0x20 && space - offset < 16) space++
    if (space >= body.byteLength || body[space] !== 0x20) break
    const lenText = UTF8_DECODER.decode(body.subarray(offset, space))
    const recLen = Number.parseInt(lenText, 10)
    if (!Number.isFinite(recLen) || recLen <= space - offset + 1 || offset + recLen > body.byteLength) {
      break
    }
    const recordBytes = body.subarray(space + 1, offset + recLen)
    const trimmedLen =
      recordBytes.byteLength > 0 && recordBytes[recordBytes.byteLength - 1] === 0x0a
        ? recordBytes.byteLength - 1
        : recordBytes.byteLength
    const record = UTF8_DECODER.decode(recordBytes.subarray(0, trimmedLen))
    const eq = record.indexOf("=")
    if (eq !== -1) {
      const key = record.slice(0, eq)
      const val = record.slice(eq + 1)
      if (key === "path") {
        if (attrs.path !== undefined && attrs.path !== val) {
          attrs.conflict = `Conflicting PAX path records ("${attrs.path}" vs "${val}")`
        }
        attrs.path = val
      } else if (key === "linkpath") {
        attrs.linkpath = val
      } else if (key === "size") {
        const parsed = Number.parseInt(val, 10)
        if (Number.isFinite(parsed) && parsed >= 0) {
          if (attrs.size !== undefined && attrs.size !== parsed) {
            attrs.conflict = `Conflicting PAX size records (${attrs.size} vs ${parsed})`
          }
          attrs.size = parsed
        }
      }
    }
    offset += recLen
  }
  return attrs
}

interface ParsedTarEntry {
  path: string
  size: number
  isMacMetaCandidate: boolean
}

interface ParsedTarLink {
  path: string
  target: string
  kind: "symlink" | "hardlink"
}

interface ParsedTarPass {
  rawEntries: ParsedTarEntry[]
  rawLinks: ParsedTarLink[]
  rawDirs: string[]
  rawGitDirs: string[]
  cachedBodies: Map<string, Uint8Array>
  overBudget: Set<string>
  cacheComplete: boolean
  extraFindings: GitHubFinding[]
  bombTriggered: boolean
}

function streamTarGzPass(
  resolvedPath: string,
  wantedRawPaths: ReadonlySet<string> | null,
  collectMetadata: boolean
): Promise<ParsedTarPass> {
  return new Promise((resolvePromise, rejectPromise) => {
    const rawEntries: ParsedTarEntry[] = []
    const rawLinks: ParsedTarLink[] = []
    const rawDirs: string[] = []
    const rawGitDirs: string[] = []
    const cachedBodies = new Map<string, Uint8Array>()
    const extraFindings: GitHubFinding[] = []
    const overBudget = new Set<string>()
    let cacheComplete = true
    let bombTriggered = false
    let retainedBytes = 0
    let compressedBytes = 0
    let decompressedBytes = 0
    let entryCount = 0
    let zeroBlocks = 0

    const queue = new ByteQueue()
    let pendingGnuName: string | null = null
    let pendingGnuLinkName: string | null = null
    let pendingPax: PaxAttributes | null = null
    let globalPax: PaxAttributes = {}
    let finished = false
    let settled = false

    interface ActiveTarEntry {
      keep: { path: string | null; bytes: Uint8Array; filled: number; replacesPrevSize?: number } | null
      remaining: number
      padding: number
      metaKind: "gnu-name" | "gnu-link" | "pax-local" | "pax-global" | null
    }
    let active: ActiveTarEntry | null = null

    const fileStream = createReadStream(resolvedPath)
    const gunzip = createGunzip()

    const fail = (err: Error) => {
      if (settled) return
      settled = true
      fileStream.destroy()
      gunzip.destroy()
      rejectPromise(err)
    }

    const done = () => {
      if (settled) return
      settled = true
      fileStream.destroy()
      gunzip.destroy()
      resolvePromise({ rawEntries, rawLinks, rawDirs, rawGitDirs, cachedBodies, overBudget, cacheComplete, extraFindings, bombTriggered })
    }

    const abortUnsafe = (pattern: string, msg: string) => {
      bombTriggered = true
      pushArchiveFinding(extraFindings, pattern, msg)
      finished = true
      done()
    }

    const abortBomb = (msg: string) => abortUnsafe("ARCHIVE_DECOMPRESSION_BOMB", msg)

    const drain = () => {
      while (!finished) {
        if (active) {
          if (active.remaining > 0) {
            if (active.keep) {
              const piece = queue.takeSome(active.remaining)
              if (piece.byteLength === 0) break
              active.keep.bytes.set(piece, active.keep.filled)
              active.keep.filled += piece.byteLength
              active.remaining -= piece.byteLength
            } else {
              const dropped = queue.drop(active.remaining)
              if (dropped === 0) break
              active.remaining -= dropped
            }
            if (active.remaining > 0) break
          }
          if (active.padding > 0) {
            const dropped = queue.drop(active.padding)
            active.padding -= dropped
            if (active.padding > 0) break
          }
          if (active.keep) {
            const body = active.keep.bytes
            if (active.metaKind === "gnu-name") {
              pendingGnuName = tarReadString(body, 0, body.byteLength)
            } else if (active.metaKind === "gnu-link") {
              pendingGnuLinkName = tarReadString(body, 0, body.byteLength)
            } else if (active.metaKind === "pax-local") {
              const parsed = parsePaxRecords(body)
              if (parsed.conflict && collectMetadata) {
                pushArchiveFinding(extraFindings, "ARCHIVE_UNSUPPORTED_TAR_ENTRY", parsed.conflict)
              }
              pendingPax = { ...(pendingPax ?? {}), ...parsed }
            } else if (active.metaKind === "pax-global") {
              const parsed = parsePaxRecords(body)
              if (parsed.conflict && collectMetadata) {
                pushArchiveFinding(extraFindings, "ARCHIVE_UNSUPPORTED_TAR_ENTRY", parsed.conflict)
              }
              globalPax = { ...globalPax, ...parsed }
            } else if (active.keep.path !== null) {
              // Overwrite with the last entry so cached bytes match `tar` extraction.
              const prev = cachedBodies.get(active.keep.path)
              if (prev) retainedBytes = Math.max(0, retainedBytes - prev.byteLength)
              cachedBodies.set(active.keep.path, body)
            }
          }
          active = null
          continue
        }

        const header = queue.take(TAR_BLOCK)
        if (!header) break
        if (header.every((byte) => byte === 0)) {
          zeroBlocks++
          if (zeroBlocks >= 2) {
            finished = true
            break
          }
          continue
        }
        if (zeroBlocks > 0) {
          if (collectMetadata) {
            pushArchiveFinding(
              extraFindings,
              "ARCHIVE_CORRUPT_TAR_HEADER",
              "TAR archive contains entries after an all-zero end-of-archive marker block."
            )
          }
          zeroBlocks = 0
        }

        // Verify the 512-byte TAR header checksum so bogus headers cannot hide
        // later entries that resynchronizing extractors (like bsdtar) unpack.
        if (!verifyTarChecksum(header)) {
          abortUnsafe(
            "ARCHIVE_CORRUPT_TAR_HEADER",
            "TAR archive contains a header block with an invalid checksum; some extractors resynchronize and unpack hidden entries."
          )
          return
        }

        const typeFlag = String.fromCharCode(header[156]!)
        const headerSize = tarReadOctal(header, 124, 12)

        // Extended headers (`L`, `K`, `x`, `g`) apply to the next real header
        // without consuming each other's overrides.
        if (typeFlag === "L" || typeFlag === "K" || typeFlag === "x" || typeFlag === "g") {
          const metaPadding = (TAR_BLOCK - (headerSize % TAR_BLOCK)) % TAR_BLOCK
          if (headerSize > MAX_TAR_LONG_NAME_BYTES) {
            abortBomb("TAR archive contains oversized extended header metadata.")
            return
          }
          const metaKind =
            typeFlag === "L"
              ? "gnu-name"
              : typeFlag === "K"
                ? "gnu-link"
                : typeFlag === "x"
                  ? "pax-local"
                  : "pax-global"
          active = {
            keep: { path: null, bytes: new Uint8Array(headerSize), filled: 0 },
            remaining: headerSize,
            padding: metaPadding,
            metaKind,
          }
          continue
        }

        // Apply PAX local -> PAX global -> GNU longname -> ustar header overrides.
        const paxPath = pendingPax?.path ?? globalPax.path
        const paxLink = pendingPax?.linkpath ?? globalPax.linkpath
        const paxSize = pendingPax?.size ?? globalPax.size
        const gnuName = pendingGnuName
        const gnuLink = pendingGnuLinkName
        pendingPax = null
        pendingGnuName = null
        pendingGnuLinkName = null

        // Fail closed before any skip decision when GNU longname/longlink
        // ('L'/'K') and PAX ('x'/'g') disagree on path or linkpath.
        if (collectMetadata && paxPath !== undefined && gnuName !== null && paxPath !== gnuName) {
          pushArchiveFinding(
            extraFindings,
            "ARCHIVE_HEADER_MISMATCH",
            `TAR archive entry has conflicting GNU longname ("${gnuName}") and PAX path ("${paxPath}") headers, which different extractors resolve differently.`,
            gnuName
          )
          for (const candidate of [paxPath, gnuName]) {
            try {
              sanitizeArchivePath(candidate)
            } catch (err) {
              pushArchiveFinding(extraFindings, "ARCHIVE_PATH_TRAVERSAL", (err as Error).message, candidate)
            }
          }
        }
        if (collectMetadata && paxLink !== undefined && gnuLink !== null && paxLink !== gnuLink) {
          pushArchiveFinding(
            extraFindings,
            "ARCHIVE_HEADER_MISMATCH",
            `TAR archive entry has conflicting GNU longlink ("${gnuLink}") and PAX linkpath ("${paxLink}") headers, which different extractors resolve differently.`,
            paxPath ?? gnuName ?? tarReadString(header, 0, 100)
          )
        }

        const size = paxSize !== undefined ? paxSize : headerSize
        if (size > MAX_ARCHIVE_DECOMPRESSED_BYTES) {
          abortBomb(
            `TAR entry declares size exceeding maximum decompressed bound (${Math.round(MAX_ARCHIVE_DECOMPRESSED_BYTES / (1024 * 1024))} MB).`
          )
          return
        }
        const padding = (TAR_BLOCK - (size % TAR_BLOCK)) % TAR_BLOCK

        let rawName = paxPath ?? gnuName
        if (rawName === null || rawName === undefined) {
          const base = tarReadString(header, 0, 100)
          // Only treat bytes 345..499 as a POSIX prefix on POSIX ustar headers.
          const prefix = hasPosixUstarMagic(header) ? tarReadString(header, 345, 155) : ""
          rawName = prefix === "" ? base : `${prefix}/${base}`
        }

        entryCount++
        if (entryCount > MAX_ARCHIVE_ENTRIES) {
          abortBomb(`TAR archive exceeds maximum entry count (${MAX_ARCHIVE_ENTRIES}).`)
          return
        }

        let cleanPath: string | null
        try {
          cleanPath = sanitizeArchivePath(rawName)
        } catch (err) {
          if (collectMetadata) {
            pushArchiveFinding(extraFindings, "ARCHIVE_PATH_TRAVERSAL", (err as Error).message, rawName)
          }
          active = { keep: null, remaining: size, padding, metaKind: null }
          continue
        }

        // Record hardlinks ('1') and symlinks ('2') with their targets.
        if (typeFlag === "1" || typeFlag === "2") {
          if (collectMetadata && cleanPath) {
            const rawLinkTarget = paxLink ?? gnuLink ?? tarReadString(header, 157, 100)
            rawLinks.push({
              path: cleanPath,
              target: rawLinkTarget,
              kind: typeFlag === "1" ? "hardlink" : "symlink",
            })
          }
          active = { keep: null, remaining: size, padding, metaKind: null }
          continue
        }

        // Directories ('5'): record empty bare-repo markers (`objects/`, `refs/`)
        // and non-empty `.git` subdirectories (such as `.git/hooks/`), ignoring
        // standalone empty `.git/` entries.
        if (typeFlag === "5") {
          if (collectMetadata && cleanPath) {
            const canonSegs = cleanPath.split("/").map(canonicalizePathSegment)
            const leaf = canonSegs[canonSegs.length - 1] ?? ""
            if (leaf === "objects" || leaf === "refs") rawDirs.push(cleanPath)
            if (canonSegs.length >= 2 && canonSegs.slice(0, -1).some(isGitDirSegment)) {
              rawGitDirs.push(cleanPath)
            }
          }
          active = { keep: null, remaining: size, padding, metaKind: null }
          continue
        }

        // Device/FIFO ('3','4','6'), volume label ('V')
        if (typeFlag === "3" || typeFlag === "4" || typeFlag === "6" || typeFlag === "V") {
          active = { keep: null, remaining: size, padding, metaKind: null }
          continue
        }

        // Treat '0', '\0', and '7' (contiguous file) as regular files.
        const isRegularFile = typeFlag === "0" || typeFlag === "\0" || typeFlag === "7"
        if (!isRegularFile) {
          // Fail closed on GNU sparse ('S') or any unknown data-bearing typeflag.
          if (collectMetadata && (typeFlag === "S" || size > 0)) {
            pushArchiveFinding(
              extraFindings,
              "ARCHIVE_UNSUPPORTED_TAR_ENTRY",
              `TAR archive contains unsupported typeflag "${typeFlag}" (${cleanPath ?? rawName}) that cannot be safely verified statically.`,
              cleanPath ?? rawName
            )
          }
          active = { keep: null, remaining: size, padding, metaKind: null }
          continue
        }

        if (!cleanPath) {
          active = { keep: null, remaining: size, padding, metaKind: null }
          continue
        }

        const isMacMetaCandidate = isMacOsMetadataName(cleanPath)
        rawEntries.push({ path: cleanPath, size, isMacMetaCandidate })

        const prevCachedSize = cachedBodies.get(cleanPath)?.byteLength ?? 0
        // Small macOS metadata files are kept even under `.git`, only to check
        // their first bytes, so a real AppleDouble file such as
        // `__MACOSX/outer/app/.git/objects/ab/._cdef` doesn't stop `outer/`
        // being stripped. They are still not scanned.
        const shouldKeep =
          size <= MAX_ARCHIVE_FILE_BYTES &&
          (!isSkippedGitPath(cleanPath) || (isMacMetaCandidate && size <= MAX_MAC_METADATA_BODY_BYTES)) &&
          (wantedRawPaths === null || wantedRawPaths.has(cleanPath))

        overBudget.delete(cleanPath)
        if (shouldKeep && retainedBytes - prevCachedSize + size <= MAX_ARCHIVE_RETAINED_BYTES) {
          retainedBytes += size
          active = {
            keep: { path: cleanPath, bytes: new Uint8Array(size), filled: 0 },
            remaining: size,
            padding,
            metaKind: null,
          }
        } else {
          if (shouldKeep) {
            cacheComplete = false
            overBudget.add(cleanPath)
          }
          // A later entry with the same path replaces the earlier one on
          // extraction, so an earlier cached body must not stand in for it.
          if (cachedBodies.has(cleanPath)) {
            retainedBytes = Math.max(0, retainedBytes - prevCachedSize)
            cachedBodies.delete(cleanPath)
          }
          active = { keep: null, remaining: size, padding, metaKind: null }
        }
      }
    }

    fileStream.on("data", (chunk: Buffer | string) => {
      const bytes = typeof chunk === "string" ? Buffer.from(chunk) : chunk
      compressedBytes += bytes.byteLength
      if (compressedBytes > MAX_ARCHIVE_COMPRESSED_BYTES) {
        fail(
          new Error(
            `Archive exceeds maximum compressed size (${Math.round(MAX_ARCHIVE_COMPRESSED_BYTES / (1024 * 1024))} MB)`
          )
        )
        return
      }
      if (!gunzip.write(bytes)) {
        fileStream.pause()
        gunzip.once("drain", () => {
          if (!settled) fileStream.resume()
        })
      }
    })

    fileStream.on("end", () => {
      if (!settled) gunzip.end()
    })
    fileStream.on("error", (err) => fail(err))

    gunzip.on("data", (chunk: Buffer) => {
      decompressedBytes += chunk.byteLength
      if (decompressedBytes > MAX_ARCHIVE_DECOMPRESSED_BYTES) {
        abortBomb(
          `TAR archive exceeds maximum decompressed size (${Math.round(MAX_ARCHIVE_DECOMPRESSED_BYTES / (1024 * 1024))} MB).`
        )
        return
      }
      queue.push(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength))
      try {
        drain()
        if (finished) done()
      } catch (err) {
        fail(err as Error)
      }
    })

    gunzip.on("error", (err) => fail(new Error(`Invalid gzip/tar archive: ${err.message}`)))
    gunzip.on("end", () => {
      if (settled) return
      try {
        drain()
        if (active && active.remaining > 0) {
          fail(new Error("Truncated tar archive entry"))
          return
        }
        done()
      } catch (err) {
        fail(err as Error)
      }
    })
  })
}

export async function readTarGzArchive(inputPath: string): Promise<LocalTargetTree> {
  const expanded = expandHomePath(inputPath)
  const resolvedPath = resolve(expanded)
  const fileStat = await stat(resolvedPath)
  if (!fileStat.isFile()) {
    throw new Error(`Not a file: "${inputPath}"`)
  }
  if (fileStat.size > MAX_ARCHIVE_COMPRESSED_BYTES) {
    throw new Error(
      `Archive exceeds maximum compressed size (${Math.round(MAX_ARCHIVE_COMPRESSED_BYTES / (1024 * 1024))} MB)`
    )
  }

  const source: ScanSource = {
    kind: "archive",
    label: basename(inputPath.trim()) || inputPath.trim(),
    location: resolvedPath,
  }

  const pass1 = await streamTarGzPass(resolvedPath, null, true)
  const extraFindings = [...pass1.extraFindings]
  const symlinks = new Map<string, string | null>()

  if (pass1.bombTriggered) {
    return {
      entries: [],
      readFile: () => ({ state: "failed" }),
      readMode: "archive",
      treeTruncated: true,
      extraFindings,
      symlinks,
      projectRoots: [],
      source,
    }
  }

  // Real macOS metadata doesn't decide the wrapper folder (see the ZIP reader).
  const isGenuineMetadata = (e: { path: string; isMacMetaCandidate: boolean }): boolean => {
    if (!e.isMacMetaCandidate) return false
    const body = pass1.cachedBodies.get(e.path)
    return body !== undefined && isGenuineMacOsMetadata(e.path, body)
  }
  const wrapper = commonWrapperPrefix([
    ...pass1.rawEntries.filter((e) => !isGenuineMetadata(e)).map((e) => e.path),
    ...pass1.rawLinks.map((l) => l.path),
    ...pass1.rawDirs.filter((p) => !isMacOsMetadataDir(p)),
    ...pass1.rawGitDirs.filter((p) => !isMacOsMetadataDir(p)),
  ])
  const stripWrapper = (p: string): string =>
    wrapper && p.startsWith(wrapper) ? p.slice(wrapper.length) : p

  const detectFilePaths: string[] = []
  for (const item of pass1.rawEntries) {
    if (isGenuineMetadata(item)) continue
    const relPath = stripWrapper(item.path)
    if (relPath && !isNodeModulesPath(relPath)) detectFilePaths.push(relPath)
  }
  const detectDirPaths: string[] = []
  for (const dirPath of [...pass1.rawDirs, ...pass1.rawGitDirs]) {
    const relDir = stripWrapper(dirPath)
    if (relDir && !isNodeModulesPath(relDir)) detectDirPaths.push(relDir)
  }
  const detectLinkPaths: string[] = []
  for (const link of pass1.rawLinks) {
    const relPath = stripWrapper(link.path)
    if (relPath && !isNodeModulesPath(relPath)) detectLinkPaths.push(relPath)
  }
  const detected = detectProjectRoots({
    filePaths: detectFilePaths,
    dirPaths: detectDirPaths,
    linkPaths: detectLinkPaths,
    caseInsensitive: true,
  })
  const projectRoots = detected.projectRoots
  const archiveRootIndex = createProjectRootIndex(projectRoots, { caseInsensitiveRoots: true })

  for (const link of pass1.rawLinks) {
    const relPath = stripWrapper(link.path)
    if (!relPath) continue
    let target = link.target
    if (link.kind === "hardlink" && wrapper) {
      const cleaned = target.replace(/\\/g, "/").replace(/^(?:\.\/)+/, "")
      if (cleaned.startsWith(wrapper)) target = cleaned.slice(wrapper.length)
    }
    inspectLinkEntry(
      relPath,
      target,
      link.kind,
      "archive",
      extraFindings,
      symlinks,
      archiveRootIndex
    )
  }

  const orderedPaths: string[] = []
  const sizeByRel = new Map<string, number>()
  const rawPathByRel = new Map<string, string>()
  const relByCanonical = new Map<string, string>()
  const bodiesByRel = new Map<string, Uint8Array>()

  for (const item of pass1.rawEntries) {
    const relPath = stripWrapper(item.path)
    if (!relPath) continue

    const cachedBody = pass1.cachedBodies.get(item.path)
    // Only ignore `._*` / `__MACOSX/**` / `.DS_Store` when their actual
    // bytes carry genuine AppleDouble (`0x00051607`) or `.DS_Store` (`Bud1`) magic.
    if (item.isMacMetaCandidate && cachedBody && isGenuineMacOsMetadata(item.path, cachedBody)) {
      continue
    }
    if (isSkippedGitPath(relPath)) continue

    // Detect duplicate or colliding paths (case-folded and Win32 trailing
    // dots/spaces). Fail closed and overwrite with the last entry to match `tar`.
    const canon = canonicalizeRelPath(relPath)
    const prevRel = relByCanonical.get(canon)
    if (prevRel !== undefined) {
      const exactOrSensitive =
        prevRel === relPath ||
        touchesSensitiveGitOrConfigPath(relPath, true, archiveRootIndex) ||
        /\.(?:[cm]?js|ts|[jt]sx|py|sh|rb|pl|ps1|bat|cmd|json)$/i.test(relPath)
      pushArchiveFinding(
        extraFindings,
        "ARCHIVE_DUPLICATE_ENTRY",
        `TAR archive contains duplicate or colliding file paths ("${prevRel}" and "${relPath}"); extractors overwrite earlier entries with later ones.`,
        relPath,
        exactOrSensitive ? "critical" : "high",
        exactOrSensitive ? "high" : "medium"
      )
      const oldIdx = orderedPaths.indexOf(prevRel)
      if (oldIdx !== -1) orderedPaths.splice(oldIdx, 1)
      rawPathByRel.delete(prevRel)
      sizeByRel.delete(prevRel)
      bodiesByRel.delete(prevRel)
    }

    relByCanonical.set(canon, relPath)
    rawPathByRel.set(relPath, item.path)
    sizeByRel.set(relPath, item.size)
    orderedPaths.push(relPath)
    if (cachedBody) bodiesByRel.set(relPath, cachedBody)
  }

  const entries: FileTreeEntry[] = orderedPaths.map((relPath) => ({
    path: relPath,
    size: sizeByRel.get(relPath)!,
    type: "file",
  }))
  for (const dirPath of pass1.rawDirs) {
    const relDir = stripWrapper(dirPath)
    if (relDir && !isNodeModulesPath(relDir) && !isSkippedGitPath(`${relDir}/_`)) {
      entries.push({ path: relDir, type: "dir" })
    }
  }

  // If pass 1 exceeded the 32 MB retention cap, fetch scanner-selected files
  // in one bounded pass.
  if (!pass1.cacheComplete) {
    const plan = planTreeSelection(entries, "snapshot", {
      projectRoots,
      caseInsensitiveRoots: true,
    })
    const missingRaw = new Set<string>()
    for (const item of [...plan.configs, ...plan.fonts, ...plan.sources, ...plan.hookNamed]) {
      if (!bodiesByRel.has(item.path)) {
        const raw = rawPathByRel.get(item.path)
        if (raw) missingRaw.add(raw)
      }
    }
    if (missingRaw.size > 0) {
      const pass2 = await streamTarGzPass(resolvedPath, missingRaw, false)
      for (const [relPath, rawPath] of rawPathByRel) {
        if (!bodiesByRel.has(relPath)) {
          const body = pass2.cachedBodies.get(rawPath)
          if (body) bodiesByRel.set(relPath, body)
        }
      }
    }
  }

  // Re-reading the stream per file would let a tar burn CPU, so at most one
  // extra pass caches the small entries that late closure targets still need.
  let lateOverBudget = new Set<string>()
  let lateSweepDone = false
  let lateSweepPromise: Promise<void> | null = null

  const runLateSweep = async (): Promise<void> => {
    if (lateSweepDone) return
    if (!lateSweepPromise) {
      lateSweepPromise = (async () => {
        const missingRaw = new Set<string>()
        for (const [relPath, rawPath] of rawPathByRel) {
          if (!bodiesByRel.has(relPath) && (sizeByRel.get(relPath) ?? 0) <= MAX_ARCHIVE_FILE_BYTES) {
            missingRaw.add(rawPath)
          }
        }
        if (missingRaw.size > 0) {
          const passLate = await streamTarGzPass(resolvedPath, missingRaw, false)
          lateOverBudget = passLate.overBudget
          for (const [relPath, rawPath] of rawPathByRel) {
            if (!bodiesByRel.has(relPath)) {
              const body = passLate.cachedBodies.get(rawPath)
              if (body) bodiesByRel.set(relPath, body)
            }
          }
        }
        lateSweepDone = true
      })()
    }
    await lateSweepPromise
  }

  const reader: FileTreeReader = async (entry) => {
    const cached = bodiesByRel.get(entry.path)
    if (cached) {
      bodiesByRel.delete(entry.path)
      return cached
    }
    const rawPath = rawPathByRel.get(entry.path)
    if (!rawPath) return { state: "failed" }
    await runLateSweep()
    if (lateOverBudget.has(rawPath)) return { state: "failed", reason: "over-file-limit" }
    const fetched = bodiesByRel.get(entry.path)
    if (fetched) {
      bodiesByRel.delete(entry.path)
      return fetched
    }
    return { state: "failed" }
  }

  return {
    entries,
    readFile: reader,
    readMode: "archive",
    treeTruncated: false,
    extraFindings,
    symlinks,
    projectRoots,
    ...(detected.note ? { projectRootNote: detected.note } : {}),
    source,
  }
}

/** Open a local directory or `.zip` / `.tar.gz` / `.tgz` archive for offline scanning. */
export async function readLocalTarget(inputPath: string): Promise<LocalTargetTree> {
  const expanded = expandHomePath(inputPath)
  let info
  try {
    info = await stat(expanded)
  } catch {
    throw new Error(`Local path not found: "${inputPath}"`)
  }
  if (info.isDirectory()) {
    return readLocalDirectory(inputPath)
  }
  if (info.isFile()) {
    if (ZIP_EXTENSION_RE.test(expanded)) return readZipArchive(inputPath)
    if (TARGZ_EXTENSION_RE.test(expanded)) return readTarGzArchive(inputPath)
    throw new Error(
      `Unsupported local file "${inputPath}" — pass a directory or a .zip / .tar.gz / .tgz archive`
    )
  }
  throw new Error(`Unsupported local target "${inputPath}" — pass a directory or archive`)
}
