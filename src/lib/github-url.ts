import type { GitHubRepoInfo } from "@flagrix/scanner-core"

const COMMIT_SHA_RE = /^[0-9a-f]{40}$/i

function safeDecode(segment: string): string {
  try {
    return decodeURIComponent(segment)
  } catch {
    return segment
  }
}

export interface ParsedRepoTarget {
  repo: GitHubRepoInfo
  /**
   * Decoded tail after `/tree/` when the URL has multiple segments and the
   * first segment is not a 40-char commit SHA. Could be a branch containing
   * slashes (`feat/foo`), a branch plus subfolder (`main/packages/x`), or both
   * (`feat/foo/src`); call `resolveRepoBranch` to disambiguate against GitHub.
   */
  treeTail: string | null
}

/**
 * Parse a GitHub repo reference and preserve any multi-segment `/tree/...`
 * tail so callers with network access can disambiguate slash-branches from
 * subfolders.
 */
export function parseRepoTargetWithTail(input: string, ref?: string): ParsedRepoTarget {
  const raw = input.trim()
  let owner = ""
  let repo = ""
  let branch = ref ?? ""
  let treeTail: string | null = null

  const ssh = raw.match(/^git@github\.com:([^/]+)\/(.+?)(?:\.git)?$/)
  const slug = raw.match(/^([A-Za-z0-9-]+)\/([A-Za-z0-9._-]+?)(?:\.git)?$/)

  if (ssh) {
    owner = ssh[1]!
    repo = ssh[2]!
  } else if (slug) {
    owner = slug[1]!
    repo = slug[2]!
  } else {
    let url: URL
    try {
      url = new URL(raw.includes("://") ? raw : `https://${raw}`)
    } catch {
      throw new Error(`Not a GitHub repository reference: "${input}"`)
    }
    if (url.hostname !== "github.com" && url.hostname !== "www.github.com") {
      throw new Error(`Only github.com repositories are supported (got ${url.hostname})`)
    }
    const parts = url.pathname.split("/").filter(Boolean)
    if (parts.length < 2) {
      throw new Error(`URL is missing owner/repo: "${input}"`)
    }
    owner = parts[0]!
    repo = parts[1]!.replace(/\.git$/, "")
    if (!ref && parts[2] === "tree" && parts[3]) {
      const first = safeDecode(parts[3])
      branch = first
      if (parts.length > 4 && !COMMIT_SHA_RE.test(first)) {
        treeTail = parts.slice(3).map(safeDecode).join("/")
      }
    }
  }

  if (!owner || !repo) {
    throw new Error(`Not a GitHub repository reference: "${input}"`)
  }

  return {
    repo: {
      owner,
      repo,
      branch,
      url: `https://github.com/${owner}/${repo}`
    },
    treeTail
  }
}

/**
 * Parse the ways people (and agents) refer to a GitHub repo:
 *   owner/repo
 *   https://github.com/owner/repo[.git][/tree/<ref>[/path]][?query]
 *   git@github.com:owner/repo[.git]
 *
 * An explicit `ref` argument wins over a /tree/<ref> segment. An empty branch
 * tells scanner-core to resolve the default branch (then pin its head SHA).
 * Offline parsing defaults to the first segment after `/tree/`; use
 * `parseRepoTargetWithTail` + `resolveRepoBranch` before scanning to resolve
 * slash-branches like `feat/foo` without breaking subfolder links like
 * `/tree/main/packages/x`.
 */
export function parseRepoTarget(input: string, ref?: string): GitHubRepoInfo {
  return parseRepoTargetWithTail(input, ref).repo
}

/**
 * Disambiguate a multi-segment `/tree/<a/b/...>` URL against GitHub's
 * matching-refs API so `/tree/feat/foo/src` resolves to `feat/foo` while
 * `/tree/main/packages/x` stays `main`. Falls back to `repo.branch` on any
 * error or non-matching ref, and skips the lookup for 40-char commit SHAs.
 */
export async function resolveRepoBranch(
  repo: GitHubRepoInfo,
  treeTail: string | null,
  options: { githubToken?: string; fetchFn?: typeof fetch } = {}
): Promise<GitHubRepoInfo> {
  if (!treeTail || !treeTail.includes("/") || !repo.branch || COMMIT_SHA_RE.test(repo.branch)) {
    return repo
  }
  const fetchFn = options.fetchFn ?? fetch
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "User-Agent": "flagrix-cli"
  }
  if (options.githubToken) {
    headers.Authorization = `Bearer ${options.githubToken}`
  }

  try {
    const endpoint =
      `https://api.github.com/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}` +
      `/git/matching-refs/heads/${encodeURIComponent(repo.branch)}`
    let res = await fetchFn(endpoint, { headers: { ...headers } })
    if (res.status === 401 && headers.Authorization) {
      await res.body?.cancel().catch(() => {})
      delete headers.Authorization
      res = await fetchFn(endpoint, { headers: { ...headers } })
    }
    if (!res.ok) return repo
    const refs = (await res.json()) as unknown
    if (!Array.isArray(refs)) return repo

    let best = ""
    for (const entry of refs) {
      const refName = typeof (entry as { ref?: unknown })?.ref === "string" ? (entry as { ref: string }).ref : ""
      if (!refName.startsWith("refs/heads/")) continue
      const name = refName.slice("refs/heads/".length)
      if ((treeTail === name || treeTail.startsWith(`${name}/`)) && name.length > best.length) {
        best = name
      }
    }
    return best ? { ...repo, branch: best } : repo
  } catch {
    return repo
  }
}

/** The login in a username or profile URL, including `github.com/orgs/<org>/…` pages. */
export function parseAccountLogin(input: string): string {
  return input
    .trim()
    .replace(/^https?:\/\/(www\.)?github\.com\/(orgs\/(?=[^/]))?/, "")
    .replace(/[/?#].*$/, "")
}
