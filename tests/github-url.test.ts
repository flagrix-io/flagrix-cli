import { describe, expect, it, vi } from "vitest"

import { parseAccountLogin, parseRepoTarget, parseRepoTargetWithTail, resolveRepoBranch } from "../src/lib/github-url.js"

describe("parseRepoTarget", () => {
  it("parses owner/repo slugs", () => {
    expect(parseRepoTarget("acme/repo")).toMatchObject({ owner: "acme", repo: "repo", branch: "" })
  })

  it("parses https URLs, with and without .git", () => {
    expect(parseRepoTarget("https://github.com/acme/repo")).toMatchObject({ owner: "acme", repo: "repo" })
    expect(parseRepoTarget("https://github.com/acme/repo.git")).toMatchObject({ owner: "acme", repo: "repo" })
  })

  it("takes the first segment from /tree/<ref>[/path] URLs offline without breaking subfolder links", () => {
    expect(parseRepoTarget("https://github.com/acme/repo/tree/dev/src")).toMatchObject({
      owner: "acme",
      repo: "repo",
      branch: "dev"
    })
    expect(parseRepoTarget("https://github.com/acme/repo/tree/main/packages/x")).toMatchObject({
      owner: "acme",
      repo: "repo",
      branch: "main"
    })
    expect(parseRepoTarget("https://github.com/acme/repo/tree/feat%2Fbar")).toMatchObject({
      owner: "acme",
      repo: "repo",
      branch: "feat/bar"
    })
    expect(parseRepoTarget("https://github.com/acme/repo/tree/%E0%A4%A/src")).toMatchObject({
      owner: "acme",
      repo: "repo",
      branch: "%E0%A4%A"
    })
  })

  it("treats a 40-char commit SHA after /tree/ directly as the ref with no treeTail", () => {
    const sha = "bbab9f2ce9d329f478b30668cb39e3dd93996a6c"
    const parsed = parseRepoTargetWithTail(`https://github.com/acme/repo/tree/${sha}/static`)
    expect(parsed.repo.branch).toBe(sha)
    expect(parsed.treeTail).toBeNull()
  })

  it("prefers an explicit ref over the URL's", () => {
    const parsed = parseRepoTargetWithTail("https://github.com/acme/repo/tree/feat/foo/src", "main")
    expect(parsed.repo.branch).toBe("main")
    expect(parsed.treeTail).toBeNull()
  })

  it("parses ssh remotes", () => {
    expect(parseRepoTarget("git@github.com:acme/repo.git")).toMatchObject({ owner: "acme", repo: "repo" })
  })

  it("parses bare github.com URLs without scheme", () => {
    expect(parseRepoTarget("github.com/acme/repo")).toMatchObject({ owner: "acme", repo: "repo" })
  })

  it("rejects non-GitHub hosts", () => {
    expect(() => parseRepoTarget("https://gitlab.com/acme/repo")).toThrow(/github\.com/)
  })

  it("rejects garbage", () => {
    expect(() => parseRepoTarget("not a repo")).toThrow(/Not a GitHub repository/)
  })

  it("normalizes the canonical url", () => {
    expect(parseRepoTarget("git@github.com:acme/repo.git").url).toBe("https://github.com/acme/repo")
  })
})

describe("resolveRepoBranch", () => {
  const mockJsonResponse = (body: unknown, ok = true) =>
    ({
      ok,
      json: async () => body
    }) as Response

  it("resolves /tree/feat/foo and /tree/feat/foo/src to feat/foo via matching-refs", async () => {
    const fetchFn = vi.fn(async () =>
      mockJsonResponse([
        { ref: "refs/heads/feat/foobar" },
        { ref: "refs/heads/feat/foo" }
      ])
    ) as unknown as typeof fetch

    const p1 = parseRepoTargetWithTail("https://github.com/acme/repo/tree/feat/foo")
    expect((await resolveRepoBranch(p1.repo, p1.treeTail, { fetchFn })).branch).toBe("feat/foo")

    const p2 = parseRepoTargetWithTail("https://github.com/acme/repo/tree/feat/foo/src")
    expect((await resolveRepoBranch(p2.repo, p2.treeTail, { fetchFn })).branch).toBe("feat/foo")
  })

  it("keeps /tree/main/packages/x as main instead of main/packages/x", async () => {
    const fetchFn = vi.fn(async () =>
      mockJsonResponse([{ ref: "refs/heads/main" }])
    ) as unknown as typeof fetch

    const parsed = parseRepoTargetWithTail("https://github.com/acme/repo/tree/main/packages/x")
    expect((await resolveRepoBranch(parsed.repo, parsed.treeTail, { fetchFn })).branch).toBe("main")
  })

  it("picks the longest whole-segment matching branch prefix", async () => {
    const fetchFn = vi.fn(async () =>
      mockJsonResponse([
        { ref: "refs/heads/release" },
        { ref: "refs/heads/release/2.x" },
        { ref: "refs/heads/release/2.x-rc" }
      ])
    ) as unknown as typeof fetch

    const parsed = parseRepoTargetWithTail("https://github.com/acme/repo/tree/release/2.x/packages/cli")
    expect((await resolveRepoBranch(parsed.repo, parsed.treeTail, { fetchFn })).branch).toBe("release/2.x")
  })

  it("skips matching-refs for 40-char commit SHAs and single-segment refs", async () => {
    const fetchFn = vi.fn() as unknown as typeof fetch
    const sha = "bbab9f2ce9d329f478b30668cb39e3dd93996a6c"
    const pSha = parseRepoTargetWithTail(`https://github.com/acme/repo/tree/${sha}/src`)
    expect((await resolveRepoBranch(pSha.repo, pSha.treeTail, { fetchFn })).branch).toBe(sha)

    const pSimple = parseRepoTargetWithTail("https://github.com/acme/repo/tree/dev")
    expect((await resolveRepoBranch(pSimple.repo, pSimple.treeTail, { fetchFn })).branch).toBe("dev")
    expect(fetchFn).not.toHaveBeenCalled()
  })

  it("falls back to the first segment on API failure", async () => {
    const fetchFn = vi.fn(async () => mockJsonResponse({}, false)) as unknown as typeof fetch
    const parsed = parseRepoTargetWithTail("https://github.com/acme/repo/tree/main/packages/x")
    expect((await resolveRepoBranch(parsed.repo, parsed.treeTail, { fetchFn })).branch).toBe("main")
  })

  it("retries unauthenticated on 401 when the token is expired", async () => {
    const fetchFn = vi.fn(async (_url: string | URL, init?: RequestInit) => {
      const h = init?.headers as Record<string, string> | undefined
      if (h?.Authorization) {
        return { ok: false, status: 401, json: async () => ({ message: "Bad credentials" }) } as Response
      }
      return mockJsonResponse([{ ref: "refs/heads/feat/foo" }])
    }) as unknown as typeof fetch

    const parsed = parseRepoTargetWithTail("https://github.com/acme/repo/tree/feat/foo/src")
    expect(
      (await resolveRepoBranch(parsed.repo, parsed.treeTail, { githubToken: "ghp_expired", fetchFn })).branch
    ).toBe("feat/foo")
    expect(fetchFn).toHaveBeenCalledTimes(2)
  })
})

describe("parseAccountLogin", () => {
  it.each([
    ["octocat", "octocat"],
    [" https://github.com/octocat ", "octocat"],
    ["https://github.com/vercel?tab=repositories", "vercel"],
    ["https://github.com/orgs/vercel/repositories", "vercel"],
    ["https://github.com/orgs", "orgs"]
  ])("reads %s as %s", (input, login) => {
    expect(parseAccountLogin(input)).toBe(login)
  })
})
