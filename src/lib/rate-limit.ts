import { GitHubApiError, type GitHubRateLimit } from "@flagrix/scanner-core"

const TOKEN_HINT =
  "Set GITHUB_TOKEN (or FLAGRIX_GITHUB_TOKEN, or pass --token to the CLI) to raise the limit to 5,000 an hour."

/**
 * When to try again, in local time. The time zone is named because logs are
 * read elsewhere, and the minute is rounded up so it is never too early.
 */
export function retryAdvice(limit: GitHubRateLimit | undefined, now = Date.now()): string {
  if (limit?.retryAt) {
    const at = Date.parse(limit.retryAt)
    if (at <= now) return "Try again now."
    const time = new Date(Math.ceil(at / 60_000) * 60_000).toLocaleTimeString([], {
      hour: "numeric",
      minute: "2-digit",
      timeZoneName: "short"
    })
    return `Try again after ${time}.`
  }
  return limit?.kind === "secondary"
    ? "Wait at least a minute, then try again."
    : "Wait up to an hour, then try again."
}

/** Which limit was reached, when it ends and what else helps. */
export function describeRateLimit(limit: GitHubRateLimit | undefined): string {
  const retry = retryAdvice(limit)
  if (limit?.kind === "secondary") {
    return `${retry} GitHub is slowing down requests for a moment, which is separate from the hourly limit.`
  }
  return limit?.authenticated
    ? `${retry} The token's account has used its requests for this hour. Another token from the same account shares that limit.`
    : `${retry} Without a token, everyone on your network shares 60 requests an hour. ${TOKEN_HINT}`
}

/** An error's message, plus the way out when GitHub's request limit is in the way. */
export function failureText(error: unknown): string {
  const { message } = error as Error
  if (!(error instanceof GitHubApiError) || !error.rateLimit) return message
  return error.kind === "rate-limit"
    ? `${message} ${describeRateLimit(error.rateLimit)}`
    : `${message} The limit without a token is used up too. ${retryAdvice(error.rateLimit)}`
}
