/**
 * Escaping for text that comes from the scanned repository — file names,
 * folder names, snippets, and finding descriptions that quote them — before
 * it reaches a terminal, stderr or an agent.
 *
 * A file name can hold any character but `/` and NUL, so a crafted one can
 * carry an escape sequence that sets the terminal title, recolours the rest
 * of the output or plants a hyperlink, or a bidi override that makes the
 * name read as something else.
 */

// C0/C1 controls, line/paragraph separators, and all Unicode format
// characters (`\p{Cf}`, including soft hyphen, bidi overrides/isolates,
// zero-width chars, Shorthand Format Controls, and Unicode Tags).
const UNSAFE_CHARS = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\p{Cf}]/gu
const UNSAFE_CHAR = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\p{Cf}]/u
// The same, minus tab: a tab in a code snippet is layout, not an attack.
const UNSAFE_CHARS_KEEP_TAB = /[\u0000-\u0008\u000a-\u001f\u007f-\u009f\u2028\u2029\p{Cf}]/gu
const NON_ASCII_CHARS = /[^\x20-\x7e]+/g
const MAX_NOTE_LABEL_CHARS = 80

function unicodeEscape(ch: string): string {
  let out = ""
  for (let i = 0; i < ch.length; i++) {
    out += `\\u${ch.charCodeAt(i).toString(16).padStart(4, "0")}`
  }
  return out
}

/**
 * JSON-quote the name, then write the characters JSON leaves as they are
 * (DEL, C1 controls, line separators, format characters) as `\uXXXX` too.
 * A literal backslash in the name stays `\\`, so the two can't be confused.
 */
export function jsonQuoteSafe(raw: string, asciiOnly = false): string {
  return JSON.stringify(raw).replace(asciiOnly ? NON_ASCII_CHARS : UNSAFE_CHARS, unicodeEscape)
}

/** A JSON-quoted name, cut to 80 characters without splitting an escape. */
export function formatDisplayLabel(raw: string, trailingSlash = false, asciiOnly = false): string {
  const suffix = trailingSlash ? "/" : ""
  const full = jsonQuoteSafe(`${raw}${suffix}`, asciiOnly)
  if (full.length <= MAX_NOTE_LABEL_CHARS) return full

  // Bound the final JSON-quoted label to MAX_NOTE_LABEL_CHARS, stepping by
  // escaped JSON tokens so truncation never splits an escape sequence.
  const maxInner = MAX_NOTE_LABEL_CHARS - 2 - suffix.length - 1
  const inner = jsonQuoteSafe(raw, asciiOnly).slice(1, -1)
  let out = ""
  let i = 0
  while (i < inner.length) {
    let tokenEnd = i + 1
    if (inner[i] === "\\") {
      tokenEnd =
        inner[i + 1] === "u"
          ? Math.min(inner.length, i + 6)
          : Math.min(inner.length, i + 2)
    } else if (inner.codePointAt(i)! > 0xffff) {
      tokenEnd = Math.min(inner.length, i + 2)
    }
    const token = inner.slice(i, tokenEnd)
    if (out.length + token.length > maxInner) break
    out += token
    i = tokenEnd
  }
  return `"${out}…${suffix}"`
}

/**
 * A path as the terminal shows it: unchanged when it is plain text, and
 * JSON-quoted with every control and format character written as `\uXXXX`
 * when it is not, so a crafted name stands out and can't be read two ways.
 */
export function displayPath(path: string): string {
  return UNSAFE_CHAR.test(path) ? jsonQuoteSafe(path) : path
}

/**
 * Prose or a code line for the terminal, with every control and format
 * character written as `\uXXXX` in place. `keepTab` leaves tabs alone, for
 * code snippets.
 */
export function displayText(text: string, keepTab = false): string {
  return text.replace(keepTab ? UNSAFE_CHARS_KEEP_TAB : UNSAFE_CHARS, unicodeEscape)
}
