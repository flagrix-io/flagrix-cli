/**
 * The bundled signature snapshot, in the shape scanner-core takes.
 *
 * Shared by run.mjs and offline/closure.mjs: the closure pass has to scan with
 * the same rules the benchmark does, because a rule can decide what the engine
 * reads next (an install-hook rule makes it read the hook's script).
 */
export function normalizeSignatures(data) {
  return {
    version: data.version,
    lastUpdated: new Date(data.lastUpdated ?? 0),
    maliciousPackages: data.maliciousPackages ?? data.malicious_packages ?? [],
    yaraRules: data.yaraRules ?? data.yara_rules ?? [],
    knownBadHashes: data.knownBadHashes ?? data.known_bad_hashes ?? [],
    userProfileRules: data.userProfileRules ?? data.user_profile_rules,
  }
}
