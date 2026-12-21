#!/usr/bin/env python3
"""Mirror the benchmark's pinned GitHub commits locally without the GitHub API.

For each repo: shallow, blobless fetch of the pinned commit (trees only), then
one batched fetch of the blobs the engine's static selection could pick (a
superset of it: every priority file, config, scannable source file and font,
uncapped). Writes git/<repo>/tree.json in the GitHub "git/trees?recursive=1"
shape with sizes for the fetched blobs.

Then the closure: the installed engine scans every sample on both readers
through gitmock (offline/closure.mjs), and whatever it asked for that the
mirror lacks is fetched, until it asks for nothing new. That covers the files
the engine only finds by reading others first, which no static list can.
Needs `npm ci` first, since it runs the engine node_modules holds.
"""
import hashlib, json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.normpath(os.path.join(HERE, "..", ".."))
# scanner-core's PRIORITY_FILES, matched as a path suffix at any depth as the
# engine does. pnpm-workspace.yaml joined it in scanner-core 0.15.0 (read for
# which nested package.json files a root `pnpm install` runs) and never joined
# this list: engine 0.16.1 asked for 128 of them across 12 repositories, 92 in
# pnpm/pnpm alone, and scored each as a failed read on the release run.
PRIORITY = ["package.json", "package-lock.json", "requirements.txt", "setup.py", "Pipfile", ".npmrc", ".yarnrc", "Makefile",
            "pnpm-workspace.yaml"]
SCANNABLE = [".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".py", ".rb", ".php", ".go", ".sh", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".html", ".htm"]
# Mirrors scanner-core's CONFIG_FILE_PATTERNS (plus CONTAINER_BUILD_FILE and
# COMPOSE_FILE, which it folds in by name). Keep this in step with the engine:
# a pattern missing here means the mirror never fetches that blob, so an
# offline run silently scans less than an API-backed one and the equivalence
# this file exists to provide is quietly false. The list below matches
# scanner-core 0.10.0 (which added .githooks/.husky git hooks) and 0.11.0
# (which added .envrc, Windsurf mcp_config/rules, and standalone SKILL.md).
GIT_HOOK_NAMES = [
    "applypatch-msg", "pre-applypatch", "post-applypatch",
    "pre-commit", "pre-merge-commit", "prepare-commit-msg", "commit-msg", "post-commit",
    "pre-rebase", "post-checkout", "post-merge", "pre-push", "post-rewrite",
    "pre-receive", "update", "proc-receive", "post-receive", "post-update",
    "reference-transaction", "push-to-checkout", "pre-auto-gc", "sendemail-validate",
    "fsmonitor-watchman", "post-index-change",
    "p4-changelist", "p4-prepare-changelist", "p4-post-changelist", "p4-pre-submit",
]
CONFIG = [re.compile(p) for p in [
    r"(?:^|/)\.vscode/(?:tasks|settings|launch|mcp)\.json$",
    r"(?:^|/)\.claude/settings(?:\.local)?\.json$",
    r"(?:^|/)\.(?:cursor|amazonq|gemini|windsurf|roo|kiro)/(?:mcp|mcp_config|settings)\.json$",
    r"(?:^|/)\.mcp\.json$",
    r"(?:^|/)\.envrc$",
    # devcontainer: initializeCommand runs on the host, and
    # onCreate/postCreateCommand the moment an editor opens the folder.
    r"(?:^|/)\.devcontainer\.json$",
    r"(?:^|/)\.devcontainer/(?:[^/]+/)?devcontainer\.json$",
    # `docker build` / `docker compose up` is a one-command execution path.
    r"(?i)(?:^|/)(?:[\w.-]+[-.])?(?:Dockerfile|Containerfile)(?:[-.][\w.-]+)?$",
    r"(?i)(?:^|/)(?:[\w-]+-)?compose(?:\.[\w-]+)*\.ya?ml$",
    # Git hooks in the conventional folders (scanner-core >= 0.10).
    r"(?:^|/)\.(?:githooks|husky)/(?:" + "|".join(GIT_HOOK_NAMES) + r")$",
    r"^\.github/workflows/[^/]+\.ya?ml$",
    # Nested READMEs count, not just the root one.
    r"(?i)(?:^|/)README(?:\.md|\.txt|\.rst)?$",
    r"(?:^|/)(?:AGENTS|CLAUDE|GEMINI|SKILL)\.md$",
    r"(?:^|/)\.(?:cursorrules|windsurfrules|clinerules)$",
    r"(?:^|/)\.(?:cursor|windsurf)/rules/.*\.mdc?$",
    # Prompts, slash commands, subagents and skills: markdown a coding agent
    # executes on request, with the same reach as a hook.
    r"(?:^|/)\.claude/(?:commands|agents)/.*\.md$",
    r"^\.github/copilot-instructions\.md$",
    r"^\.github/(?:instructions|prompts)/[^/]+\.md$",
]]
FONTS = (".woff", ".woff2", ".ttf", ".otf", ".eot")


# Bump when the rule for *which* blobs are fetched changes in a way the lists
# below do not capture, so every mirror re-fetches. v3: every font, not the
# first 10.
# v6: pnpm-workspace.yaml; follow-up reads come from the closure.
# v7: exact (NUL-delimited) paths and git modes in tree.json.
SELECTION_POLICY = "all-scannable-v7"
# Bump when closure.mjs or the way its answer is applied changes.
CLOSURE_POLICY = "engine-closure-v1"
# Rounds before the closure gives up. Each round fetches what the previous
# round's new files led the engine to.
CLOSURE_ROUNDS = 8


def selection_fingerprint():
    """Hash of every static rule that decides which blobs are fetched.

    Stored in tree.json and compared on the next run. Without it the cache
    short-circuits on tree.json merely existing, so widening CONFIG to follow
    the engine left the mirror holding the old, narrower set and an offline
    run silently scanned less than an API-backed one — with nothing to say so.
    """
    material = json.dumps(
        [SELECTION_POLICY, PRIORITY, SCANNABLE, [c.pattern for c in CONFIG], list(FONTS)],
        sort_keys=True,
    )
    return hashlib.sha256(material.encode()).hexdigest()[:16]


def closure_inputs():
    """What the closure's answer depends on besides the static selection.

    The engine decides what it reads next, and so can a rule (an install-hook
    rule makes it read the hook's script), so a new scanner-core or a new
    signature snapshot can each ask for files the last closure never saw.
    Both are read from committed files rather than node_modules, so the CI
    cache key is the same before and after `npm ci`.
    """
    lock = json.load(open(os.path.join(PROJECT, "package-lock.json")))
    engine = lock["packages"]["node_modules/@flagrix/scanner-core"]["version"]
    rules = json.load(open(os.path.join(PROJECT, "assets", "signatures-snapshot.json")))["version"]
    return {"policy": CLOSURE_POLICY, "engine": engine, "rules": rules}


def fingerprint():
    """The whole mirror's key: the static selection plus the closure's inputs."""
    material = json.dumps([selection_fingerprint(), closure_inputs()], sort_keys=True)
    return hashlib.sha256(material.encode()).hexdigest()[:16]


def fetch_blobs(d, shas):
    if not shas:
        return None
    r = subprocess.run(["git", "-C", d, "-c", "fetch.negotiationAlgorithm=noop", "fetch", "origin", "--no-tags",
                        "--no-write-fetch-head", "--recurse-submodules=no", "--filter=blob:none", "--stdin"],
                       input="\n".join(sorted(shas)) + "\n", capture_output=True, text=True)
    return r.stderr[-200:] if r.returncode else None


def git(d, *args, stdin=None):
    return subprocess.run(["git", "-C", d, *args], input=stdin, capture_output=True, text=True,
                          env={**os.environ, "GIT_NO_LAZY_FETCH": "1"})


def main_fingerprint():
    """`--fingerprint`: print the mirror's key, for the CI cache."""
    print(fingerprint())


def present(d):
    """Sizes of every object this mirror holds locally, by id."""
    sizes = {}
    r = git(d, "cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objectsize)")
    if r.returncode:
        # Recorded as is, an empty answer would mark every blob unheld and
        # an incomplete mirror would look like a complete one.
        raise RuntimeError(f"git cat-file failed in {d}: {r.stderr[-200:]}")
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            sizes[parts[0]] = int(parts[1])
    return sizes


def repo_dir(repo):
    return os.path.join(HERE, "git", repo.replace("/", "_"))


CLOSURE_MARKER = os.path.join(HERE, "git", "closure.json")


def invalidate_closure():
    """Forget the last closure: a repository is about to change under it."""
    if os.path.exists(CLOSURE_MARKER):
        os.remove(CLOSURE_MARKER)


def mirror(repo, sha):
    d = repo_dir(repo)
    tree_path = os.path.join(d, "tree.json")
    if os.path.exists(tree_path):
        tree = json.load(open(tree_path))
        if tree.get("selection") == selection_fingerprint() and tree.get("sha") == sha:
            return "cached"
    # Rebuilding one repository drops the blobs only the closure fetched for
    # it, so the closure has to run again — decided before anything changes,
    # so an interrupted build cannot leave a marker vouching for it.
    invalidate_closure()
    if os.path.exists(tree_path):
        os.remove(tree_path)  # selection rules changed: re-select below
    os.makedirs(d, exist_ok=True)
    if not os.path.exists(os.path.join(d, ".git")):
        git(d, "init", "-q"); git(d, "remote", "add", "origin", f"https://github.com/{repo}.git")
    r = git(d, "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", sha)
    if r.returncode:
        return "FAIL fetch " + r.stderr[-200:]
    try:
        entries = list_tree(d, sha)
        if not any(e["type"] == "blob" for e in entries):
            return "FAIL tree: no files listed"
    except RuntimeError as error:
        return f"FAIL tree {error}"
    blobs = [e for e in entries if e["type"] == "blob"]
    first = [e for e in blobs if any(e["path"].endswith(p) for p in PRIORITY) or any(c.search(e["path"]) for c in CONFIG)]
    # Every font, uncapped. scanner-core's snapshot path (flagrix-scanner-core
    # PR #15) magic-checks every font as the archive streams, where the
    # per-file path stopped at 10. A font the mirror lacks is missing from the
    # synthesized tarball, falls through to a per-file read that 404s offline,
    # and shows up as `fetch-failed` (eslint has 33 fonts, next.js 50).
    fonts = [e for e in blobs if e["path"].lower().endswith(FONTS)]
    # Every scannable blob, with no cap and no ordering. The mirror holds a
    # superset of anything the scanner could select, so it has no selection
    # logic of its own to drift out of step. The previous "first 320 in tree
    # order" was a different selection from the engine's (sortByPriority, top
    # 200), and the two diverged sharply once 0.7.0 began reading build
    # scripts first: noisy-node scanned 225 files through the API and 34 from
    # the mirror. Blob sizes are not known until a blob is fetched, so the
    # engine's own 1MB limit is applied when it reads, not here.
    source = [e for e in blobs if any(e["path"].endswith(x) for x in SCANNABLE)]
    # Every file named like a git hook: one becomes a hook when a package.json
    # points core.hooksPath at its folder, which only the scan itself knows.
    hooks = [e for e in blobs if e["path"].rsplit("/", 1)[-1] in GIT_HOOK_NAMES]
    want = {e["sha"] for e in first + fonts + source + hooks}
    # Re-selecting an existing mirror fetches only what it does not hold yet.
    have_now = present(d)
    err = fetch_blobs(d, {oid for oid in want if oid not in have_now})
    if err:
        return "FAIL blobs " + err
    write_tree(d, sha, entries)
    return f"ok {len(blobs)} blobs, {len(want)} selected"


def list_tree(d, sha):
    """The commit's tree in the GitHub "git/trees?recursive=1" shape.

    NUL-delimited, because without `-z` git quotes any path holding a
    non-ASCII byte (`"vault-caf\\303\\251.yml"`, quotes included). Those
    paths then matched no extension, here or in the engine: 48 of them across
    13 repositories, scannable ones among them, were neither fetched nor read.
    `mode` is kept as GitHub serves it, so a symlink (120000) stays one.
    """
    r = subprocess.run(["git", "-C", d, "ls-tree", "-r", "-t", "-z", "--full-tree", sha],
                       capture_output=True, env={**os.environ, "GIT_NO_LAZY_FETCH": "1"})
    if r.returncode:
        # A missing or corrupt tree object can still print part of a listing.
        raise RuntimeError(f"git ls-tree failed in {d}: {r.stderr.decode('utf-8', 'replace')[-200:]}")
    entries = []
    for record in r.stdout.split(b"\0"):
        if not record:
            continue
        meta, path = record.split(b"\t", 1)
        mode, typ, oid = meta.decode().split()
        if typ == "commit":
            continue  # submodule
        entries.append({"path": path.decode("utf-8", "replace"), "mode": mode, "type": typ, "sha": oid})
    return entries


def write_tree(d, sha, entries):
    """Record sizes for every blob present locally (the scanner's size limits need them)."""
    sizes = present(d)
    for e in entries:
        if e["type"] == "blob" and e["sha"] in sizes:
            e["size"] = sizes[e["sha"]]
    json.dump(
        {"sha": sha, "truncated": False, "selection": selection_fingerprint(), "tree": entries},
        open(os.path.join(d, "tree.json"), "w"),
    )


def run_closure(repos):
    """One closure round: the `[repo, path]` pairs the engine read and the mirror lacks."""
    r = subprocess.run(
        ["node", "--import", "./benchmark/offline/gitmock.mjs", "benchmark/offline/closure.mjs", *repos],
        cwd=PROJECT, capture_output=True, text=True,
    )
    if r.returncode:
        sys.exit(f"closure: the engine scan failed (exit {r.returncode}); is `npm ci` done?\n{r.stderr[-2000:]}")
    return json.loads(r.stdout.strip().splitlines()[-1])


def close_over_engine(targets):
    """Fetch every file the installed engine reads on either reader, to a fixed point.

    The static selection above only covers what the engine picks from a file
    listing. It also reads files it finds by reading others: the packages a
    pnpm-workspace.yaml lists, the script a SKILL.md tells an agent to run,
    a hook's imports, the `bin/` file an install hook calls, a JSON file a
    config names. Each of those reads failed offline, and the engine scores a
    failed read as missing coverage, so the offline run measured less than an
    API-backed one with nothing failing to say so: 137 such reads on the
    v0.14.1 release run. A Python port of one resolver used to live here and
    had drifted; asking the engine itself cannot.

    `closure.json` records the inputs the last complete closure ran with, so
    a restored cache skips it until the engine, the rules, the selection or
    the corpus changes. Rebuilding any one repository removes it too
    (`invalidate_closure`), since that drops the blobs only the closure had
    fetched for it.
    """
    marker = CLOSURE_MARKER
    key = {"selection": selection_fingerprint(), **closure_inputs(), "targets": sorted(f"{r}@{s}" for r, s in targets.items())}
    if os.path.exists(marker) and json.load(open(marker)) == key:
        print("closure: cached", flush=True)
        return
    if os.path.exists(marker):
        os.remove(marker)
    pending = []  # every repo on the first round
    total = 0
    for round_no in range(1, CLOSURE_ROUNDS + 1):
        misses = run_closure(pending)
        if not misses:
            json.dump(key, open(marker, "w"), indent=1, sort_keys=True)
            print(f"closure: complete after {round_no} round(s), {total} blob(s) fetched", flush=True)
            return
        by_repo = {}
        for repo, path in misses:
            by_repo.setdefault(repo, set()).add(path)
        for repo, paths in sorted(by_repo.items()):
            d = repo_dir(repo)
            tree = json.load(open(os.path.join(d, "tree.json")))
            shas = {e["sha"] for e in tree["tree"] if e["type"] == "blob" and e["path"] in paths}
            err = fetch_blobs(d, shas)
            if err:
                sys.exit(f"closure: {repo}: FAIL blobs {err}")
            write_tree(d, tree["sha"], tree["tree"])
            total += len(shas)
            print(f"closure: round {round_no}: {repo} +{len(shas)} ({', '.join(sorted(paths)[:3])}{', ...' if len(paths) > 3 else ''})", flush=True)
        # Only a repo that gained files can read anything new next round.
        pending = sorted(by_repo)
    sys.exit(f"closure: still finding new reads after {CLOSURE_ROUNDS} rounds")


if __name__ == "__main__":
    if "--fingerprint" in sys.argv:
        main_fingerprint()
        sys.exit(0)
    lock = json.load(open(os.path.join(HERE, "..", "corpus.lock.json")))
    targets = {}
    failed = False
    for sample in lock["samples"]:
        target = sample["target"]
        if target["kind"] != "github":
            continue
        targets[target["repo"]] = target["ref"]
        try:
            status = mirror(target["repo"], target["ref"])
        except RuntimeError as error:
            status = f"FAIL {error}"
        failed |= status.startswith("FAIL")
        print(target["repo"], status, flush=True)
    if failed:
        sys.exit("mirror: some repositories failed to fetch")
    close_over_engine(targets)
