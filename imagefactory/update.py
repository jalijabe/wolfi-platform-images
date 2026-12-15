"""Propose updates: newer Wolfi packages and upstream source releases, each past
the 14-day cooldown, and rebuilds that keep every published image fresh.

- **Wolfi packages.** Every package pinned in an apko recipe (``name=version``)
  is compared with the newest build of that package in Wolfi's index that is
  at least 14 days old.
- **Source builds.** Every melange recipe's upstream (its ``git-checkout``
  repository) is compared with the newest GitHub release at least 14 days old
  (no drafts or prereleases). An update sets the version, resets the epoch,
  pins ``expected-commit`` to the release tag's commit, and moves the apko pins
  of the built packages in every image that installs them.
- **Rebuilds.** An image whose published build is ``REBUILD_DAYS`` old (from
  the release manifests) is rebuilt, a week before the status page's 30-day
  freshness policy would flag it.

Every image a change touches gets a new tag (``factory.next_tag``): revision 1
of its new main package version, or else the next image revision. So a base
package update or a rebuild is published, not skipped as already published.

``plan`` lists what would change; ``apply`` edits the files in place, keeping
their comments and layout. Re-locking the Wolfi-only recipes (``task
images:lock``), the build, the CVE gate and the functional tests then decide
whether the update is good: the update workflow opens a pull request and runs
CI on it, and nothing is published unless all of that passes.

Usage: python -m imagefactory.update [--apply] [--summary out.md]
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml

from imagefactory.factory import Catalog, _pins, load_catalog, next_tag, package_version
from imagefactory.status import (
    COOLDOWN,
    FRESH_DAYS,
    WOLFI_INDEX,
    github_upstream,
    http_get,
    parse_apkindex,
    read_releases,
    version_key,
)

Fetch = Callable[[str], bytes]
REBUILD_DAYS = FRESH_DAYS - 7  # a week to review, merge and publish before a build counts as stale


@dataclass(frozen=True)
class Change:
    kind: str  # "wolfi", "source" or "rebuild"
    file: str  # the recipe edited (apko for wolfi and rebuild, melange for source)
    package: str  # empty for a rebuild
    old: str  # rebuild: the image's current tag
    new: str  # rebuild: its next tag
    released: str  # date the new version was built or released; rebuild: when the image was built
    images: tuple[str, ...]  # images rebuilt (each under a new tag) for this change
    commit: str = ""  # source builds: the release tag's commit
    source: str = ""  # source builds: owner/repo


# ---------------------------------------------------------------- detect


def _recipes(catalog: Catalog) -> dict[str, list[str]]:
    """apko recipe -> the images built from it."""
    out: dict[str, list[str]] = {}
    for name, meta in catalog.images.items():
        out.setdefault(meta["recipe"], []).append(name)
    return out


def wolfi_updates(
    root: Path, catalog: Catalog, index: dict[str, list[tuple[str, int]]], now: dt.datetime
) -> list[Change]:
    cutoff = (now - COOLDOWN).timestamp()
    changes = []
    for recipe, images in sorted(_recipes(catalog).items()):
        cfg = yaml.safe_load((root / recipe).read_text())
        for pkg, ver in _pins(cfg).items():
            if pkg.endswith("-src") or not ver:
                continue  # our own source-built packages follow their upstream release
            builds = [(v, t) for v, t in index.get(pkg, []) if t <= cutoff]
            if not builds:
                continue
            latest, built = max(builds, key=lambda b: version_key(b[0]))
            if version_key(latest) <= version_key(ver):
                continue
            date = dt.datetime.fromtimestamp(built, dt.UTC).date().isoformat()
            changes.append(Change("wolfi", recipe, pkg, ver, latest, date, tuple(images)))
    return changes


def _checkout(melange: dict[str, Any]) -> dict[str, Any]:
    step = next(s for s in melange.get("pipeline", []) if s.get("uses") == "git-checkout")
    with_: dict[str, Any] = step["with"]
    return with_


def tag_commit(repo: str, tag: str, fetch: Fetch) -> str:
    """The commit a release tag points at (peeling annotated tags)."""
    ref = json.loads(fetch(f"https://api.github.com/repos/{repo}/git/ref/tags/{tag}"))["object"]
    while ref["type"] == "tag":
        ref = json.loads(fetch(f"https://api.github.com/repos/{repo}/git/tags/{ref['sha']}"))["object"]
    sha: str = ref["sha"]
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError(f"{repo}@{tag}: unexpected commit {sha!r}")
    return sha


def source_updates(root: Path, catalog: Catalog, fetch: Fetch, now: dt.datetime) -> list[Change]:
    by_package: dict[str, list[str]] = {}
    for name, meta in catalog.images.items():
        if "package" in meta:
            by_package.setdefault(meta["package"], []).append(name)
    changes = []
    for pkg_file, images in sorted(by_package.items()):
        m = yaml.safe_load((root / pkg_file).read_text())
        co = _checkout(m)
        repo = re.sub(r"^https://github\.com/|\.git$", "", str(co["repository"]))
        ours = str(m["package"]["version"])
        releases = json.loads(fetch(f"https://api.github.com/repos/{repo}/releases?per_page=50"))
        up = github_upstream(repo, ours, releases, now)
        if up.current or up.latest is None:
            continue
        tag = str(co["tag"]).replace("${{package.version}}", up.latest)
        changes.append(
            Change(
                "source",
                pkg_file,
                str(m["package"]["name"]),
                ours,
                up.latest,
                up.latest_date or "",
                tuple(images),
                commit=tag_commit(repo, tag, fetch),
                source=repo,
            )
        )
    return changes


def built_at(releases: Sequence[dict[str, Any]], image: str, tag: str) -> dt.datetime | None:
    """When the image published under ``tag`` was built: the earliest release
    manifest that built (did not reuse) it. None if none did."""
    times = [
        dt.datetime.fromisoformat(str(rel["createdAt"]).replace("Z", "+00:00"))
        for rel in releases
        for img in rel.get("images", [])
        if img.get("name") == image and str(img.get("tag")) == tag and not img.get("reused")
    ]
    return min(times) if times else None


def rebuilds_due(
    catalog: Catalog, releases: Sequence[dict[str, Any]], now: dt.datetime, skip: set[str]
) -> list[Change]:
    """Images built ``REBUILD_DAYS`` or more ago, except those in ``skip``
    (already rebuilt for another change). An image never published under its
    tag is built by the next publish anyway."""
    changes = []
    for name, meta in catalog.images.items():
        tag = str(meta["tag"])
        built = built_at(releases, name, tag)
        if name in skip or built is None or now - built < dt.timedelta(days=REBUILD_DAYS):
            continue
        changes.append(
            Change("rebuild", meta["recipe"], "", tag, next_tag(tag), built.date().isoformat(), (name,))
        )
    return changes


def plan(
    root: Path,
    catalog: Catalog,
    fetch: Fetch = http_get,
    now: dt.datetime | None = None,
    releases: Sequence[dict[str, Any]] = (),
) -> list[Change]:
    now = now or dt.datetime.now(dt.UTC)
    index = parse_apkindex(fetch(WOLFI_INDEX))
    changes = wolfi_updates(root, catalog, index, now) + source_updates(root, catalog, fetch, now)
    touched = {i for c in changes for i in c.images}
    return changes + rebuilds_due(catalog, releases, now, touched)


# ---------------------------------------------------------------- apply


def _sub_once(text: str, pattern: str, repl: str, where: str) -> str:
    new, n = re.subn(pattern, repl, text, count=1, flags=re.M)
    if n != 1:
        raise ValueError(f"{where}: expected exactly one match for {pattern!r}")
    return new


def _set_tag(images_yaml: str, image: str, old: str, new: str) -> str:
    """Change one image's `tag:` in images.yaml, keeping the file's layout."""
    block = re.search(rf"^  {re.escape(image)}:\n((?:    .*\n|\s*#.*\n|\n)*)", images_yaml, re.M)
    if block is None:
        raise ValueError(f"images.yaml: no entry for {image}")
    body = block.group(1)
    fixed = _sub_once(body, rf"^(    tag: ){re.escape(old)}$", rf"\g<1>{new}", f"images.yaml {image}")
    return images_yaml[: block.start(1)] + fixed + images_yaml[block.end(1) :]


def _set_pin(recipe_text: str, pkg: str, old: str, new: str, where: str) -> str:
    return _sub_once(
        recipe_text, rf"^(\s*-\s*){re.escape(pkg)}={re.escape(old)}$", rf"\g<1>{pkg}={new}", where
    )


def _set_annotation(recipe_text: str, old: str, new: str, where: str) -> str:
    return _sub_once(
        recipe_text, rf"^(\s*org\.opencontainers\.image\.version: ){re.escape(old)}$", rf"\g<1>{new}", where
    )


def apply(root: Path, catalog: Catalog, changes: Sequence[Change]) -> None:
    # Image -> its main package's new version, or None: same package, next image revision.
    moved: dict[str, str | None] = {}
    for c in changes:
        if c.kind == "rebuild":
            for image in c.images:
                moved.setdefault(image, None)
            continue
        if c.kind == "wolfi":
            path = root / c.file
            path.write_text(_set_pin(path.read_text(), c.package, c.old, c.new, c.file))
            for image in c.images:
                if package_version(catalog.images[image]["tag"]) == c.old:
                    moved[image] = c.new  # the main package
                else:
                    moved.setdefault(image, None)
            continue
        # A source build: version, epoch and commit in the melange recipe...
        mpath = root / c.file
        m = yaml.safe_load(mpath.read_text())
        old_full, new_full = f"{c.old}-r{m['package']['epoch']}", f"{c.new}-r0"
        names = [m["package"]["name"]] + [s["name"] for s in m.get("subpackages", [])]
        old_commit = str(_checkout(m)["expected-commit"]).replace(
            "${{vars.commit}}", str(m.get("vars", {}).get("commit", ""))
        )
        mtext = mpath.read_text()
        mtext = _sub_once(mtext, rf'^(  version: )"?{re.escape(c.old)}"?$', rf'\g<1>"{c.new}"', c.file)
        mtext = _sub_once(mtext, r"^(  epoch: )\d+$", r"\g<1>0", c.file)
        # Quoted: an all-digit SHA would otherwise be read as a number.
        mtext = _sub_once(
            mtext, rf'^(\s*(?:commit|expected-commit): )"?{old_commit}"?$', rf'\g<1>"{c.commit}"', c.file
        )
        mpath.write_text(mtext)
        # ...then the apko pins of every image installing it.
        for image in c.images:
            recipe = catalog.images[image]["recipe"]
            rpath = root / recipe
            rtext = rpath.read_text()
            for name in names:
                if re.search(rf"^\s*-\s*{re.escape(name)}={re.escape(old_full)}$", rtext, re.M):
                    rtext = _set_pin(rtext, name, old_full, new_full, recipe)
            rpath.write_text(rtext)
            moved[image] = new_full
    # Every image touched gets exactly one new tag, however many changes touched it.
    images_yaml = (root / "images.yaml").read_text()
    for image, package in moved.items():
        old = str(catalog.images[image]["tag"])
        new = next_tag(old, package)
        recipe = catalog.images[image]["recipe"]
        rpath = root / recipe
        rpath.write_text(_set_annotation(rpath.read_text(), old, new, recipe))
        images_yaml = _set_tag(images_yaml, image, old, new)
    (root / "images.yaml").write_text(images_yaml)


# ---------------------------------------------------------------- report


def summary(changes: Sequence[Change]) -> str:
    if not changes:
        return "No updates past the 14-day cooldown.\n"
    lines = [
        "Updates past the 14-day cooldown, found by the update workflow. CI on this pull request builds,",
        "CVE-gates and functionally tests every image; nothing is published unless all of it passes.",
        "",
        "| Kind | Recipe | Package | From | To | Released | Images |",
        "|---|---|---|---|---|---|---|",
    ]
    for c in changes:
        to = c.new + (f" (`{c.commit[:12]}`)" if c.commit else "")
        imgs = ", ".join(c.images) if c.images else "—"
        pkg = f"`{c.package}`" if c.package else "—"
        lines.append(f"| {c.kind} | `{c.file}` | {pkg} | {c.old} | {to} | {c.released} | {imgs} |")
    lines += [
        "",
        "Every image listed is rebuilt under a new tag: revision 1 of a new main package version,",
        "otherwise the next image revision.",
    ]
    if any(c.kind == "rebuild" for c in changes):
        lines.append(
            f"A `rebuild` row is an image built {REBUILD_DAYS} or more days ago (the Released column), "
            f"rebuilt before the {FRESH_DAYS}-day freshness policy flags it."
        )
    if any(c.kind == "source" for c in changes):
        lines += [
            "",
            "Review for source builds (a bot cannot judge these):",
            "- the Go toolchain the new release needs (`go.mod`) against the recipe's `go-*` package;",
            "- `go/bump` entries: drop bumps the release already includes, never downgrade;",
            "- the upstream release notes for changes to flags, defaults or file layout the tests rely on.",
        ]
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="imagefactory.update", description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=Path, default=Path.cwd())
    ap.add_argument("--catalog", type=Path, default=Path("images.yaml"))
    ap.add_argument("--apply", action="store_true", help="edit the recipes, tags and pins in place")
    ap.add_argument("--summary", type=Path, help="write a Markdown summary (the pull request body)")
    ap.add_argument("--json", type=Path, help="write the changes as JSON")
    ap.add_argument(
        "--releases", type=Path, help="directory of release.json manifests (GitHub releases), for rebuilds"
    )
    args = ap.parse_args(argv)
    root = args.root.resolve()
    catalog = load_catalog(args.catalog if args.catalog.is_absolute() else root / args.catalog)
    changes = plan(root, catalog, releases=read_releases(args.releases))
    for c in changes:
        print(f"{c.kind:7} {c.file}: {c.package or ', '.join(c.images)} {c.old} -> {c.new} ({c.released})")
    if not changes:
        print("no updates past the cooldown")
    if args.apply and changes:
        apply(root, catalog, changes)
    if args.summary:
        args.summary.write_text(summary(changes))
    if args.json:
        args.json.write_text(json.dumps([asdict(c) for c in changes], indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
