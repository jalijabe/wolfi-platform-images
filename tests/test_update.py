"""The update bot: newer Wolfi packages and upstream releases past the cooldown,
applied consistently across recipes, tags and pins. Offline: the Wolfi index
and GitHub are fakes; edits go to a copy of the repository's recipes."""

from __future__ import annotations

import datetime as dt
import io
import json
import shutil
import tarfile
from pathlib import Path
from typing import Any

import pytest
import yaml

from imagefactory.factory import RELEASE_API, Catalog, lint, load_catalog, next_tag, revision_problems
from imagefactory.status import WOLFI_INDEX
from imagefactory.update import REBUILD_DAYS, Change, apply, plan, summary, tag_commit
from tests.versions import github_sources, newer, older, package, tag, upstream

REPO = Path(__file__).resolve().parents[1]
NOW = dt.datetime(2026, 12, 20, tzinfo=dt.UTC)
OLD = int((NOW - dt.timedelta(days=20)).timestamp())  # past the cooldown
NEW = int((NOW - dt.timedelta(days=3)).timestamp())  # inside it
C1, C2 = "1" * 40, "2" * 40
# The real recipes' current versions, and newer ones for the fake feeds to offer.
HAPROXY = package("haproxy")
HAPROXY_NEXT = newer(HAPROXY, by=3)  # e.g. 3.4.7-r1 -> 3.4.10-r0: numeric, not lexical, ordering
SPIRE = upstream("spire-server")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    for d in ("apko", "melange"):
        shutil.copytree(REPO / d, tmp_path / d)
    shutil.copy(REPO / "images.yaml", tmp_path / "images.yaml")
    return tmp_path


def apkindex(*entries: tuple[str, str, int]) -> bytes:
    text = "\n\n".join(f"P:{p}\nV:{v}\nt:{t}" for p, v, t in entries) + "\n"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        data = text.encode()
        info = tarfile.TarInfo("APKINDEX")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def current_index() -> list[tuple[str, str, int]]:
    """Every package the recipes pin, at exactly the pinned version: no updates."""
    out = []
    for recipe in (REPO / "apko").glob("*.yaml"):
        for p in yaml.safe_load(recipe.read_text())["contents"]["packages"]:
            name, _, ver = str(p).partition("=")
            if not name.endswith("-src"):
                out.append((name, ver, OLD - 86400))
    return out


def gh_release(tag: str, days_ago: int, **kw: Any) -> dict[str, Any]:
    when = (NOW - dt.timedelta(days=days_ago)).isoformat().replace("+00:00", "Z")
    return {"tag_name": tag, "published_at": when, "draft": False, "prerelease": False, **kw}


class Feed:
    def __init__(self, index: list[tuple[str, str, int]], releases: dict[str, list[dict[str, Any]]]) -> None:
        self.index, self.releases = index, releases
        self.refs: dict[str, dict[str, Any]] = {}

    def __call__(self, url: str) -> bytes:
        if url == WOLFI_INDEX:
            return apkindex(*self.index)
        if "/releases?" in url:
            repo = url.split("/repos/", 1)[1].split("/releases", 1)[0]
            return json.dumps(self.releases.get(repo, [])).encode()
        if "/git/" in url:
            return json.dumps({"object": self.refs[url]}).encode()
        raise AssertionError(url)


def base(path: str) -> str | None:
    f = REPO / path
    return f.read_text() if f.is_file() else None


def consistent(repo: Path, after: Catalog) -> None:
    """Pins, tags and annotations agree (bar the lock, which `task images:lock`
    refreshes next), and every image whose contents changed has a new tag."""
    assert [p for p in lint(repo, after) if "is stale" not in p] == []
    assert revision_problems(repo, after, base) == []


def unchanged_releases() -> dict[str, list[dict[str, Any]]]:
    """Every source build's upstream at exactly the pinned release."""
    return {repo: [gh_release(f"v{version}", 40)] for repo, version in github_sources().items()}


def test_nothing_newer_means_no_changes(repo: Path) -> None:
    assert (
        plan(repo, load_catalog(repo / "images.yaml"), Feed(current_index(), unchanged_releases()), NOW) == []
    )


def test_a_newer_main_package_moves_the_tag_and_annotation(repo: Path) -> None:
    feed = Feed([*current_index(), ("haproxy-3.4-nocaps", HAPROXY_NEXT, OLD)], unchanged_releases())
    cat = load_catalog(repo / "images.yaml")
    changes = plan(repo, cat, feed, NOW)
    assert [(c.kind, c.package, c.old, c.new, c.images) for c in changes] == [
        ("wolfi", "haproxy-3.4-nocaps", HAPROXY, HAPROXY_NEXT, ("haproxy",))
    ]
    apply(repo, cat, changes)
    recipe = (repo / "apko/haproxy.yaml").read_text()
    assert f"haproxy-3.4-nocaps={HAPROXY_NEXT}" in recipe
    assert f"org.opencontainers.image.version: {HAPROXY_NEXT}-1" in recipe
    assert "# HAProxy from Wolfi packages." in recipe  # comments kept
    after = load_catalog(repo / "images.yaml")
    assert after.images["haproxy"]["tag"] == f"{HAPROXY_NEXT}-1"  # a new package: image revision 1
    assert after.images["spire-server"]["tag"] == tag("spire-server")
    consistent(repo, after)


def test_a_newer_base_package_rebuilds_every_image_under_its_next_revision(repo: Path) -> None:
    feed = Feed([*current_index(), ("ca-certificates-bundle", "20261201-r0", OLD)], unchanged_releases())
    cat = load_catalog(repo / "images.yaml")
    changes = plan(repo, cat, feed, NOW)
    assert {c.file for c in changes} == {f"apko/{n}.yaml" for n in cat.images}
    assert sorted(i for c in changes for i in c.images) == sorted(cat.images)
    apply(repo, cat, changes)
    after = load_catalog(repo / "images.yaml")
    for n in cat.images:
        recipe = (repo / f"apko/{n}.yaml").read_text()
        assert "ca-certificates-bundle=20261201-r0" in recipe
        # Same main package, new contents: the next image revision, so publishing
        # builds it instead of reusing the image already under the old tag.
        assert after.images[n]["tag"] == next_tag(tag(n))
        assert f"org.opencontainers.image.version: {next_tag(tag(n))}" in recipe
    consistent(repo, after)


def test_an_image_takes_one_new_tag_however_many_changes_touch_it(repo: Path) -> None:
    feed = Feed(
        [
            *current_index(),
            ("ca-certificates-bundle", "20261201-r0", OLD),
            ("haproxy-3.4-nocaps", HAPROXY_NEXT, OLD),
        ],
        unchanged_releases(),
    )
    cat = load_catalog(repo / "images.yaml")
    changes = [c for c in plan(repo, cat, feed, NOW) if c.file == "apko/haproxy.yaml"]
    assert len(changes) == 2
    apply(repo, cat, changes)
    assert load_catalog(repo / "images.yaml").images["haproxy"]["tag"] == f"{HAPROXY_NEXT}-1"


@pytest.mark.parametrize(
    "extra",
    [
        ("haproxy-3.4-nocaps", HAPROXY_NEXT, NEW),  # inside the cooldown
        ("haproxy-3.4-nocaps", older(HAPROXY), OLD),  # older: never downgrade
        ("haproxy-3.2", "3.2.30-r0", OLD),  # another stream: not ours
    ],
)
def test_no_change_inside_the_cooldown_or_downward(repo: Path, extra: tuple[str, str, int]) -> None:
    feed = Feed([*current_index(), extra], unchanged_releases())
    assert plan(repo, load_catalog(repo / "images.yaml"), feed, NOW) == []


def test_a_newer_upstream_release_updates_the_source_build_and_every_image(repo: Path) -> None:
    nxt = newer(SPIRE, by=2)
    rels = unchanged_releases()
    rels["spiffe/spire"] = [
        gh_release(f"v{SPIRE}", 40),
        gh_release(f"v{nxt}", 20),
        gh_release(f"v{newer(SPIRE, 'minor')}", 5),  # inside the cooldown
        gh_release(f"v{newer(SPIRE, 'minor', 2)}-rc1", 20, prerelease=True),
    ]
    feed = Feed(current_index(), rels)
    base = "https://api.github.com/repos/spiffe/spire/git"
    feed.refs[f"{base}/ref/tags/v{nxt}"] = {"type": "tag", "sha": C2}  # annotated: peeled
    feed.refs[f"{base}/tags/{C2}"] = {"type": "commit", "sha": C1}
    cat = load_catalog(repo / "images.yaml")
    (change,) = plan(repo, cat, feed, NOW)
    assert (change.kind, change.package, change.old, change.new, change.commit) == (
        "source", "spire-server-src", SPIRE, nxt, C1,
    )  # fmt: skip
    assert change.images == ("spire-server", "spire-agent")
    apply(repo, cat, [change])
    m = yaml.safe_load((repo / "melange/spire.yaml").read_text())
    assert m["package"]["version"] == nxt
    assert m["package"]["epoch"] == 0
    assert m["vars"]["commit"] == C1  # a string, even though this SHA is all digits
    after = load_catalog(repo / "images.yaml")
    assert after.images["spire-server"]["tag"] == f"{nxt}-r0-1"
    assert after.images["spire-agent"]["tag"] == f"{nxt}-r0-1"
    agent = (repo / "apko/spire-agent.yaml").read_text()
    assert f"spire-agent-src={nxt}-r0" in agent
    assert f"org.opencontainers.image.version: {nxt}-r0-1" in agent
    assert lint(repo, after) == []  # pins, tags, annotations and commit all agree
    consistent(repo, after)


def release(days_ago: int, *images: tuple[str, str, bool]) -> dict[str, Any]:
    """A release manifest: (name, tag, reused) per image."""
    when = (NOW - dt.timedelta(days=days_ago)).isoformat(timespec="seconds")
    return {"apiVersion": RELEASE_API, "createdAt": when,
            "images": [{"name": n, "tag": t, "reused": r} for n, t, r in images]}  # fmt: skip


SCM = "spire-controller-manager"


def test_an_image_built_long_ago_is_rebuilt_under_its_next_revision(repo: Path) -> None:
    releases = [
        release(REBUILD_DAYS + 2, (SCM, tag(SCM), False)),  # built then...
        release(3, (SCM, tag(SCM), True)),  # ...and only reused since
        release(5, ("haproxy", tag("haproxy"), False)),  # recent: not due
    ]
    cat = load_catalog(repo / "images.yaml")
    changes = plan(repo, cat, Feed(current_index(), unchanged_releases()), NOW, releases)
    built = (NOW - dt.timedelta(days=REBUILD_DAYS + 2)).date().isoformat()
    assert changes == [Change("rebuild", f"apko/{SCM}.yaml", "", tag(SCM), next_tag(tag(SCM)), built, (SCM,))]
    apply(repo, cat, changes)
    after = load_catalog(repo / "images.yaml")
    assert after.images[SCM]["tag"] == next_tag(tag(SCM))
    assert after.images["haproxy"]["tag"] == tag("haproxy")
    consistent(repo, after)


@pytest.mark.parametrize(
    "releases",
    [
        [],  # no manifests: nothing to measure
        [release(REBUILD_DAYS - 1, (SCM, tag(SCM), False))],  # not yet due
        [release(REBUILD_DAYS + 9, (SCM, tag(SCM), True))],  # reused, never built under this tag here
        [release(REBUILD_DAYS + 9, (SCM, next_tag(tag(SCM)), False))],  # another tag
    ],
)
def test_no_rebuild_before_it_is_due_or_for_an_unpublished_tag(
    repo: Path, releases: list[dict[str, Any]]
) -> None:
    cat = load_catalog(repo / "images.yaml")
    assert plan(repo, cat, Feed(current_index(), unchanged_releases()), NOW, releases) == []


def test_an_image_already_rebuilt_for_an_update_gets_no_rebuild_row(repo: Path) -> None:
    feed = Feed([*current_index(), ("haproxy-3.4-nocaps", HAPROXY_NEXT, OLD)], unchanged_releases())
    releases = [release(REBUILD_DAYS + 2, ("haproxy", tag("haproxy"), False))]
    changes = plan(repo, load_catalog(repo / "images.yaml"), feed, NOW, releases)
    assert [c.kind for c in changes] == ["wolfi"]


def test_tag_commit_refuses_a_bad_sha() -> None:
    def fetch(url: str) -> bytes:
        return json.dumps({"object": {"type": "commit", "sha": "nope"}}).encode()

    with pytest.raises(ValueError, match="unexpected commit"):
        tag_commit("o/r", "v1", fetch)


def test_summary_lists_changes_and_asks_for_source_review() -> None:
    change = Change("source", "melange/spire.yaml", "spire-server-src", "1.15.5", "1.15.7", "2026-11-30",
                    ("spire-server",), commit=C1, source="spiffe/spire")  # fmt: skip
    text = summary([change])
    assert "| source | `melange/spire.yaml` | `spire-server-src` | 1.15.5 | 1.15.7 (`111111111111`)" in text
    assert "go/bump" in text
    assert "nothing is published unless all of it passes" in text
    assert "rebuilt under a new tag" in text
    assert "freshness policy" not in text
    assert summary([]).startswith("No updates")


def test_summary_explains_a_rebuild() -> None:
    change = Change("rebuild", f"apko/{SCM}.yaml", "", "0.8.1-r0-1", "0.8.1-r0-2", "2026-11-16", (SCM,))
    text = summary([change])
    assert f"| rebuild | `apko/{SCM}.yaml` | — | 0.8.1-r0-1 | 0.8.1-r0-2 | 2026-11-16 | {SCM} |" in text
    assert "30-day freshness policy" in text
    assert "go/bump" not in text
