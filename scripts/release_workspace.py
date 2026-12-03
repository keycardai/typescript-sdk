#!/usr/bin/env python3
"""Plan workspace releases from scoped commits and the ranges in release tags."""

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from functools import partial
from pathlib import Path

from bump_package import bump_package, get_configured_version, pull_branch
from changelog import discover_workspace_packages, run_command


LEGACY_PACKAGES = {"keycardai-mcp", "keycardai-sdk"}
SDK_MCP_EDGE = ("@keycardai/sdk", "@keycardai/mcp")
DEPENDENCY_FIELDS = ("dependencies", "optionalDependencies", "peerDependencies", "devDependencies")
WORKSPACE_OPERATORS = {"workspace:^": "^", "workspace:~": "~", "workspace:*": "*"}


def run(*args, cwd=None):
    code, stdout, stderr = run_command(list(args), cwd=cwd)
    if code:
        raise RuntimeError(f"{' '.join(args)} failed: {stderr}")
    return stdout


def workspace_dependencies(manifest, names):
    return {
        name: WORKSPACE_OPERATORS[spec]
        for field in DEPENDENCY_FIELDS
        for name, spec in manifest.get(field, {}).items()
        if name in names and spec in WORKSPACE_OPERATORS
    }


def version_parts(version):
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError(f"Expected a stable workspace version, got {version!r}")
    return tuple(map(int, version.split(".")))


def published_range(operator, version):
    return version if operator == "*" else operator + version


def in_range(operator, floor, candidate):
    old, new = version_parts(floor), version_parts(candidate)
    if new < old:
        return False
    if operator == "^":
        width = next((i + 1 for i, part in enumerate(old) if part), 3)
    else:
        width = 2 if operator == "~" else 3
    return new[:width] == old[:width]


def skip_sdk_release(name, operators, previous, versions, scoped_version):
    sdk, mcp = SDK_MCP_EDGE
    if name != sdk or mcp not in operators or mcp not in previous:
        return False
    operator, floor = previous[mcp]
    mcp_version = versions[mcp]
    old_major, old_minor, _ = version_parts(floor)
    new_major, new_minor, _ = version_parts(mcp_version)
    same_line = old_major == new_major and (new_major != 0 or old_minor == new_minor)
    if same_line or in_range(operator, floor, mcp_version):
        return False
    if scoped_version is not None and version_parts(scoped_version)[0] == new_major:
        return False
    print(
        f"@keycardai/sdk skipped: @keycardai/mcp moved to ^{mcp_version}; "
        "sdk and mcp majors must match (MCP_RELEASES.md), release sdk deliberately",
        file=sys.stderr,
    )
    return True


def dependency_order(packages):
    remaining = {name: set(pkg["dependencies"]) for name, pkg in packages.items()}
    while remaining:
        ready = sorted(name for name, deps in remaining.items() if not deps)
        if not ready:
            raise ValueError(f"Workspace dependency cycle: {', '.join(sorted(remaining))}")
        for name in ready:
            yield name
            del remaining[name]
        for deps in remaining.values():
            deps.difference_update(ready)


def plan_releases(
    packages, previous, next_versions, *, allowed=None, catch_up=True, preview_dependent=None
):
    """Use planned upstream versions so each affected edge is evaluated once."""
    versions = {name: pkg["version"] for name, pkg in packages.items()}
    planned = []
    for name in dependency_order(packages):
        pkg = packages[name]
        if allowed is not None and pkg["package_name"] not in allowed:
            continue
        bumps = {
            dep: published_range(pkg["dependencies"][dep], versions[dep])
            for dep, (operator, floor) in previous.get(name, {}).items()
            if dep in pkg["dependencies"]
            and (catch_up or versions[dep] != packages[dep]["version"])
            and not in_range(operator, floor, versions[dep])
        }
        version = next_versions.get(name)
        increment = "auto"
        if version is None and bumps and preview_dependent is not None:
            version = preview_dependent(pkg)
        if (version is not None or bumps) and skip_sdk_release(
            name, pkg["dependencies"], previous.get(name, {}), versions, version
        ):
            continue
        if version is None and bumps:
            major, minor, patch = version_parts(pkg["version"])
            version = f"{major}.{minor}.{patch + 1}"
            increment = "patch"
        if version is not None:
            versions[name] = version
            planned.append({
                "package_name": pkg["package_name"],
                "package_dir": pkg["package_dir"],
                "version": version,
                "increment": increment,
                "dependency_bumps": bumps,
            })
    return planned


def load_workspace():
    packages = {}
    manifests = {}
    for pkg in discover_workspace_packages():
        path = Path(pkg["package_dir"]) / "package.json"
        if not path.exists():
            continue
        manifest = json.loads(path.read_text())
        name = manifest["name"]
        manifests[name] = manifest
        packages[name] = {**pkg, "manifest_path": path.as_posix(), "version": manifest["version"]}
    for name, pkg in packages.items():
        pkg["dependencies"] = workspace_dependencies(manifests[name], packages)
    return packages


def historical_ranges(packages, tags):
    """Reconstruct the pnpm ranges from the same snapshots used by npm publish."""
    previous = {}
    for name, pkg in packages.items():
        tag = f"{pkg['version']}-{pkg['package_name']}"
        if tag not in tags or not pkg["dependencies"]:
            continue
        old = json.loads(run("git", "show", f"{tag}:{pkg['manifest_path']}"))
        previous[name] = {}
        for dep, operator in workspace_dependencies(old, pkg["dependencies"]).items():
            dep_manifest = json.loads(run("git", "show", f"{tag}:{packages[dep]['manifest_path']}"))
            previous[name][dep] = (operator, dep_manifest["version"])
    return previous


def next_version(package, tags, increment="auto"):
    version = package["version"]
    tag = f"{version}-{package['package_name']}"
    if tag not in tags:
        # Let bump_package recover a merged bump whose tag was not pushed.
        headline = f"bump: {package['package_name']} → {version}"
        if run("git", "log", "--fixed-strings", f"--grep={headline}", "--format=%H", "-1", "HEAD"):
            return version
    command = ["cz", "bump", "--get-next", "--yes"]
    if increment != "auto":
        command += ["--increment", increment.upper(), "--allow-no-commit"]
    code, stdout, stderr = run_command(command, cwd=package["package_dir"])
    if code and ("[NO_COMMITS_TO_BUMP]" in stderr or "[NO_COMMITS_FOUND]" in stderr):
        return None
    if code:
        raise RuntimeError(f"Cannot preview {package['package_name']}: {stderr}")
    version_parts(stdout)
    return stdout


def wait_for_publish(name, version, timeout=900):
    deadline = time.monotonic() + timeout
    url = f"https://registry.npmjs.org/{name}/{version}"
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            with urllib.request.urlopen(url, timeout=min(10, remaining)):
                return
        except (urllib.error.URLError, TimeoutError):
            pass
        print("Waiting for the release to appear on npm...", flush=True)
        if (remaining := deadline - time.monotonic()) > 0:
            time.sleep(min(15, remaining))
    raise RuntimeError(f"{name}@{version} did not appear on npm; check the npm publish workflow")


def prepare_release(releases, packages, tags, previous):
    """Claim the first untagged release regardless of which matrix slot starts."""
    members = {pkg["package_name"]: name for name, pkg in packages.items()}
    versions = {name: pkg["version"] for name, pkg in packages.items()}
    published = set()
    for release in releases:
        name = release["package_name"]
        npm_name = members[name]
        version = versions[npm_name]
        if version_parts(version) < version_parts(release["version"]) or f"{version}-{name}" not in tags:
            operators = packages[npm_name]["dependencies"]
            scoped_version = release["version"] if release["increment"] == "auto" else None
            if skip_sdk_release(npm_name, operators, previous.get(npm_name, {}), versions, scoped_version):
                continue
            relevant = published | release["dependency_bumps"].keys()
            bumps = {
                dep: published_range(operators[dep], versions[dep])
                for dep, (operator, floor) in previous.get(npm_name, {}).items()
                if dep in relevant and dep in operators and not in_range(operator, floor, versions[dep])
            }
            return {**release, "dependency_bumps": bumps}
        # Bump PRs check the published floors before merging.
        wait_for_publish(npm_name, version)
        published.add(npm_name)
    return None


def execute_release(release, target_branch):
    name, directory = release["package_name"], release["package_dir"]
    if not bump_package(
        name, directory, target_branch=target_branch,
        increment=release.get("forced_increment"),
        dependency_bumps=release["dependency_bumps"],
    ):
        raise SystemExit(f"Release failed for {name}")
    actual_version = get_configured_version(directory)
    if actual_version is None or version_parts(actual_version) < version_parts(release["version"]):
        raise SystemExit(
            f"{name}: planned {release['version']}, got {actual_version}; rerun to refresh the plan"
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-branch", default="main")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--plan", action="store_true")
    mode.add_argument("--prepare-release", type=json.loads, metavar="PLAN_JSON")
    mode.add_argument("--execute-release", type=json.loads, metavar="RELEASE_JSON")
    parser.add_argument("--package-name")
    parser.add_argument("--package-dir")
    parser.add_argument("--increment", choices=("auto", "major", "minor", "patch"), default="auto")
    args = parser.parse_args()
    if bool(args.package_name) != bool(args.package_dir) or (args.increment != "auto" and not args.package_name):
        parser.error("a single-package bump requires both --package-name and --package-dir")
    if args.execute_release is not None:
        execute_release(args.execute_release, args.target_branch)
        return
    if not args.dry_run:
        with redirect_stdout(sys.stderr):
            if not pull_branch(args.target_branch):
                raise SystemExit(1)
    packages = load_workspace()
    tags = set(run("git", "tag", "--merged", "HEAD").splitlines())
    if args.prepare_release is not None:
        with redirect_stdout(sys.stderr):
            release = prepare_release(args.prepare_release, packages, tags, historical_ranges(packages, tags))
        print(json.dumps(release))
        return
    allowed = LEGACY_PACKAGES.copy() if args.target_branch == "release/mcp-v1" else None
    if args.package_name:
        selected = {
            name for name, pkg in packages.items()
            if (pkg["package_name"], pkg["package_dir"]) == (args.package_name, args.package_dir)
        }
        if not selected:
            parser.error("--package-name and --package-dir must identify a workspace package")
        if allowed is not None:
            allowed.add(args.package_name)
    else:
        selected = {name for name, pkg in packages.items() if allowed is None or pkg["package_name"] in allowed}
    versions = {
        name: version
        for name in sorted(selected)
        if (version := next_version(packages[name], tags, args.increment)) is not None
    }
    releases = plan_releases(
        packages, historical_ranges(packages, tags), versions,
        allowed=allowed, catch_up=not args.package_name,
        preview_dependent=partial(next_version, tags=tags) if args.package_name else None,
    )
    if args.increment != "auto":
        for release in releases:
            if release["package_name"] == args.package_name:
                release["forced_increment"] = args.increment
    if args.dry_run:
        for release in releases:
            name = release["package_name"]
            bumps = ", ".join(f"{dep}: {spec}" for dep, spec in release["dependency_bumps"].items())
            print(f"{name} -> {release['version']}" + (f" ({bumps})" if bumps else ""))
        return
    print(json.dumps(releases))


if __name__ == "__main__":
    main()
