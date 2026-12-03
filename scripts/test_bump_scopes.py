"""Dry-run tests for the scoped increment classifiers in each package .cz.toml.

Each test builds a throwaway git repo whose config is the real package
``.cz.toml``, replays a synthetic commit history through
``cz bump --dry-run``, and asserts the increment cz derives. The histories
always contain a breaking commit scoped to a *different* package, which must
not influence the target package's version.

Run with:

    python -m unittest discover -s scripts -p "test_*.py"
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

from bump_package import cz_bump_files_only

REPO_ROOT = Path(__file__).resolve().parent.parent

GIT_ENV = {
    "GIT_AUTHOR_NAME": "Test",
    "GIT_AUTHOR_EMAIL": "test@example.com",
    "GIT_COMMITTER_NAME": "Test",
    "GIT_COMMITTER_EMAIL": "test@example.com",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_SYSTEM": os.devnull,
}


def cz_config(package_dir: str) -> dict:
    with (REPO_ROOT / package_dir / ".cz.toml").open("rb") as handle:
        return tomllib.load(handle)["tool"]["commitizen"]


class ScopedBumpHarness(unittest.TestCase):
    """Builds synthetic repos and reports the version cz would bump to."""

    def run_in(self, cwd: Path, command: list[str]) -> str:
        result = subprocess.run(
            command,
            cwd=cwd,
            capture_output=True,
            text=True,
            check=True,
            env={**os.environ, **GIT_ENV},
        )
        return result.stdout

    def create_fixture(
        self, package_dir: str, commits: list[str], base_version: str = "1.2.0"
    ) -> Path:
        """Create a tagged repository with the package's real release config.

        The synthetic repo is pinned to ``base_version`` (the copied config's
        version line is rewritten), tagged with the package's real
        ``tag_format``, so assertions never track real releases and cz only
        considers the commits added afterwards.
        """
        config = cz_config(package_dir)
        version = base_version
        tag = config["tag_format"].replace("${version}", version)

        workdir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, workdir, ignore_errors=True)

        source_config = (REPO_ROOT / package_dir / ".cz.toml").read_text()
        pinned_config = re.sub(
            r'(?m)^version = ".*"$', f'version = "{version}"', source_config
        )
        (workdir / ".cz.toml").write_text(pinned_config)
        template = config.get("template")
        if template:
            shutil.copyfile(REPO_ROOT / package_dir / template, workdir / template)
        (workdir / "package.json").write_text(
            json.dumps({"name": package_dir, "version": version}) + "\n"
        )
        (workdir / "CHANGELOG.md").write_text("# Changelog\n")

        self.run_in(workdir, ["git", "init", "--initial-branch", "main"])
        self.run_in(workdir, ["git", "add", "."])
        self.run_in(workdir, ["git", "commit", "-m", "chore: baseline"])
        self.run_in(workdir, ["git", "tag", tag])

        for message in commits:
            self.run_in(
                workdir,
                ["git", "commit", "--allow-empty", "-m", message],
            )

        return workdir

    def dry_run_version(
        self, package_dir: str, commits: list[str], base_version: str = "1.2.0"
    ) -> str:
        workdir = self.create_fixture(package_dir, commits, base_version)
        stdout = self.run_in(workdir, ["cz", "bump", "--dry-run", "--yes"])
        match = re.search(r"(\d+\.\d+\.\d+)\s*(?:→|->)\s*(\d+\.\d+\.\d+)", stdout)
        self.assertIsNotNone(match, f"could not parse cz output: {stdout}")
        assert match is not None
        return match.group(2)

    def assert_no_bump(self, package_dir: str, commits: list[str]) -> None:
        with self.assertRaises(subprocess.CalledProcessError) as raised:
            self.dry_run_version(package_dir, commits)
        self.assertIn("NO_COMMITS_TO_BUMP", raised.exception.stderr)


class DependencyBumpTests(ScopedBumpHarness):
    def test_dependency_patch_does_not_override_a_new_scoped_feature(self) -> None:
        workdir = self.create_fixture("packages/express", [], base_version="0.12.1")
        self.run_in(workdir, ["git", "commit", "--allow-empty", "-m", "feat(express): add middleware"])

        self.assertEqual(
            cz_bump_files_only(str(workdir), "keycardai-express", allow_no_commit=True),
            "0.13.0",
        )

    def test_dependency_patch_without_scoped_commits(self) -> None:
        workdir = self.create_fixture("packages/express", [], base_version="0.12.1")

        self.assertEqual(
            cz_bump_files_only(str(workdir), "keycardai-express", allow_no_commit=True),
            "0.12.2",
        )


class ChangelogSubjectTests(ScopedBumpHarness):
    def test_unscoped_footer_stays_with_regular_oauth_fix(self) -> None:
        subject = "fix(oauth): restore compatibility (#45)"
        workdir = self.create_fixture(
            "packages/oauth",
            [
                f"{subject}\n\nBREAKING CHANGE: switch to the new client.\n"
                "Update the application configuration.\n"
                "* fix: suppress the squash bullet",
            ],
        )
        output = self.run_in(workdir, ["cz", "changelog", "--dry-run"])
        self.assertEqual(
            output.split("\n## ", 1)[0].rstrip().splitlines(),
            [
                "## Unreleased",
                f"- {subject}",
                "",
                "  switch to the new client.",
                "  Update the application configuration.",
            ],
        )
        bump = self.run_in(workdir, ["cz", "bump", "--dry-run", "--yes"])
        self.assertIn("tag to create: 1.2.1-keycardai-oauth", bump)

    def test_squash_bodies_do_not_become_changelog_entries(self) -> None:
        fix = "fix(mcp): change the default (#43)"
        breaking = "feat(mcp)!: remove the old client (#44)"
        regular = "fix(mcp): restore compatibility (#45)"
        body_breaking = "fix(mcp): retire the legacy adapter (#46)"
        workdir = self.create_fixture(
            "packages/mcp",
            [
                f"{fix}\n\n"
                "fix(mcp): squash body paragraph\n\n"
                "Refs #43\n"
                "Refs SDK-173\n"
                "BREAKING CHANGE(mcp):   use the new default.\n"
                "* fix: squash body bullet\n"
                "---------\n"
                "https://example.com/migrate\n"
                "port: 8080\n\n"
                "This continuation must not render.\n"
                "BREAKING-CHANGE(mcp): regenerate fixtures.\n"
                "BREAKING CHANGE(other): migrate the shared integration.\n\n"
                "Co-authored-by: Test <test@example.com>",
                f"{breaking}\n\nBREAKING CHANGE: migrate the old client.\n"
                "BREAKING CHANGE(keycardai-oauth): Client and AsyncClient reject credential=\n"
                "together with auth=, and a configured credential now authenticates client\n"
                "credentials, code exchange, refresh and impersonation.\n\n"
                "Do not include text outside a footer paragraph.\n"
                "BREAKING CHANGE: update the adapter.\n"
                "-----\n"
                "Do not include text after the separator.\n"
                "BREAKING CHANGE: update the authorization flow.\n"
                "Co-authored-by: Test <test@example.com>\n"
                "Do not include text after the co-author.\n"
                "BREAKING CHANGE: update the callback.\n"
                "Signed-off-by: Test <test@example.com>\n"
                "Do not include text after the sign-off.\n"
                "BREAKING CHANGE: update the token endpoint.\n"
                "Refs: #12\n"
                "Do not include text after the colon reference.\n"
                "BREAKING CHANGE: update the grant.\n"
                "Refs #13\n"
                "Do not include text after the plain reference.\n"
                "BREAKING CHANGE: update the SDK integration.\n"
                "Refs SDK-173\n"
                "Do not include text after the Jira reference.\n"
                "BREAKING CHANGE: update the resource metadata.\n"
                "Refs: owner/repo#12\n"
                "Do not include text after the repository reference.\n"
                "BREAKING CHANGE: update discovery.\n"
                "Refs: https://github.com/o/r/issues/1\n"
                "Do not include text after the URL reference.\n"
                "BREAKING CHANGE: update the config.\n"
                "Content-Type: application/json\n"
                "Reviewed-by:no separating space\n"
                "Review--Group-by: not a trailer\n"
                "Refs migration examples remain part of the note.\n"
                "Refs #tag remains part of the note.\n"
                "Closes #14 remains part of the note.",
                f"{regular}\n\nBREAKING CHANGE: ignore unscoped footer.",
                f"{body_breaking}\n\nfix(mcp)!: only a body marker",
            ],
        )
        output = self.run_in(workdir, ["cz", "changelog", "--dry-run"])
        first_release = output.split("\n## ", 1)[0].rstrip()
        self.assertEqual(
            first_release.splitlines(),
            [
                "## Unreleased",
                f"- {regular}",
                "",
                "  ignore unscoped footer.",
                "",
                "**BREAKING CHANGE**",
                "",
                f"- {body_breaking}",
                f"- {breaking}",
                "",
                "  migrate the old client.",
                "",
                "  Client and AsyncClient reject credential=",
                "  together with auth=, and a configured credential now authenticates client",
                "  credentials, code exchange, refresh and impersonation.",
                "",
                "  update the adapter.",
                "",
                "  update the authorization flow.",
                "",
                "  update the callback.",
                "",
                "  update the token endpoint.",
                "",
                "  update the grant.",
                "",
                "  update the SDK integration.",
                "",
                "  update the resource metadata.",
                "",
                "  update discovery.",
                "",
                "  update the config.",
                "  Content-Type: application/json",
                "  Reviewed-by:no separating space",
                "  Review--Group-by: not a trailer",
                "  Refs migration examples remain part of the note.",
                "  Refs #tag remains part of the note.",
                "  Closes #14 remains part of the note.",
                f"- {fix}",
                "",
                "  use the new default.",
                "",
                "  regenerate fixtures.",
                "",
                "  migrate the shared integration.",
            ],
        )


class ForeignBreakingCommitTests(ScopedBumpHarness):
    def test_foreign_breaking_change_does_not_major_bump_oauth(self) -> None:
        """A breaking mcp commit must not escalate oauth past its own fix."""
        version = self.dry_run_version(
            "packages/oauth",
            [
                "feat(mcp)!: drop the legacy transport",
                "fix(oauth): tolerate empty scope strings",
            ],
        )
        self.assertEqual(version, "1.2.1")

    def test_foreign_breaking_change_footer_does_not_major_bump_mcp(self) -> None:
        """The escalation must not leak through BREAKING CHANGE footers either."""
        version = self.dry_run_version(
            "packages/mcp",
            [
                "feat(oauth): add resource indicators\n\nBREAKING CHANGE: token shape changed",
                "fix(mcp): retry the metadata probe",
            ],
        )
        self.assertEqual(version, "1.2.1")

    def test_foreign_commits_alone_bump_nothing(self) -> None:
        self.assert_no_bump(
            "packages/sdk",
            [
                "feat(oauth)!: drop deprecated helpers",
                "fix(express): correct the middleware order",
            ],
        )


class ScopedIncrementTests(ScopedBumpHarness):
    def test_own_breaking_commit_cuts_a_major(self) -> None:
        version = self.dry_run_version(
            "packages/mcp",
            [
                "feat(oauth)!: drop deprecated helpers",
                "feat(mcp)!: require the new client contract",
            ],
        )
        self.assertEqual(version, "2.0.0")

    def test_own_scoped_breaking_footer_cuts_a_major(self) -> None:
        version = self.dry_run_version(
            "packages/mcp",
            ["fix(mcp): tighten validation\n\nBREAKING CHANGE(mcp): renamed the export"],
        )
        self.assertEqual(version, "2.0.0")

    def test_own_feat_is_a_minor(self) -> None:
        version = self.dry_run_version(
            "packages/oauth",
            [
                "fix(mcp): unrelated fix",
                "feat(oauth): add device authorization support",
            ],
        )
        self.assertEqual(version, "1.3.0")

    def test_own_refactor_and_perf_are_patches(self) -> None:
        self.assertEqual(
            self.dry_run_version(
                "packages/express", ["refactor(express): split the handler module"]
            ),
            "1.2.1",
        )
        self.assertEqual(
            self.dry_run_version(
                "packages/express", ["perf(express): cache the JWKS lookup"]
            ),
            "1.2.1",
        )

    def test_major_version_zero_package_demotes_its_own_breaking_commit(self) -> None:
        """0.x packages keep breaking changes at minor, foreign or not."""
        version = self.dry_run_version(
            "packages/a2a",
            [
                "feat(mcp)!: drop the legacy transport",
                "feat(a2a)!: rename the task envelope",
            ],
            base_version="0.3.0",
        )
        self.assertEqual(version, "0.4.0")

    def test_langchain_bumps_only_on_its_own_scope(self) -> None:
        """The newest package's first automated bump, from the hand-published 0.1.0."""
        version = self.dry_run_version(
            "packages/langchain",
            [
                "feat(oauth)!: drop deprecated helpers",
                "feat(langchain): add per-tool scopes",
            ],
            base_version="0.1.0",
        )
        self.assertEqual(version, "0.2.0")

        self.assert_no_bump(
            "packages/langchain",
            ["feat(oauth)!: drop deprecated helpers", "fix(mcp): retry the probe"],
        )

    def test_eve_bumps_only_on_its_own_scope(self) -> None:
        """The eve package's first automated bump, from the hand-published 0.1.0."""
        version = self.dry_run_version(
            "packages/eve",
            [
                "feat(langchain): add per-tool scopes",
                "feat(eve): add interactive authorization",
            ],
            base_version="0.1.0",
        )
        self.assertEqual(version, "0.2.0")

        self.assertEqual(
            self.dry_run_version(
                "packages/eve",
                ["fix(eve): keep a denied consent from re-prompting"],
                base_version="0.1.0",
            ),
            "0.1.1",
        )

        self.assert_no_bump(
            "packages/eve",
            ["feat(langchain)!: rename the middleware", "fix(oauth): tolerate empty scopes"],
        )


class ConfigShapeTests(unittest.TestCase):
    def test_every_package_scopes_its_bump_classifier(self) -> None:
        package_dirs = sorted(
            path.parent for path in (REPO_ROOT / "packages").glob("*/.cz.toml")
        )
        self.assertTrue(package_dirs)
        for package_dir in package_dirs:
            with self.subTest(package=package_dir.name):
                customize = cz_config(f"packages/{package_dir.name}")["customize"]
                scope = re.search(
                    r"\\\((?P<scope>[\w-]+)\\\)", customize["changelog_pattern"]
                )
                self.assertIsNotNone(scope)
                assert scope is not None
                self.assertIn(
                    f"\\({scope.group('scope')}\\)", customize["bump_pattern"]
                )
                self.assertEqual(customize["bump_map"]["^.+!$"], "MAJOR")
                self.assertEqual(customize["bump_map"]["^feat"], "MINOR")
                self.assertEqual(customize["bump_map"]["^fix"], "PATCH")
                self.assertEqual(
                    customize["bump_map_major_version_zero"]["^.+!$"], "MINOR"
                )


if __name__ == "__main__":
    unittest.main()
