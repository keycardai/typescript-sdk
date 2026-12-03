import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError

from release_workspace import execute_release, main, plan_releases, prepare_release, wait_for_publish


OAUTH = "@keycardai/oauth"
MCP = "@keycardai/mcp"
SDK = "@keycardai/sdk"
EXPRESS = "@keycardai/express"
CLOUDFLARE = "@keycardai/cloudflare"
A2A = "@keycardai/a2a"
UNRELATED = "@keycardai/unrelated"


def package(name, version, dependencies=None):
    scope = name.split("/")[-1]
    return {
        "package_name": f"keycardai-{scope}",
        "package_dir": f"packages/{scope}",
        "version": version,
        "dependencies": dependencies or {},
    }


class ReleasePlanTests(unittest.TestCase):
    def setUp(self):
        self.packages = {
            OAUTH: package(OAUTH, "0.43.1"),
            EXPRESS: package(EXPRESS, "0.12.1", {OAUTH: "^"}),
            CLOUDFLARE: package(CLOUDFLARE, "0.7.0", {OAUTH: "^"}),
            A2A: package(A2A, "0.7.0", {OAUTH: "^", EXPRESS: "^"}),
            UNRELATED: package(UNRELATED, "1.0.0"),
        }
        self.previous = {
            EXPRESS: {OAUTH: ("^", "0.43.1")},
            CLOUDFLARE: {OAUTH: ("^", "0.43.0")},
            A2A: {OAUTH: ("^", "0.43.0"), EXPRESS: ("^", "0.12.0")},
        }

    def plan(self, versions):
        return {
            release["package_name"]: release
            for release in plan_releases(self.packages, self.previous, versions)
        }

    def test_oauth_zero_major_minor_releases_dependents(self):
        plan = self.plan({OAUTH: "0.44.0"})
        for dependent in ("cloudflare", "express", "a2a"):
            release = plan[f"keycardai-{dependent}"]
            self.assertEqual(release["increment"], "patch")
            self.assertEqual(release["dependency_bumps"], {OAUTH: "^0.44.0"})
        self.assertLess(list(plan).index("keycardai-oauth"), list(plan).index("keycardai-express"))
        self.assertLess(list(plan).index("keycardai-express"), list(plan).index("keycardai-a2a"))

    def test_oauth_patch_does_not_release_caret_dependents(self):
        self.assertEqual(list(self.plan({OAUTH: "0.43.2"})), ["keycardai-oauth"])

    def test_chain_releases_only_when_each_edge_leaves_its_range(self):
        self.packages[MCP] = package(MCP, "0.0.1", {OAUTH: "^"})
        self.packages[EXPRESS] = package(EXPRESS, "0.12.1", {MCP: "^"})
        self.previous[MCP] = {OAUTH: ("^", "0.43.1")}
        self.previous[EXPRESS] = {MCP: ("^", "0.0.1")}

        plan = self.plan({OAUTH: "0.44.0"})
        self.assertEqual(plan["keycardai-mcp"]["version"], "0.0.2")
        self.assertEqual(plan["keycardai-express"]["dependency_bumps"], {MCP: "^0.0.2"})
        self.assertLess(list(plan).index("keycardai-mcp"), list(plan).index("keycardai-express"))

        self.packages[MCP]["version"] = "2.2.1"
        self.previous[EXPRESS] = {MCP: ("^", "2.2.1")}
        self.assertNotIn("keycardai-express", self.plan({OAUTH: "0.44.0"}))

    def test_unrelated_package_does_not_release(self):
        self.assertNotIn("keycardai-unrelated", self.plan({OAUTH: "0.44.0"}))

    def test_gap_from_already_released_oauth_is_caught_up(self):
        self.packages[OAUTH]["version"] = "0.44.0"

        plan = self.plan({})
        self.assertNotIn("keycardai-oauth", plan)
        self.assertEqual(plan["keycardai-cloudflare"]["dependency_bumps"], {OAUTH: "^0.44.0"})

    def test_scoped_major_takes_precedence_over_dependency_patch(self):
        plan = self.plan({OAUTH: "0.44.0", EXPRESS: "1.0.0"})

        express = plan["keycardai-express"]
        self.assertEqual(express["version"], "1.0.0")
        self.assertEqual(express["increment"], "auto")
        self.assertEqual(express["dependency_bumps"], {OAUTH: "^0.44.0"})
        self.assertEqual(plan["keycardai-a2a"]["dependency_bumps"], {OAUTH: "^0.44.0", EXPRESS: "^1.0.0"})

    def test_manual_cascade_previews_dependent_scoped_feature(self):
        def preview(pkg, tags, increment="auto"):
            return {
                ("keycardai-oauth", "minor"): "0.44.0",
                ("keycardai-express", "auto"): "0.13.0",
                ("keycardai-unrelated", "auto"): "1.1.0",
            }.get((pkg["package_name"], increment))

        with (
            patch("sys.argv", [
                "release_workspace.py", "--plan", "--package-name", "keycardai-oauth",
                "--package-dir", "packages/oauth", "--increment", "minor",
            ]),
            patch("release_workspace.pull_branch", return_value=True),
            patch("release_workspace.run", return_value=""),
            patch("release_workspace.load_workspace", return_value=self.packages),
            patch("release_workspace.historical_ranges", return_value=self.previous),
            patch("release_workspace.next_version", side_effect=preview),
            redirect_stdout(StringIO()) as stdout,
        ):
            main()

        plan = {release["package_name"]: release for release in json.loads(stdout.getvalue())}
        self.assertEqual(plan["keycardai-oauth"]["forced_increment"], "minor")
        self.assertEqual(plan["keycardai-express"]["version"], "0.13.0")
        self.assertEqual(plan["keycardai-a2a"]["dependency_bumps"], {OAUTH: "^0.44.0", EXPRESS: "^0.13.0"})
        self.assertNotIn("keycardai-unrelated", plan)

    def test_matrix_job_picks_first_unreleased_package_after_waiting_for_upstream(self):
        plan = plan_releases(self.packages, self.previous, {OAUTH: "0.44.0"})
        self.packages[OAUTH]["version"] = "0.44.0"
        with patch("release_workspace.wait_for_publish") as wait:
            release = prepare_release(plan, self.packages, {"0.44.0-keycardai-oauth"}, self.previous)
        wait.assert_called_once_with(OAUTH, "0.44.0")
        self.assertEqual(release["package_name"], "keycardai-cloudflare")

        with (
            patch("release_workspace.bump_package") as bump,
            patch("release_workspace.get_configured_version", return_value="0.7.1"),
        ):
            execute_release(release, "main")

        bump.assert_called_once_with(
            "keycardai-cloudflare", "packages/cloudflare", target_branch="main",
            increment=None, dependency_bumps={OAUTH: "^0.44.0"},
        )

    def test_matrix_job_recovers_first_release_without_a_tag(self):
        plan = plan_releases(self.packages, self.previous, {OAUTH: "0.44.0"})
        self.packages[OAUTH]["version"] = "0.44.0"
        with patch("release_workspace.wait_for_publish") as wait:
            release = prepare_release(plan, self.packages, set(), self.previous)
        self.assertEqual(release["package_name"], "keycardai-oauth")
        wait.assert_not_called()

    def test_scoped_release_above_plan_updates_downstream_ranges(self):
        plan = plan_releases(self.packages, self.previous, {OAUTH: "0.44.0"})
        express = next(release for release in plan if release["package_name"] == "keycardai-express")
        self.assertEqual(express["version"], "0.12.2")
        tags = {"0.44.0-keycardai-oauth", "0.7.1-keycardai-cloudflare", "0.13.0-keycardai-express"}

        with (
            patch("release_workspace.bump_package", return_value=True),
            patch("release_workspace.get_configured_version", return_value="0.13.0"),
        ):
            execute_release(express, "main")

        self.packages[OAUTH]["version"] = "0.44.0"
        self.packages[CLOUDFLARE]["version"] = "0.7.1"
        self.packages[EXPRESS]["version"] = "0.13.0"
        with patch("release_workspace.wait_for_publish") as wait:
            a2a = prepare_release(plan, self.packages, tags, self.previous)

        wait.assert_any_call(EXPRESS, "0.13.0")
        self.assertEqual(a2a["package_name"], "keycardai-a2a")
        self.assertEqual(a2a["dependency_bumps"], {OAUTH: "^0.44.0", EXPRESS: "^0.13.0"})


class SdkReleaseLineTests(unittest.TestCase):
    def setUp(self):
        self.packages = {
            OAUTH: package(OAUTH, "0.43.1"),
            MCP: package(MCP, "2.2.1"),
            SDK: package(SDK, "2.0.1", {MCP: "^", OAUTH: "^"}),
        }
        self.previous = {SDK: {MCP: ("^", "2.2.1"), OAUTH: ("^", "0.43.1")}}

    def test_mcp_major_skips_sdk_even_when_oauth_would_cascade(self):
        with redirect_stderr(StringIO()) as output:
            plan = plan_releases(self.packages, self.previous, {MCP: "3.0.0", OAUTH: "0.44.0"})

        self.assertNotIn("keycardai-sdk", [release["package_name"] for release in plan])
        self.assertEqual(
            output.getvalue(),
            "@keycardai/sdk skipped: @keycardai/mcp moved to ^3.0.0; "
            "sdk and mcp majors must match (MCP_RELEASES.md), release sdk deliberately\n",
        )

    def test_mcp_zero_major_minor_skips_sdk(self):
        self.packages[MCP]["version"] = "0.2.1"
        self.packages[SDK]["version"] = "0.2.0"
        self.previous[SDK][MCP] = ("^", "0.2.1")
        with redirect_stderr(StringIO()) as output:
            plan = plan_releases(self.packages, self.previous, {MCP: "0.3.0"})

        self.assertEqual([release["package_name"] for release in plan], ["keycardai-mcp"])
        self.assertIn("moved to ^0.3.0", output.getvalue())

    def test_oauth_still_cascades_into_sdk_when_mcp_is_compatible(self):
        plan = plan_releases(self.packages, self.previous, {OAUTH: "0.44.0", MCP: "2.2.2"})

        self.assertEqual(plan[-1]["package_name"], "keycardai-sdk")
        self.assertEqual(plan[-1]["version"], "2.0.2")
        self.assertEqual(plan[-1]["dependency_bumps"], {OAUTH: "^0.44.0"})

    def test_scoped_sdk_release_is_not_a_cascade(self):
        plan = plan_releases(self.packages, self.previous, {MCP: "3.0.0", SDK: "2.1.0"})

        self.assertEqual(plan[-1]["package_name"], "keycardai-sdk")
        self.assertEqual(plan[-1]["version"], "2.1.0")
        self.assertEqual(plan[-1]["dependency_bumps"], {MCP: "^3.0.0"})

    def test_dispatch_can_release_sdk_deliberately_after_mcp_major(self):
        self.packages[MCP]["version"] = "3.0.0"
        with (
            patch("sys.argv", [
                "release_workspace.py", "--plan", "--package-name", "keycardai-sdk",
                "--package-dir", "packages/sdk", "--increment", "patch",
            ]),
            patch("release_workspace.pull_branch", return_value=True),
            patch("release_workspace.run", return_value="3.0.0-keycardai-mcp"),
            patch("release_workspace.load_workspace", return_value=self.packages),
            patch("release_workspace.historical_ranges", return_value=self.previous),
            patch("release_workspace.next_version", return_value="2.0.2"),
            redirect_stdout(StringIO()) as output,
        ):
            main()

        plan = json.loads(output.getvalue())
        self.assertEqual([release["package_name"] for release in plan], ["keycardai-sdk"])
        self.assertEqual(plan[0]["forced_increment"], "patch")
        self.assertEqual(
            prepare_release(plan, self.packages, {"3.0.0-keycardai-mcp"}, self.previous),
            plan[0],
        )

    def test_matrix_job_skips_sdk_if_actual_mcp_crossed_release_line(self):
        plan = plan_releases(self.packages, self.previous, {MCP: "2.2.2", OAUTH: "0.44.0"})
        self.packages[MCP]["version"] = "3.0.0"
        self.packages[OAUTH]["version"] = "0.44.0"
        tags = {"3.0.0-keycardai-mcp", "0.44.0-keycardai-oauth"}
        with (
            patch("release_workspace.wait_for_publish"),
            redirect_stderr(StringIO()) as output,
        ):
            release = prepare_release(plan, self.packages, tags, self.previous)

        self.assertIsNone(release)
        self.assertIn("moved to ^3.0.0", output.getvalue())


class PublishWaitTests(unittest.TestCase):
    def test_retries_missing_and_transient_registry_failures(self):
        url = "https://registry.npmjs.org/@keycardai/oauth/0.44.0"
        responses = [
            HTTPError(url, 404, "Not Found", {}, None),
            HTTPError(url, 503, "Service Unavailable", {}, None),
            URLError("Temporary failure"),
            TimeoutError(),
            MagicMock(),
        ]
        with (
            patch("release_workspace.urllib.request.urlopen", side_effect=responses) as request,
            patch("release_workspace.time.sleep") as sleep,
        ):
            wait_for_publish(OAUTH, "0.44.0")

        self.assertEqual(request.call_count, 5)
        request.assert_called_with(url, timeout=10)
        self.assertEqual(sleep.call_count, 4)

    def test_registry_errors_stop_at_deadline(self):
        with (
            patch("release_workspace.urllib.request.urlopen", side_effect=URLError("Unavailable")) as request,
            patch("release_workspace.time.monotonic", side_effect=[0, 0, 1, 5]),
            patch("release_workspace.time.sleep") as sleep,
            self.assertRaisesRegex(RuntimeError, "did not appear on npm"),
        ):
            wait_for_publish(OAUTH, "0.44.0", timeout=5)

        request.assert_called_once_with("https://registry.npmjs.org/@keycardai/oauth/0.44.0", timeout=5)
        sleep.assert_called_once_with(4)
