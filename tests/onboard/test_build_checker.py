"""Tests for vaultknox.onboard.environment.build_checker — build command dispatch.

The build checker's job is choosing WHICH diagnostic command each detected
ecosystem needs; running commands safely is SandboxExecutor's job (covered by
the executor's own tests). These tests substitute a recording executor so
every branch of the selection logic is pinned without spawning real builds.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from vaultknox.onboard.analyzer.engine import AnalysisReport
from vaultknox.onboard.config import OnboardConfig
from vaultknox.onboard.environment import build_checker
from vaultknox.onboard.sandbox.executor import SandboxResult


class RecordingExecutor:
    """Stands in for SandboxExecutor: records calls, runs nothing."""

    def __init__(self, repo_path: Path, *args: Any, **kwargs: Any) -> None:
        self.repo_path = repo_path
        self.allowed_commands = kwargs.get("allowed_commands")
        self.default_timeout = kwargs.get("default_timeout")
        self.failing = False
        self.runs: list[dict[str, Any]] = []

    def run(self, command: str, *, timeout: int | None = None, **kwargs: Any) -> SandboxResult:
        self.runs.append({"command": command, "timeout": timeout, "kwargs": kwargs})
        if self.failing:
            return SandboxResult(
                success=False, stdout="", stderr="build exploded", return_code=2,
                command=command, duration_seconds=0.0,
            )
        return SandboxResult(
            success=True, stdout="", stderr="", return_code=0,
            command=command, duration_seconds=0.0,
        )


def make_executors(monkeypatch: pytest.MonkeyPatch, failing: bool) -> list[RecordingExecutor]:
    created: list[RecordingExecutor] = []

    def factory(repo_path: Path, *args: Any, **kwargs: Any) -> RecordingExecutor:
        executor = RecordingExecutor(repo_path, *args, **kwargs)
        executor.failing = failing
        created.append(executor)
        return executor

    monkeypatch.setattr(build_checker, "SandboxExecutor", factory)
    return created


@pytest.fixture
def executors(monkeypatch: pytest.MonkeyPatch) -> list[RecordingExecutor]:
    """Patch build_checker.SandboxExecutor; yield every instance it built."""
    return make_executors(monkeypatch, failing=False)


@pytest.fixture
def failing_executors(monkeypatch: pytest.MonkeyPatch) -> list[RecordingExecutor]:
    """Same seam, but every command reports a failed build."""
    return make_executors(monkeypatch, failing=True)


def make_report(
    repo: Path, dependencies: dict[str, Any], languages: dict[str, Any] | None = None,
) -> AnalysisReport:
    return AnalysisReport(
        repo_path=str(repo), repo_name=repo.name,
        dependencies=dependencies, languages=languages or {},
    )


class TestBuildDispatch:
    def test_no_ecosystems_runs_nothing(self, tmp_path: Path, executors: list) -> None:
        results = build_checker.run_build_checks(
            make_report(tmp_path, {}), OnboardConfig(repo_path=tmp_path),
        )
        assert results == []
        assert executors[0].runs == []

    def test_executor_is_configured_from_onboard_config(
        self, tmp_path: Path, executors: list,
    ) -> None:
        allowed = ["pip", "npm"]
        config = OnboardConfig(
            repo_path=tmp_path,
            allowed_install_commands=allowed,
            max_build_timeout_seconds=77,
        )
        build_checker.run_build_checks(make_report(tmp_path, {}), config)
        executor = executors[0]
        assert executor.repo_path == tmp_path
        assert executor.allowed_commands == [
            "pip", "npm",
            "python", "python3", "node", "npm", "npx",
            "cargo", "go", "make", "bundle", "composer",
        ]
        assert executor.default_timeout == 77

    def test_mixed_ecosystems_keep_dispatch_order(
        self, tmp_path: Path, executors: list,
    ) -> None:
        report = make_report(
            tmp_path,
            {"nodejs": {"scripts": {"build": "tsc"}}, "python": {}, "rust": {}, "go": {}},
            languages={"TypeScript": {}},
        )
        results = build_checker.run_build_checks(
            report, OnboardConfig(repo_path=tmp_path, max_build_timeout_seconds=99),
        )
        assert [r.command for r in results] == [
            "npm run build",
            "npx tsc --noEmit",
            "python --version",
            "cargo check",
            "go vet ./...",
        ]


class TestNodejsCommandSelection:
    def test_build_script_runs_npm_run_build(
        self, tmp_path: Path, executors: list,
    ) -> None:
        report = make_report(tmp_path, {"nodejs": {"scripts": {"build": "tsc"}}})
        results = build_checker.run_build_checks(report, OnboardConfig(repo_path=tmp_path))
        assert [r["command"] for r in executors[0].runs] == ["npm run build"]
        assert [r.command for r in results] == ["npm run build"]

    def test_missing_build_script_falls_back_to_typecheck(
        self, tmp_path: Path, executors: list,
    ) -> None:
        report = make_report(tmp_path, {"nodejs": {"scripts": {"typecheck": "tsc"}}})
        results = build_checker.run_build_checks(report, OnboardConfig(repo_path=tmp_path))
        assert [r.command for r in results] == ["npm run typecheck"]

    def test_build_script_takes_precedence_over_typecheck(
        self, tmp_path: Path, executors: list,
    ) -> None:
        report = make_report(
            tmp_path, {"nodejs": {"scripts": {"build": "tsc", "typecheck": "tsc"}}},
        )
        results = build_checker.run_build_checks(report, OnboardConfig(repo_path=tmp_path))
        assert [r.command for r in results] == ["npm run build"]

    def test_no_scripts_and_no_typescript_runs_nothing(
        self, tmp_path: Path, executors: list,
    ) -> None:
        report = make_report(tmp_path, {"nodejs": {}})
        results = build_checker.run_build_checks(report, OnboardConfig(repo_path=tmp_path))
        assert results == []
        assert executors[0].runs == []

    def test_typescript_language_adds_tsc_noemit(
        self, tmp_path: Path, executors: list,
    ) -> None:
        report = make_report(
            tmp_path, {"nodejs": {"scripts": {"build": "tsc"}}}, languages={"TypeScript": {}},
        )
        results = build_checker.run_build_checks(report, OnboardConfig(repo_path=tmp_path))
        assert [r.command for r in results] == ["npm run build", "npx tsc --noEmit"]

    def test_other_languages_do_not_trigger_tsc(
        self, tmp_path: Path, executors: list,
    ) -> None:
        report = make_report(
            tmp_path, {"nodejs": {"scripts": {"build": "tsc"}}}, languages={"JavaScript": {}},
        )
        results = build_checker.run_build_checks(report, OnboardConfig(repo_path=tmp_path))
        assert [r.command for r in results] == ["npm run build"]


class TestSecondaryEcosystemCommands:
    def test_python_runs_version_check_with_short_timeout(
        self, tmp_path: Path, executors: list,
    ) -> None:
        build_checker.run_build_checks(
            make_report(tmp_path, {"python": {}}), OnboardConfig(repo_path=tmp_path),
        )
        assert executors[0].runs == [
            {"command": "python --version", "timeout": 30, "kwargs": {}},
        ]

    def test_rust_runs_cargo_check_with_config_timeout(
        self, tmp_path: Path, executors: list,
    ) -> None:
        config = OnboardConfig(repo_path=tmp_path, max_build_timeout_seconds=99)
        build_checker.run_build_checks(make_report(tmp_path, {"rust": {}}), config)
        assert executors[0].runs == [
            {"command": "cargo check", "timeout": 99, "kwargs": {}},
        ]

    def test_go_runs_vet_with_config_timeout(
        self, tmp_path: Path, executors: list,
    ) -> None:
        config = OnboardConfig(repo_path=tmp_path, max_build_timeout_seconds=99)
        build_checker.run_build_checks(make_report(tmp_path, {"go": {}}), config)
        assert executors[0].runs == [
            {"command": "go vet ./...", "timeout": 99, "kwargs": {}},
        ]


class TestFailurePath:
    def test_failed_build_results_are_kept(
        self, tmp_path: Path, failing_executors: list,
    ) -> None:
        results = build_checker.run_build_checks(
            make_report(tmp_path, {"python": {}}), OnboardConfig(repo_path=tmp_path),
        )
        assert len(results) == 1
        assert results[0].success is False
        assert results[0].command == "python --version"
        assert results[0].return_code == 2
        assert results[0].stderr == "build exploded"
