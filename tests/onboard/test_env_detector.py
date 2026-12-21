"""Tests for vaultknox.onboard.environment.env_detector — env var detection.

The detector's job is finding required env vars (declared in .env.example or
referenced in code), flagging secret-shaped names, and computing which vars
are still missing relative to an existing .env file. Everything runs against
real tmp repos; only the OSError paths are simulated.

The three defects probed and confirmed 2026-12-14 were fixed in W52
(t_5bcb23e2) and are pinned below:
- the os.environ['VAR'] bracket form is detected now: the first regex's quote
  class never opened (its '[' was escaped into a literal, so the pattern
  demanded the literal text ["']), and its stray trailing word boundary is
  gone — both fixed;
- invalid UTF-8 in a source file or .env.example no longer crashes or drops
  the file: both readers decode leniently (errors="replace"), so valid
  assignments survive alongside bad bytes, while unreadable files still
  degrade through the OSError guard;
- has_env_file is True exactly when a .env file exists, and that single
  existence check drives both the flag and the missing-vars parse.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from vaultknox.onboard.analyzer.engine import AnalysisReport
from vaultknox.onboard.environment import env_detector


def make_report(repo: Path, source_dirs: list[str] | None = None) -> AnalysisReport:
    return AnalysisReport(
        repo_path=str(repo), repo_name=repo.name, source_dirs=source_dirs or [],
    )


# ---------------------------------------------------------------------------
# detect_missing_env_vars
# ---------------------------------------------------------------------------

class TestDetectMissingEnvVars:
    def test_empty_repo_has_no_vars_and_no_env_files(self, tmp_path: Path) -> None:
        result = env_detector.detect_missing_env_vars(make_report(tmp_path))
        assert result == {
            "required_vars": [],
            "missing_vars": [],
            "secret_patterns": [],
            "has_env_example": False,
            "has_env_file": False,
        }

    def test_env_example_vars_become_required_and_missing(self, tmp_path: Path) -> None:
        (tmp_path / ".env.example").write_text(
            "API_KEY=replace-me\nDATABASE_URL=postgres://db\n", encoding="utf-8",
        )
        result = env_detector.detect_missing_env_vars(make_report(tmp_path))
        assert result["has_env_example"] is True
        assert result["has_env_file"] is False
        assert result["required_vars"] == ["API_KEY", "DATABASE_URL"]
        assert result["secret_patterns"] == ["API_KEY", "DATABASE_URL"]
        assert result["missing_vars"] == ["API_KEY", "DATABASE_URL"]

    def test_missing_vars_are_required_minus_what_the_env_file_declares(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / ".env.example").write_text(
            "API_KEY=real\nDATABASE_URL=real\nLOG_LEVEL=info\n", encoding="utf-8",
        )
        (tmp_path / ".env").write_text("API_KEY=real\nDATABASE_URL=real\n", encoding="utf-8")
        result = env_detector.detect_missing_env_vars(make_report(tmp_path))
        assert result["has_env_file"] is True
        assert result["missing_vars"] == ["LOG_LEVEL"]

    def test_has_env_file_is_true_when_env_file_exists(self, tmp_path: Path) -> None:
        (tmp_path / ".env").write_text("API_KEY=real\n", encoding="utf-8")
        result = env_detector.detect_missing_env_vars(make_report(tmp_path))
        assert result["has_env_file"] is True

    def test_code_only_vars_are_checked_against_an_existing_env_file(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "code.py").write_text(
            'value = os.getenv("MY_SERVICE_TOKEN")\n', encoding="utf-8",
        )
        (tmp_path / ".env").write_text("MY_SERVICE_TOKEN=real\n", encoding="utf-8")
        result = env_detector.detect_missing_env_vars(make_report(tmp_path))
        assert result["required_vars"] == ["MY_SERVICE_TOKEN"]
        assert result["missing_vars"] == []

    def test_required_vars_merge_example_and_code_vars_sorted(self, tmp_path: Path) -> None:
        (tmp_path / ".env.example").write_text("ZEBRA_TOKEN_URL=x\n", encoding="utf-8")
        (tmp_path / "code.py").write_text(
            'value = os.getenv("ALPHA_TOKEN")\n', encoding="utf-8",
        )
        result = env_detector.detect_missing_env_vars(make_report(tmp_path))
        assert result["required_vars"] == ["ALPHA_TOKEN", "ZEBRA_TOKEN_URL"]
        assert result["secret_patterns"] == ["ALPHA_TOKEN", "ZEBRA_TOKEN_URL"]

    def test_secret_patterns_list_only_secret_shaped_names(self, tmp_path: Path) -> None:
        (tmp_path / ".env.example").write_text(
            "MY_API_KEY=k\nDB_URL=postgres://db\nPLAIN_SETTING=1\n", encoding="utf-8",
        )
        result = env_detector.detect_missing_env_vars(make_report(tmp_path))
        assert result["required_vars"] == ["DB_URL", "MY_API_KEY", "PLAIN_SETTING"]
        assert result["secret_patterns"] == ["DB_URL", "MY_API_KEY"]


# ---------------------------------------------------------------------------
# .env file parsing
# ---------------------------------------------------------------------------

class TestEnvFileParsing:
    def test_comments_blanks_and_lines_without_assignment_are_skipped(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / ".env.example").write_text(
            "# API_KEY=placeholder-see-docs\n"
            "\n"
            "JUST_A_WORD\n"
            "LIVE_TOKEN=t\n", encoding="utf-8",
        )
        result = env_detector.detect_missing_env_vars(make_report(tmp_path))
        assert result["required_vars"] == ["LIVE_TOKEN"]

    def test_names_are_stripped_and_assignments_without_a_name_are_skipped(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / ".env.example").write_text(
            "  SPACED_NAME  = value \n= no_name_here\n", encoding="utf-8",
        )
        result = env_detector.detect_missing_env_vars(make_report(tmp_path))
        assert result["required_vars"] == ["SPACED_NAME"]

    def test_invalid_utf8_env_example_keeps_valid_assignments(self, tmp_path: Path) -> None:
        (tmp_path / ".env.example").write_bytes(
            b"\xff\xfe invalid utf8 header\n"
            b"API_KEY=placeholder\n"
            b"DATABASE_URL=postgres://db\n",
        )
        (tmp_path / "code.py").write_text(
            'v = os.getenv("CODE_ONLY_VAR")\n', encoding="utf-8",
        )
        result = env_detector.detect_missing_env_vars(make_report(tmp_path))
        assert result["has_env_example"] is True
        assert result["required_vars"] == ["API_KEY", "CODE_ONLY_VAR", "DATABASE_URL"]
        assert result["missing_vars"] == ["API_KEY", "CODE_ONLY_VAR", "DATABASE_URL"]

    def test_env_file_existence_is_checked_once_for_flag_and_missing_calculation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / ".env.example").write_text("API_KEY=real\n", encoding="utf-8")
        env_file = tmp_path / ".env"
        original_is_file = Path.is_file
        calls = 0

        def racing_is_file(self: Path) -> bool:
            nonlocal calls
            if self == env_file:
                calls += 1
                if calls == 1:
                    env_file.write_text("API_KEY=real\n", encoding="utf-8")
                    return False
                return True
            return original_is_file(self)

        monkeypatch.setattr(Path, "is_file", racing_is_file)
        result = env_detector.detect_missing_env_vars(make_report(tmp_path))
        assert calls == 1
        assert result["has_env_file"] is False
        assert result["missing_vars"] == ["API_KEY"]

    def test_unreadable_files_are_tolerated_by_both_reader_paths(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / ".env.example").write_text("API_KEY=x\n", encoding="utf-8")
        (tmp_path / "code.py").write_text(
            'v = os.getenv("MY_SERVICE_TOKEN")\n', encoding="utf-8",
        )

        def raise_oserror(self: Path, *args: object, **kwargs: object) -> bytes:
            raise OSError("unreadable")

        monkeypatch.setattr(Path, "read_bytes", raise_oserror)
        result = env_detector.detect_missing_env_vars(make_report(tmp_path))
        assert result["has_env_example"] is True
        assert result["required_vars"] == []
        assert result["missing_vars"] == []


# ---------------------------------------------------------------------------
# code scanning
# ---------------------------------------------------------------------------

class TestCodeScanning:
    def test_all_supported_access_patterns_are_detected(self, tmp_path: Path) -> None:
        (tmp_path / "app.py").write_text(
            'a = os.environ.get("PY_OS_ENVIRON_GET")\nb = os.getenv("PY_OS_GETENV")\n',
            encoding="utf-8",
        )
        (tmp_path / "index.js").write_text(
            'a = process.env.JS_DOT_VAR;\nb = process.env["JS_BRACKET_VAR"];\n',
            encoding="utf-8",
        )
        (tmp_path / "main.go").write_text('v := os.Getenv("GO_GETENV_VAR")\n', encoding="utf-8")
        (tmp_path / "lib.rs").write_text(
            'let a = env!("RS_ENV_BANG_VAR");\nlet b = std::env::var("RS_STD_ENV_VAR");\n',
            encoding="utf-8",
        )
        (tmp_path / "App.java").write_text(
            'String v = System.getenv("JAVA_SYSTEM_VAR");\n', encoding="utf-8",
        )
        result = env_detector.detect_missing_env_vars(make_report(tmp_path))
        assert result["required_vars"] == [
            "GO_GETENV_VAR",
            "JAVA_SYSTEM_VAR",
            "JS_BRACKET_VAR",
            "JS_DOT_VAR",
            "PY_OS_ENVIRON_GET",
            "PY_OS_GETENV",
            "RS_ENV_BANG_VAR",
            "RS_STD_ENV_VAR",
        ]

    def test_bracket_access_form_is_detected(self, tmp_path: Path) -> None:
        (tmp_path / "app.py").write_text(
            'a = os.environ["PY_BRACKET_DQ_VAR"]\n'
            "b = os.environ['PY_BRACKET_SQ_VAR']\n",
            encoding="utf-8",
        )
        result = env_detector.detect_missing_env_vars(make_report(tmp_path))
        assert result["required_vars"] == ["PY_BRACKET_DQ_VAR", "PY_BRACKET_SQ_VAR"]

    def test_bracket_access_requires_closing_bracket_after_literal(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "app.py").write_text(
            'a = os.environ["PREFIX_" + suffix]\n'
            "b = os.environ['PREFIX_' 'SUFFIX']\n"
            'c = os.environ["REAL_BRACKET_VAR"]\n',
            encoding="utf-8",
        )
        result = env_detector.detect_missing_env_vars(make_report(tmp_path))
        assert result["required_vars"] == ["REAL_BRACKET_VAR"]

    def test_well_known_shell_vars_are_ignored(self, tmp_path: Path) -> None:
        (tmp_path / "app.py").write_text(
            'p = os.getenv("PATH")\nh = os.getenv("HOME")\nv = os.getenv("MY_APP_TOKEN")\n',
            encoding="utf-8",
        )
        result = env_detector.detect_missing_env_vars(make_report(tmp_path))
        assert result["required_vars"] == ["MY_APP_TOKEN"]

    def test_non_source_files_are_not_scanned(self, tmp_path: Path) -> None:
        (tmp_path / "notes.md").write_text('os.getenv("MARKDOWN_ONLY_VAR")\n', encoding="utf-8")
        (tmp_path / "app.py").write_text('v = os.getenv("PY_SCANNED_VAR")\n', encoding="utf-8")
        result = env_detector.detect_missing_env_vars(make_report(tmp_path))
        assert result["required_vars"] == ["PY_SCANNED_VAR"]

    def test_scan_is_limited_to_reported_source_dirs(self, tmp_path: Path) -> None:
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "app.py").write_text(
            'v = os.getenv("INSIDE_SRC_VAR")\n', encoding="utf-8",
        )
        (tmp_path / "outside.py").write_text('v = os.getenv("OUTSIDE_SRC_VAR")\n', encoding="utf-8")
        result = env_detector.detect_missing_env_vars(make_report(tmp_path, source_dirs=["src"]))
        assert result["required_vars"] == ["INSIDE_SRC_VAR"]

    def test_missing_source_dirs_are_skipped_not_fatal(self, tmp_path: Path) -> None:
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "app.py").write_text(
            'v = os.getenv("AFTER_GAP_VAR")\n', encoding="utf-8",
        )
        report = make_report(tmp_path, source_dirs=["does-not-exist", "src"])
        result = env_detector.detect_missing_env_vars(report)
        assert result["required_vars"] == ["AFTER_GAP_VAR"]

    def test_scan_stops_after_fifty_detections(self, tmp_path: Path) -> None:
        (tmp_path / "src").mkdir()
        (tmp_path / "docs").mkdir()
        cap_lines = "\n".join(f'v{i} = os.getenv("CAP_VAR_{i:02d}")' for i in range(60))
        (tmp_path / "src" / "big.py").write_text(cap_lines + "\n", encoding="utf-8")
        (tmp_path / "docs" / "after.py").write_text(
            'x = os.getenv("NEVER_SCANNED_VAR")\n', encoding="utf-8",
        )
        report = make_report(tmp_path, source_dirs=["src", "docs"])
        result = env_detector.detect_missing_env_vars(report)
        assert len(result["required_vars"]) == 60
        assert "NEVER_SCANNED_VAR" not in result["required_vars"]

    def test_noise_names_are_filtered_out_of_scan_results(self, tmp_path: Path) -> None:
        (tmp_path / "app.py").write_text('v = os.getenv("VERSION")\n', encoding="utf-8")
        (tmp_path / "index.js").write_text('w = process.env.BUILD;\n', encoding="utf-8")
        result = env_detector.detect_missing_env_vars(make_report(tmp_path))
        assert result["required_vars"] == []

    def test_invalid_utf8_source_file_keeps_valid_assignments_and_scan_continues(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "bad.py").write_bytes(
            b"\xff\xfe invalid utf8 header\n"
            b'v = os.getenv("KEPT_FROM_PARTLY_BAD_FILE")\n'
        )
        (tmp_path / "good.py").write_text(
            'v = os.getenv("AFTER_BAD_FILE_VAR")\n', encoding="utf-8"
        )
        result = env_detector.detect_missing_env_vars(make_report(tmp_path))
        assert result["required_vars"] == ["AFTER_BAD_FILE_VAR", "KEPT_FROM_PARTLY_BAD_FILE"]


# ---------------------------------------------------------------------------
# name validators (direct: defense-in-depth rules of the scan)
# ---------------------------------------------------------------------------

class TestIsValidEnvVar:
    def test_uppercase_underscored_names_are_valid(self) -> None:
        assert env_detector._is_valid_env_var("API_KEY") is True
        assert env_detector._is_valid_env_var("S3_BUCKET") is True

    def test_empty_name_is_invalid(self) -> None:
        assert env_detector._is_valid_env_var("") is False

    def test_lowercase_names_are_invalid(self) -> None:
        assert env_detector._is_valid_env_var("lower_case") is False

    def test_long_names_without_an_underscore_are_invalid(self) -> None:
        assert env_detector._is_valid_env_var("VERSION") is False
        assert env_detector._is_valid_env_var("SHORT") is True

    def test_common_code_words_are_invalid(self) -> None:
        assert env_detector._is_valid_env_var("BUILD") is False
        assert env_detector._is_valid_env_var("DEBUG") is False


class TestIsSecretVar:
    @pytest.mark.parametrize(
        "name",
        [
            "MY_API_KEY",
            "LICENSE_KEY",
            "AUTH_TOKEN",
            "PRIVATE_KEY",
            "DATABASE_URL",
            "DB_URL",
            "CONNECTION_STRING",
            "SERVICE_PASSWORD",
            "LOGIN_CREDENTIALS",
        ],
    )
    def test_secret_indicators_are_flagged(self, name: str) -> None:
        assert env_detector._is_secret_var(name) is True

    @pytest.mark.parametrize(
        "name",
        ["LOG_LEVEL", "MAX_RETRIES", "FEATURE_FLAG", "PORT"],
    )
    def test_plain_names_are_not_flagged(self, name: str) -> None:
        assert env_detector._is_secret_var(name) is False

    def test_matching_is_case_insensitive(self) -> None:
        assert env_detector._is_secret_var("api_key") is True

