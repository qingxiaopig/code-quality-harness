import os
import shutil
import subprocess
from pathlib import Path

import pytest

from code_quality_harness.cli import main
from code_quality_harness.domain.profile import ProfileRequest, RepositoryProfile
from code_quality_harness.skills.repository_profiler import RepositoryProfiler

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_python_profile() -> None:
    result = RepositoryProfiler().execute(
        ProfileRequest(repository_path=FIXTURES / "python_project")
    )
    assert result.build_systems == ["Python"]
    assert result.languages["Python"] == 2
    assert "pyproject.toml" in result.dependency_files
    assert "tests/test_demo.py" in result.test_files
    assert "src/demo/entry.py" in result.entrypoints
    assert {candidate.key for candidate in result.service_candidates} == {
        "DATABASE_URL",
        "API_TOKEN",
    }
    assert "synthetic-" not in result.model_dump_json()


def test_maven_modules() -> None:
    result = RepositoryProfiler().execute(
        ProfileRequest(repository_path=FIXTURES / "java_maven_project")
    )
    assert result.multi_module and result.build_systems == ["Maven"]
    edges = {
        (edge.source, edge.target, edge.relation) for edge in result.module_dependencies
    }
    assert (".", "app", "contains") in edges
    assert ("app", "common", "dependency") in edges
    assert "app/src/main/java/App.java" in result.entrypoints
    assert any(command.argv == ["mvn", "test"] for command in result.command_candidates)


def test_mixed_profile_cli(tmp_path: Path) -> None:
    output = tmp_path / "repository_profile.json"
    assert (
        main(
            ["profile", str(FIXTURES / "mixed_agent_project"), "--output", str(output)]
        )
        == 0
    )
    report = RepositoryProfile.model_validate_json(output.read_text(encoding="utf-8"))
    assert set(report.languages) == {"Python", "JavaScript", "Go"}
    assert report.build_systems == ["Go", "Node.js", "Python"]
    assert set(report.entrypoints) == {
        "worker/main.py",
        "web/server.js",
        "service/main.go",
    }


def test_exclusions_filters_depth_and_read_limit(tmp_path: Path) -> None:
    for name in ("node_modules", "target", "custom", "deeper"):
        path = tmp_path / name
        path.mkdir()
        (path / "hidden.py").touch()
    (tmp_path / "app.py").write_text("x" * 40, encoding="utf-8")
    (tmp_path / "app.go").touch()
    result = RepositoryProfiler(8).execute(
        ProfileRequest(
            repository_path=tmp_path,
            exclude_dirs=["custom"],
            include_languages=["python"],
            max_depth=0,
        )
    )
    assert result.languages == {"Python": 1}
    assert result.file_count == 1
    assert {(gap.path, gap.reason) for gap in result.gaps} == {
        ("deeper", "depth_limit"),
        ("app.py", "file_size_limit"),
    }


def test_symlinks_do_not_escape(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "private.yaml").write_text("TOKEN: synthetic", encoding="utf-8")
    repository = tmp_path / "repository"
    repository.mkdir()
    try:
        (repository / "linked").symlink_to(outside, target_is_directory=True)
        (repository / "linked.yaml").symlink_to(outside / "private.yaml")
    except OSError as error:
        if os.name != "nt":
            pytest.skip(f"Symbolic links are unavailable: {error}")
        if not (repository / "linked").exists():
            subprocess.run(
                [
                    "cmd.exe",
                    "/c",
                    "mklink",
                    "/J",
                    str(repository / "linked"),
                    str(outside),
                ],
                check=True,
                capture_output=True,
            )
    result = RepositoryProfiler().execute(ProfileRequest(repository_path=repository))
    assert not result.service_candidates
    assert result.file_count == 0
    assert ("linked", "redirected_path") in {
        (gap.path, gap.reason) for gap in result.gaps
    }
    if (repository / "linked.yaml").is_symlink():
        assert ("linked.yaml", "redirected_path") in {
            (gap.path, gap.reason) for gap in result.gaps
        }


@pytest.mark.skipif(not shutil.which("git"), reason="Git CLI unavailable")
def test_real_git_profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for key in os.environ:
        if key.upper().startswith("GIT_"):
            monkeypatch.delenv(key, raising=False)

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", *args], cwd=tmp_path, check=True, capture_output=True, text=True
        ).stdout.strip()

    git("init", "-b", "fixture")
    tracked = tmp_path / "main.py"
    tracked.write_text("pass", encoding="utf-8")
    git("add", "main.py")
    git(
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.test",
        "commit",
        "-m",
        "init",
    )
    request = ProfileRequest(repository_path=tmp_path)
    profiler = RepositoryProfiler()
    clean = profiler.execute(request).git
    assert clean.branch == "fixture" and clean.commit == git("rev-parse", "HEAD")
    assert clean.dirty is False
    tracked.write_text("print(1)", encoding="utf-8")
    (tmp_path / "untracked.py").touch()
    dirty = profiler.execute(request).git
    assert dirty.dirty is True
    assert dirty.status_counts == {" M": 1, "??": 1}
    git("config", "filter.sample.clean", "unused-fixture-command")
    result = profiler.execute(request)
    assert result.git.dirty is None
    assert result.gaps[-1].reason == "git_status_unsafe_configuration"
