import ast
import json
from types import SimpleNamespace

import pytest
lazy from botocore.exceptions import ClientError

from tools import check_test_health as health

pytestmark = pytest.mark.component


@pytest.mark.parametrize(
    ("contents", "no_skips", "valid"),
    [
        ("<testcase/>", True, True),
        ("<testcase/><testcase><skipped/></testcase>", False, True),
        ("", False, False),
        ("<testcase><skipped/></testcase>", False, False),
        ("<testcase/><testcase><skipped/></testcase>", True, False),
        ("<testcase><failure/></testcase>", False, False),
        ("<testcase><error/></testcase>", False, False),
    ],
)
def test_junit_requires_executed_successes_and_checks_backend_skips(
    tmp_path, contents, no_skips, valid
):
    report = tmp_path / "result.xml"
    report.write_text(
        f"<testsuites><testsuite>{contents}</testsuite></testsuites>", encoding="utf-8"
    )
    if valid:
        counts = health.validate_junit(report, require_no_skips=no_skips)
        assert counts["executed"] == 1
        assert counts["failure"] == counts["error"] == 0
    else:
        with pytest.raises(ValueError, match="JUnit"):
            health.validate_junit(report, require_no_skips=no_skips)


@pytest.mark.parametrize("code", [0, 2, 5])
def test_run_preserves_pytest_exit_status_and_records_elapsed_time(
    tmp_path, monkeypatch, code
):
    report = tmp_path / "result.xml"
    report.write_text("stale report", encoding="utf-8")

    def run(command, *, cwd, env, check):
        assert not report.exists()
        assert cwd == tmp_path
        assert env["PYTHONHASHSEED"] == "17"
        assert env["PYTHONPATH"].split(health.os.pathsep) == [
            str(tmp_path / "src"),
            str(tmp_path),
        ]
        assert "--randomly-seed=17" in command
        assert check is False
        report.write_text(
            "<testsuites><testsuite><testcase/></testsuite></testsuites>",
            encoding="utf-8",
        )
        return SimpleNamespace(returncode=code)

    ticks = iter([10.0, 12.5])
    monkeypatch.setattr(health.subprocess, "run", run)
    monkeypatch.setattr(health.time, "perf_counter", lambda: next(ticks))
    assert health.run_pytest(tmp_path, ["tests/"], report, 17) == (code, 2.5)


@pytest.mark.parametrize(
    ("profile", "elapsed", "exit_code"),
    [
        ("unit", 29, 0),
        ("unit", 30, 0),
        ("unit", 31, 1),
        ("component", 420, 0),
        ("component", 421, 1),
        ("integration", 420, 0),
        ("integration", 421, 1),
        ("all", 900, 0),
        ("all", 901, 1),
        ("redis", 60, 0),
        ("redis", 61, 1),
        ("mysql-8.4", 300, 0),
        ("mysql-8.4", 301, 1),
        ("mysql-9.7", 300, 0),
        ("mysql-9.7", 301, 1),
        ("postgresql", 120, 0),
        ("postgresql", 121, 1),
        ("s3", 60, 0),
        ("s3", 61, 1),
    ],
)
def test_main_enforces_the_profile_time_limit(
    tmp_path, monkeypatch, profile, elapsed, exit_code
):
    report = tmp_path / "result.xml"
    for name in health.BACKEND_ENVIRONMENT.get(profile, ()):
        monkeypatch.setenv(name, "1" if name == "CFMS_TEST_S3_WRITE" else "configured")

    def run(_root, _arguments, path, _seed, *, expect_gil=None):
        assert expect_gil is None
        path.write_text(
            "<testsuites><testsuite><testcase/></testsuite></testsuites>",
            encoding="utf-8",
        )
        return 0, elapsed

    monkeypatch.setattr(health, "run_pytest", run)
    assert (
        health.main(["run", "--profile", profile, "--report", str(report)]) == exit_code
    )
    summary = json.loads(report.with_suffix(".json").read_text())
    assert summary["elapsed_seconds"] == elapsed
    assert summary["returncode"] == exit_code
    assert summary["pytest_returncode"] == 0
    assert isinstance(summary["gil_enabled"], bool)
    assert isinstance(summary["free_threaded_build"], bool)


def test_configured_backend_requires_environment_before_running(tmp_path, monkeypatch):
    monkeypatch.delenv("CFMS_TEST_REDIS_URL", raising=False)
    assert (
        health.main(
            ["run", "--profile", "redis", "--report", str(tmp_path / "result.xml")]
        )
        == 1
    )
    assert not (tmp_path / "result.xml").exists()


@pytest.mark.parametrize("ready", [True, False])
def test_s3_readiness_checks_the_bucket_and_closes_the_client(monkeypatch, ready):
    pytest.importorskip("botocore")
    closed = []

    def head_bucket(*, Bucket):
        assert Bucket == "dedicated"
        if not ready:
            raise ClientError({"Error": {"Code": "NoSuchBucket"}}, "HeadBucket")

    client = SimpleNamespace(head_bucket=head_bucket, close=lambda: closed.append(True))
    monkeypatch.setenv("CFMS_TEST_S3_BUCKET", "dedicated")
    monkeypatch.setenv("CFMS_TEST_S3_ENDPOINT_URL", "http://127.0.0.1:8333")
    monkeypatch.setattr(
        health, "boto3", SimpleNamespace(client=lambda *_args, **_kwargs: client)
    )
    if ready:
        health.wait_for_s3(timeout_seconds=0)
    else:
        with pytest.raises(TimeoutError, match="Dedicated S3 bucket") as caught:
            health.wait_for_s3(timeout_seconds=0)
        assert isinstance(caught.value.__cause__, ClientError)
    assert closed == [True]


@pytest.mark.parametrize("exit_code", [1, 2, 5])
def test_main_does_not_retry_or_hide_pytest_failures(tmp_path, monkeypatch, exit_code):
    calls = []

    def run(*_args, **_kwargs):
        calls.append(True)
        return exit_code, 1.0

    monkeypatch.setattr(health, "run_pytest", run)
    assert health.main(["run", "--report", str(tmp_path / "result.xml")]) == exit_code
    assert calls == [True]


@pytest.mark.parametrize(
    ("expect_gil", "gil_enabled", "free_threaded_build", "should_succeed"),
    [
        ("disabled", False, 1, True),
        ("disabled", True, 1, False),
        ("disabled", False, 0, False),
        ("enabled", True, 0, True),
        ("enabled", True, 1, True),
        ("enabled", False, 1, False),
    ],
)
def test_main_validates_expected_gil_mode(
    tmp_path,
    monkeypatch,
    expect_gil,
    gil_enabled,
    free_threaded_build,
    should_succeed,
):
    report = tmp_path / "result.xml"
    calls = []

    def run(_root, _arguments, path, _seed, *, expect_gil=None):
        calls.append(expect_gil)
        path.write_text(
            "<testsuites><testsuite><testcase/></testsuite></testsuites>",
            encoding="utf-8",
        )
        return 0, 1.0

    monkeypatch.setattr(health.sys, "_is_gil_enabled", lambda: gil_enabled)
    monkeypatch.setattr(
        health.sysconfig,
        "get_config_var",
        lambda name: free_threaded_build if name == "Py_GIL_DISABLED" else None,
    )
    monkeypatch.setattr(health, "run_pytest", run)

    code = health.main(
        [
            "run",
            "--profile",
            "unit",
            "--expect-gil",
            expect_gil,
            "--report",
            str(report),
        ]
    )
    assert code == (0 if should_succeed else 1)
    if should_succeed:
        assert calls == [expect_gil]
        summary = json.loads(report.with_suffix(".json").read_text(encoding="utf-8"))
        assert summary["gil_enabled"] is gil_enabled
        assert summary["free_threaded_build"] is bool(free_threaded_build)
    else:
        assert calls == []
        assert not report.exists()


@pytest.mark.parametrize(
    ("initial_warnings", "expected_warnings"),
    [
        (None, health.GIL_REENABLE_WARNING),
        ("default", f"default,{health.GIL_REENABLE_WARNING}"),
        (
            f"default,{health.GIL_REENABLE_WARNING}",
            f"default,{health.GIL_REENABLE_WARNING}",
        ),
    ],
)
def test_run_pytest_propagates_gil_warning_error_when_expecting_disabled(
    tmp_path, monkeypatch, initial_warnings, expected_warnings
):
    report = tmp_path / "result.xml"
    if initial_warnings is None:
        monkeypatch.delenv("PYTHONWARNINGS", raising=False)
    else:
        monkeypatch.setenv("PYTHONWARNINGS", initial_warnings)

    captured_env = {}

    def run(command, *, cwd, env, check):
        captured_env.update(env)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(health.subprocess, "run", run)
    assert (
        health.run_pytest(tmp_path, ["tests/"], report, None, expect_gil="disabled")[0]
        == 0
    )
    assert captured_env["PYTHONWARNINGS"] == expected_warnings


def _node_exists(node_id: str) -> bool:
    file_part, *qual_parts = node_id.split("::")
    path = health.PROJECT_ROOT / file_part
    if not path.is_file():
        return False
    if not qual_parts:
        return True
    node: ast.AST = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for part in qual_parts:
        body = getattr(node, "body", ())
        matches = [
            child
            for child in body
            if isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            and child.name == part
        ]
        if not matches:
            return False
        node = matches[0]
    return True


def test_configured_isolated_and_backend_test_nodes_exist():
    configured = [
        *health.ISOLATED_NODES,
        *health.MYSQL_PATHS,
        *(
            arg
            for args in health.PROFILES.values()
            for arg in args
            if arg.startswith("tests/") and arg != "tests/"
        ),
    ]
    missing = [node for node in configured if not _node_exists(node)]
    assert missing == []
