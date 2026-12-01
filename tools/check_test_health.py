"""Run pytest with reproducible ordering, whole-process timing and JUnit checks."""

import argparse
import json
import os
import platform
import subprocess
import sys
import sysconfig
import time
from pathlib import Path
from xml.etree import ElementTree as ET

lazy import boto3
lazy from botocore.config import Config
lazy from botocore.exceptions import BotoCoreError, ClientError

PROJECT_ROOT = Path(__file__).resolve().parents[1]
GIL_REENABLE_WARNING = (
    "error:The global interpreter lock (GIL) has been enabled:RuntimeWarning"
)
MYSQL_PATHS = (
    "tests/scheduling/test_engine_shared_database.py",
    "tests/scheduling/test_engine.py::test_runtime_state_initialization_is_atomic_on_shared_database",
    "tests/domains/documents/test_upload_cleanup_mysql.py",
    "tests/domains/documents/test_rate_limits_mysql.py",
    "tests/database/migrations/test_cacl_migration_mysql.py",
    "tests/database/test_options_mysql.py",
    "tests/database/test_system_states_mysql.py",
    "tests/domains/operations/test_comments_mysql.py",
    "tests/domains/operations/test_lockdown_mysql.py",
)
PROFILES = {
    **{
        layer: ["tests/", "-m", f"{layer} and not stress"]
        for layer in ("unit", "component", "integration")
    },
    "all": ["tests/", "-m", "not stress"],
    "redis": ["tests/providers/test_redis_lua_integration.py"],
    "mysql-8.4": [*MYSQL_PATHS, "-k", "mysql"],
    "mysql-9.7": [*MYSQL_PATHS, "-k", "mysql"],
    "postgresql": [
        "tests/scheduling/test_engine_shared_database.py",
        "tests/scheduling/test_engine.py::test_runtime_state_initialization_is_atomic_on_shared_database",
        "-k",
        "postgresql",
    ],
    "s3": ["tests/providers/test_s3_compatibility_integration.py"],
}
BACKEND_ENVIRONMENT = {
    "redis": ("CFMS_TEST_REDIS_URL",),
    "mysql-8.4": ("CFMS_TEST_MYSQL_URL",),
    "mysql-9.7": ("CFMS_TEST_MYSQL_URL",),
    "postgresql": ("CFMS_TEST_POSTGRESQL_URL",),
    "s3": ("CFMS_TEST_S3_WRITE", "CFMS_TEST_S3_BUCKET", "CFMS_TEST_S3_ENDPOINT_URL"),
}
TIME_LIMIT_SECONDS = {
    "unit": 30,
    "component": 420,
    "integration": 420,
    "all": 900,
    "redis": 60,
    "mysql-8.4": 300,
    "mysql-9.7": 300,
    "postgresql": 120,
    "s3": 60,
}
ISOLATED_NODES = (
    *[
        f"tests/domains/access/test_access.py::TestCaclDaclEndpoints::{name}"
        for name in (
            "test_document_and_directory_dacl_round_trip_and_annotations",
            "test_soft_anti_lockout_and_explicit_override",
            "test_create_with_initial_dacl_requires_write_dacl_on_parent",
        )
    ],
    "tests/domains/access/test_access.py::TestCaclAuthorizationSemantics::test_ancestor_traverse_and_bypass_traverse_checking_permission",
    "tests/domains/documents/test_search.py::TestSearch::test_search_directories",
    "tests/domains/documents/test_search.py::TestSearch::test_search_both",
    "tests/domains/security/test_totp.py::TestTotpCredentials::test_confirm_totp_setup_with_valid_token",
    "tests/domains/security/test_totp.py::TestMfaLogin::test_totp_mfa_login_with_valid_token",
)


def validate_junit(path: Path, *, require_no_skips: bool) -> dict[str, int]:
    root = ET.parse(path).getroot()
    cases = root.findall(".//testcase")
    if not cases:
        raise ValueError("JUnit report contains no executed tests")
    counts = {
        tag: sum(case.find(tag) is not None for case in cases)
        for tag in ("skipped", "failure", "error")
    }
    if counts["failure"] or counts["error"]:
        raise ValueError(f"JUnit report contains failures or errors: {counts}")
    if require_no_skips and counts["skipped"]:
        raise ValueError("Backend JUnit report contains skipped tests")
    executed = len(cases) - counts["skipped"]
    if executed == 0:
        raise ValueError("JUnit report contains only skipped tests")
    return {"executed": executed, **counts}


def _validate_expected_gil(expect_gil: str | None) -> tuple[bool, bool]:
    gil_enabled = sys._is_gil_enabled()
    free_threaded_build = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))
    if expect_gil == "disabled" and (not free_threaded_build or gil_enabled):
        raise ValueError(
            "Expected free-threaded Python with GIL disabled, "
            f"got free_threaded_build={free_threaded_build}, gil_enabled={gil_enabled}"
        )
    if expect_gil == "enabled" and not gil_enabled:
        raise ValueError(
            "Expected GIL-enabled Python, "
            f"got free_threaded_build={free_threaded_build}, gil_enabled={gil_enabled}"
        )
    return gil_enabled, free_threaded_build


def run_pytest(
    root: Path,
    arguments: list[str],
    report: Path,
    seed: int | None,
    *,
    expect_gil: str | None = None,
) -> tuple[int, float]:
    report.parent.mkdir(parents=True, exist_ok=True)
    report.unlink(missing_ok=True)
    environment = os.environ.copy()
    environment["PYTHONPATH"] = os.pathsep.join((str(root / "src"), str(root)))
    if expect_gil == "disabled":
        warning_entries = [
            entry for entry in environment.get("PYTHONWARNINGS", "").split(",") if entry
        ]
        if GIL_REENABLE_WARNING not in warning_entries:
            warning_entries.append(GIL_REENABLE_WARNING)
        environment["PYTHONWARNINGS"] = ",".join(warning_entries)
    command = [
        sys.executable,
        "-m",
        "pytest",
        *arguments,
        "-q",
        f"--junitxml={report}",
        "--durations=25",
    ]
    if seed is not None:
        environment["PYTHONHASHSEED"] = str(seed)
        command.extend(("-p", "randomly", f"--randomly-seed={seed}"))
    else:
        command.extend(("-p", "no:randomly"))
    started = time.perf_counter()
    result = subprocess.run(command, cwd=root, env=environment, check=False)
    return result.returncode, time.perf_counter() - started


def wait_for_s3(timeout_seconds: float = 30) -> None:
    client = boto3.client(
        "s3",
        endpoint_url=os.environ["CFMS_TEST_S3_ENDPOINT_URL"],
        config=Config(
            connect_timeout=1,
            read_timeout=2,
            retries={"total_max_attempts": 1},
            s3={"addressing_style": "path"},
        ),
    )
    deadline = time.monotonic() + timeout_seconds
    try:
        while True:
            try:
                client.head_bucket(Bucket=os.environ["CFMS_TEST_S3_BUCKET"])
                return
            except (BotoCoreError, ClientError) as exc:
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        "Dedicated S3 bucket did not become ready"
                    ) from exc
                time.sleep(0.2)
    finally:
        client.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("run", "isolate", "wait-s3"))
    parser.add_argument("--profile", choices=PROFILES, default="all")
    parser.add_argument(
        "--report", type=Path, default=PROJECT_ROOT / "test-results" / "health.xml"
    )
    parser.add_argument("--seed", type=int)
    parser.add_argument("--expect-gil", choices=("enabled", "disabled"))
    options = parser.parse_args(argv)
    if options.seed is not None and not 0 <= options.seed <= 0xFFFFFFFF:
        parser.error("seed must be a 32-bit unsigned integer")
    report = options.report.resolve()
    try:
        if options.mode == "wait-s3":
            wait_for_s3()
            return 0
        gil_enabled, free_threaded_build = _validate_expected_gil(options.expect_gil)
        for name in BACKEND_ENVIRONMENT.get(options.profile, ()):
            if not os.environ.get(name):
                raise ValueError(f"{name} is required for {options.profile}")
        if options.profile == "s3" and os.environ["CFMS_TEST_S3_WRITE"] != "1":
            raise ValueError("CFMS_TEST_S3_WRITE must be 1")
        limit = TIME_LIMIT_SECONDS[options.profile]
        arguments = [PROFILES[options.profile]]
        if options.mode == "isolate":
            arguments = [[node] for node in ISOLATED_NODES]
            limit = 60
        for index, selection in enumerate(arguments):
            case_report = (
                report
                if len(arguments) == 1
                else report.with_stem(f"{report.stem}-{index + 1}")
            )
            code, elapsed = run_pytest(
                PROJECT_ROOT,
                selection,
                case_report,
                options.seed,
                expect_gil=options.expect_gil,
            )
            summary = {
                "profile": options.profile,
                "seed": options.seed,
                "elapsed_seconds": elapsed,
                "limit_seconds": limit,
                "pytest_returncode": code,
                "returncode": code or int(elapsed > limit),
                "python": platform.python_version(),
                "platform": sys.platform,
                "gil_enabled": gil_enabled,
                "free_threaded_build": free_threaded_build,
            }
            if code == 0:
                summary.update(
                    validate_junit(
                        case_report,
                        require_no_skips=options.profile in BACKEND_ENVIRONMENT,
                    )
                )
            case_report.with_suffix(".json").write_text(
                json.dumps(summary, indent=2) + "\n", encoding="utf-8"
            )
            print(json.dumps(summary), flush=True)
            if code != 0:
                return code
            if elapsed > limit:
                raise ValueError(
                    f"{options.profile} exceeded time limit: {elapsed:.2f}s > {limit:.2f}s"
                )
    except (OSError, ValueError, KeyError, ET.ParseError) as exc:
        print(f"Test health check failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
