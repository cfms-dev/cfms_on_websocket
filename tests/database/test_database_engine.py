import sqlite3

import pytest
from sqlalchemy.engine import URL
from sqlalchemy.pool import SingletonThreadPool

from include.config import paths
from include.config.constants import DEFAULT_TOKEN_EXPIRY_SECONDS
from include.config.validation import DatabasePoolPolicy
from include.database import engine as engine_module
from include.database.engine import create_database_engine, database_url


@pytest.mark.unit
@pytest.mark.parametrize(
    ("config", "expected_driver", "expected_query"),
    [
        (
            {
                "type": "mysql",
                "host": "database.example",
                "port": 3306,
                "username": "cfms",
                "password": "secret@/value",
                "name": "app_db",
                "charset": "utf8mb4",
            },
            "mysql+mysqlconnector",
            {"charset": "utf8mb4"},
        ),
        (
            {
                "type": "postgresql",
                "host": "database.example",
                "port": 5432,
                "username": "cfms",
                "password": "secret@/value",
                "name": "app_db",
            },
            "postgresql+psycopg",
            {},
        ),
    ],
    ids=["mysql", "postgresql"],
)
def test_external_database_url_maps_driver_and_redacts_password(
    config, expected_driver, expected_query
):
    url = database_url(config)

    assert isinstance(url, URL)
    assert url.drivername == expected_driver
    assert url.host == "database.example"
    assert url.username == "cfms"
    assert url.database == "app_db"
    assert url.password == "secret@/value"
    assert url.query == expected_query
    assert "secret" not in str(url)


@pytest.mark.unit
def test_sqlite_database_url_resolves_relative_files_against_executable_root(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(paths, "EXECUTABLE_ABSPATH", tmp_path)
    absolute_file = tmp_path / "subdir" / "absolute.db"

    assert database_url({"type": "sqlite", "file": ":memory:"}).database == ":memory:"
    assert database_url({"type": "sqlite", "file": "relative.db"}).database == str(
        tmp_path / "relative.db"
    )
    assert database_url({"type": "sqlite", "file": str(absolute_file)}).database == str(
        absolute_file
    )


@pytest.mark.unit
def test_database_url_rejects_unknown_database_type():
    with pytest.raises(ValueError, match="oracle"):
        database_url({"type": "oracle"})


@pytest.mark.unit
@pytest.mark.parametrize(
    ("config", "create_kwargs", "expected_echo", "expected_pool"),
    [
        pytest.param(
            {
                "type": "postgresql",
                "host": "database.example",
                "port": 5432,
                "username": "cfms",
                "password": "secret",
                "name": "app_db",
            },
            {},
            False,
            DatabasePoolPolicy(),
            id="postgresql-defaults",
        ),
        pytest.param(
            {
                "type": "postgresql",
                "host": "database.example",
                "port": 5432,
                "username": "cfms",
                "password": "secret",
                "name": "app_db",
                "pool": {"size": 3, "max_overflow": 4, "timeout_seconds": 0.5},
            },
            {"echo": True},
            True,
            DatabasePoolPolicy(size=3, max_overflow=4, timeout_seconds=0.5),
            id="postgresql-custom-pool-and-echo",
        ),
        pytest.param(
            {
                "type": "mysql",
                "host": "database.example",
                "port": 3306,
                "username": "cfms",
                "password": "secret",
                "name": "app_db",
                "charset": "utf8mb4",
                "pool": {"size": 8},
            },
            {},
            False,
            DatabasePoolPolicy(size=8),
            id="mysql-partial-pool-uses-policy-defaults",
        ),
    ],
)
def test_external_database_engine_applies_recycle_pool_policy_and_options(
    monkeypatch, config, create_kwargs, expected_echo, expected_pool
):
    created = []
    expected_engine = object()

    def capture_create_engine(url, **options):
        created.append((url, options))
        return expected_engine

    monkeypatch.setattr(engine_module, "create_engine", capture_create_engine)

    result = engine_module.create_database_engine(config, **create_kwargs)

    assert result is expected_engine
    assert len(created) == 1
    url, options = created[0]
    assert url == database_url(config)
    assert options["pool_recycle"] == DEFAULT_TOKEN_EXPIRY_SECONDS
    assert options.get("echo", False) is expected_echo
    assert options.get("execution_options", {}).get("preserve_rowcount") is True
    assert options["pool_size"] == expected_pool.size
    assert options["max_overflow"] == expected_pool.max_overflow
    assert options["pool_timeout"] == expected_pool.timeout_seconds


@pytest.mark.unit
@pytest.mark.parametrize(
    ("file_value", "expects_pool_options"),
    [
        pytest.param("runtime.db", True, id="file-sqlite"),
        pytest.param(":memory:", False, id="memory-sqlite"),
    ],
)
def test_sqlite_engine_configures_connect_args_without_statement_cache(
    monkeypatch, tmp_path, file_value, expects_pool_options
):
    created = []
    expected_engine = object()

    def capture_create_engine(url, **options):
        created.append((url, options))
        return expected_engine

    monkeypatch.setattr(paths, "EXECUTABLE_ABSPATH", tmp_path)
    monkeypatch.setattr(engine_module, "create_engine", capture_create_engine)
    monkeypatch.setattr(
        engine_module.event,
        "listens_for",
        lambda _target, _identifier: lambda fn: fn,
    )

    config = {"type": "sqlite", "file": file_value}
    result = engine_module.create_database_engine(config)

    assert result is expected_engine
    assert len(created) == 1
    url, options = created[0]
    assert url == database_url(config)
    assert options["connect_args"] == {
        "timeout": 30,
        "autocommit": sqlite3.LEGACY_TRANSACTION_CONTROL,
        "cached_statements": 0,
    }
    assert options.get("execution_options", {}).get("preserve_rowcount") is True
    assert ("pool_size" in options) is expects_pool_options


@pytest.mark.component
def test_sqlite_engine_applies_runtime_pragmas(tmp_path, request):
    engine = create_database_engine(
        {
            "type": "sqlite",
            "file": str(tmp_path / "runtime.db"),
        }
    )
    request.addfinalizer(engine.dispose)

    with engine.connect() as connection:
        assert connection.get_execution_options()["preserve_rowcount"] is True
        assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
        assert connection.exec_driver_sql("PRAGMA busy_timeout").scalar_one() == 30000
        assert connection.exec_driver_sql("PRAGMA journal_mode").scalar_one() == "wal"
        assert connection.exec_driver_sql("PRAGMA synchronous").scalar_one() == 1


@pytest.mark.component
def test_in_memory_sqlite_keeps_its_dedicated_pool(request):
    engine = create_database_engine(
        {
            "type": "sqlite",
            "file": ":memory:",
            "pool": {"size": 1, "max_overflow": 0, "timeout_seconds": 0},
        }
    )
    request.addfinalizer(engine.dispose)

    assert isinstance(engine.pool, SingletonThreadPool)
