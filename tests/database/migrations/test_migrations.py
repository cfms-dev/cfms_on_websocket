from pathlib import Path

import pytest
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import inspect

import include.database.models  # noqa: F401
from alembic import command
from include.database.session import Base

pytestmark = pytest.mark.component
_ALEMBIC_INI = Path(__file__).resolve().parents[3] / "src/alembic.ini"


def test_retained_revision_chain_round_trips_to_head(sqlite_engine_factory):
    config = Config(_ALEMBIC_INI)
    scripts = ScriptDirectory.from_config(config)
    assert scripts.get_base() == "a66108639ed7"
    expected_heads = tuple(scripts.get_heads())
    assert expected_heads == ("a66108639ed7",)
    engine = sqlite_engine_factory()
    Base.metadata.create_all(engine)
    with engine.connect() as connection:
        config.attributes["connection"] = connection
        command.stamp(config, "head")
        command.downgrade(config, "base")
        assert (
            MigrationContext.configure(connection).get_current_heads() != expected_heads
        )
        tables_downgraded = set(inspect(connection).get_table_names())
        assert {
            "compiled_access_rule_sets",
            "object_access_entries",
            "userblock_entries",
        } <= tables_downgraded
        assert tables_downgraded.isdisjoint(
            {"dacl_rules", "dacl_rule_clauses", "dacl_rule_atoms"}
        )

        command.upgrade(config, "head")
        assert (
            MigrationContext.configure(connection).get_current_heads() == expected_heads
        )
        tables_upgraded = set(inspect(connection).get_table_names())
        assert {"dacl_rules", "dacl_rule_clauses", "dacl_rule_atoms"} <= tables_upgraded
        assert tables_upgraded.isdisjoint(
            {
                "compiled_access_rule_sets",
                "object_access_entries",
                "userblock_entries",
            }
        )
