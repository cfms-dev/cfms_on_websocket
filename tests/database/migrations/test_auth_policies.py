from pathlib import Path

import pytest
from alembic.config import Config
from sqlalchemy.dialects import mysql, postgresql
from sqlalchemy.schema import CreateTable

from alembic import command
from include.database.models.auth import UserAuthPublicKey
from include.database.session import Base
from include.extensions.oidc_sso.models import OIDCBase, UserOidcCredential

_ALEMBIC_INI = Path(__file__).resolve().parents[3] / "src/alembic.ini"


@pytest.mark.unit
@pytest.mark.parametrize("dialect", [mysql.dialect(), postgresql.dialect()])
def test_public_key_fingerprint_uses_an_indexable_fixed_length_type(dialect):
    column = UserAuthPublicKey.__table__.c.fingerprint
    assert str(column.type.compile(dialect=dialect)) == (
        "BINARY(32)" if dialect.name == "mysql" else "BYTEA"
    )


@pytest.mark.unit
@pytest.mark.parametrize("dialect", [mysql.dialect(), postgresql.dialect()])
def test_oidc_identity_unique_index_uses_supported_fixed_length_digest(dialect):
    ddl = str(CreateTable(UserOidcCredential.__table__).compile(dialect=dialect))
    assert "UNIQUE (identity_digest)" in ddl
    assert "BINARY(32)" in ddl if dialect.name == "mysql" else "BYTEA" in ddl


@pytest.mark.component
@pytest.mark.parametrize("extension_table_present", [False, True])
def test_autogeneration_excludes_extension_tables(
    sqlite_engine_factory, extension_table_present
):
    engine = sqlite_engine_factory()
    Base.metadata.create_all(engine)
    if extension_table_present:
        OIDCBase.metadata.create_all(engine)
    config = Config(_ALEMBIC_INI)
    with engine.connect() as connection:
        config.attributes["connection"] = connection
        command.stamp(config, "head")
        command.check(config)
