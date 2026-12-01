import pytest
from sqlalchemy.dialects import mysql, postgresql
from sqlalchemy.schema import CreateTable

from include.database.models.identity import User


@pytest.mark.unit
@pytest.mark.parametrize("dialect", [mysql.dialect(), postgresql.dialect()])
def test_user_secret_constraints_compile_for_supported_dialects(dialect):
    ddl = str(CreateTable(User.__table__).compile(dialect=dialect))
    assert "secret_key VARCHAR(64) NOT NULL" in ddl
    assert "ck_users_secret_key_nonempty CHECK (length(secret_key) > 0)" in ddl
