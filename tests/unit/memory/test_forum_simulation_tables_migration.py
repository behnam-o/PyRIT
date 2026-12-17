# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

from pathlib import Path

import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from sqlalchemy.dialects import mssql
from sqlalchemy.schema import CreateTable

from pyrit.memory.memory_models import Base
from pyrit.memory.migration import check_schema_migrations

REVISION = "64d2b5929d94"
PREVIOUS = "9eb25f4dd8ef"
TABLES = {
    "ForumSimulationEntries",
    "ForumPersonaEntries",
    "ForumTurnEntries",
    "ForumPostEntries",
    "ForumCommentEntries",
    "ForumVoteEntries",
}


def _config(connection: sa.Connection) -> Config:
    config = Config()
    config.set_main_option("script_location", str(Path(__file__).resolve().parents[3] / "pyrit" / "memory" / "alembic"))
    config.attributes.update(connection=connection, version_table="pyrit_memory_alembic_version")
    return config


def test_forum_simulation_tables_migration_upgrades_and_downgrades() -> None:
    engine = sa.create_engine("sqlite:///:memory:")
    try:
        with engine.begin() as connection:
            config = _config(connection)
            command.upgrade(config, PREVIOUS)
            assert not TABLES & set(sa.inspect(connection).get_table_names())
            command.upgrade(config, REVISION)
            inspector = sa.inspect(connection)
            assert set(inspector.get_table_names()) >= TABLES
            assert {key["referred_table"] for key in inspector.get_foreign_keys("ForumVoteEntries")} == {
                "ForumSimulationEntries",
                "ForumTurnEntries",
                "ForumPostEntries",
                "ForumCommentEntries",
            }
            assert {key["referred_table"] for key in inspector.get_foreign_keys("ForumPersonaEntries")} == {
                "ForumSimulationEntries",
                "SeedIdentifiers",
            }
            command.downgrade(config, PREVIOUS)
            assert not TABLES & set(sa.inspect(connection).get_table_names())
            command.upgrade(config, "head")
        check_schema_migrations(engine=engine)
    finally:
        engine.dispose()


def test_forum_simulation_tables_compile_for_sql_server() -> None:
    dialect = mssql.dialect()
    for name in TABLES:
        assert f"CREATE TABLE [{name}]" in str(CreateTable(Base.metadata.tables[name]).compile(dialect=dialect))
