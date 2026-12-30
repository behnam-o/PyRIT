# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from sqlalchemy.dialects import mssql
from sqlalchemy.schema import CreateIndex, CreateTable

from pyrit.memory.memory_models import EnvironmentActorEntry, EnvironmentEventEntry, EnvironmentRunEntry
from pyrit.memory.migration import check_schema_migrations

REVISION = "aac430072d8e"
PREVIOUS = "7f79f84535f1"
TABLES = ("EnvironmentRuns", "EnvironmentActors", "EnvironmentEvents")


def _config(connection: sa.Connection) -> Config:
    config = Config()
    config.set_main_option("script_location", str(Path(__file__).resolve().parents[3] / "pyrit" / "memory" / "alembic"))
    config.attributes.update(connection=connection, version_table="pyrit_memory_alembic_version")
    return config


def test_environment_runs_migration_upgrades_and_downgrades() -> None:
    engine = sa.create_engine("sqlite:///:memory:")
    try:
        with engine.begin() as connection:
            config = _config(connection)
            command.upgrade(config, PREVIOUS)
            assert not set(TABLES) & set(sa.inspect(connection).get_table_names())
            command.upgrade(config, REVISION)
            inspector = sa.inspect(connection)
            assert {key["referred_table"] for key in inspector.get_foreign_keys("EnvironmentRuns")} == {"Conversations"}
            assert {key["referred_table"] for key in inspector.get_foreign_keys("EnvironmentEvents")} == {
                "EnvironmentRuns",
                "EnvironmentActors",
                "EnvironmentEvents",
                "PromptMemoryEntries",
            }
            assert {index["name"] for index in inspector.get_indexes("EnvironmentEvents")} >= {
                "ix_EnvironmentEvents_actor_id",
                "ix_EnvironmentEvents_target_event_id",
                "ix_EnvironmentEvents_source_piece_id",
            }
            command.downgrade(config, PREVIOUS)
            assert not set(TABLES) & set(sa.inspect(connection).get_table_names())
            command.upgrade(config, "head")
        check_schema_migrations(engine=engine)
    finally:
        engine.dispose()


@pytest.mark.parametrize("entry", [EnvironmentRunEntry, EnvironmentActorEntry, EnvironmentEventEntry])
def test_environment_run_schema_compiles_for_sql_server(entry: type) -> None:
    dialect = mssql.dialect()
    table = entry.__table__
    assert f"CREATE TABLE [{table.name}]" in str(CreateTable(table).compile(dialect=dialect))
    for index in table.indexes:
        CreateIndex(index).compile(dialect=dialect)
