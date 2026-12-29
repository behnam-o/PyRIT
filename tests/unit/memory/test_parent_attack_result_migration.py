# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import sqlalchemy as sa
from alembic import command
from alembic.config import Config

from pyrit.memory.migration import check_schema_migrations

REVISION = "d810bab06313"
PARENT_REVISION = "7f79f84535f1"


def _config(connection: sa.Connection) -> Config:
    config = Config()
    config.set_main_option("script_location", str(Path(__file__).resolve().parents[3] / "pyrit" / "memory" / "alembic"))
    config.attributes.update(connection=connection, version_table="pyrit_memory_alembic_version")
    return config


def _insert_result(connection: sa.Connection, *, metadata: dict[str, Any] | None = None) -> str:
    result_id = str(uuid.uuid4())
    connection.execute(
        sa.text(
            "INSERT INTO AttackResultEntries "
            "(id, conversation_id, objective, executed_turns, execution_time_ms, outcome, attack_metadata, timestamp) "
            "VALUES (:id, :id, 'objective', 0, 0, 'success', :metadata, :timestamp)"
        ),
        {"id": result_id, "metadata": json.dumps(metadata) if metadata else None, "timestamp": datetime.now(UTC)},
    )
    return result_id


def test_parent_attack_result_migration_links_the_children_saved_parents_list() -> None:
    engine = sa.create_engine("sqlite:///:memory:")
    try:
        with engine.begin() as connection:
            config = _config(connection)
            command.upgrade(config, PARENT_REVISION)
            steps = [_insert_result(connection) for _ in range(2)]
            decomposition = _insert_result(
                connection,
                metadata={
                    "decomposition": {
                        "steps": [
                            {"status": "answered", "result_id": steps[0].upper()},
                            {"status": "no_reply"},
                            {"status": "answered", "result_id": steps[1]},
                        ]
                    }
                },
            )
            attempts = [_insert_result(connection) for _ in range(2)]
            sequence = _insert_result(connection, metadata={"child_attack_result_ids": attempts})
            reused = _insert_result(
                connection, metadata={"child_attack_result_ids": attempts, "cached_from_attack_result_id": sequence}
            )

            command.upgrade(config, REVISION)

            rows = connection.execute(sa.text("SELECT id, parent_attack_result_id FROM AttackResultEntries")).all()
            assert dict(rows) == {
                steps[0]: decomposition,
                steps[1]: decomposition,
                attempts[0]: sequence,
                attempts[1]: sequence,
                decomposition: None,
                sequence: None,
                reused: None,
            }
            command.downgrade(config, PARENT_REVISION)
            columns = {column["name"] for column in sa.inspect(connection).get_columns("AttackResultEntries")}
            assert "parent_attack_result_id" not in columns
            command.upgrade(config, "head")
        check_schema_migrations(engine=engine)
    finally:
        engine.dispose()
