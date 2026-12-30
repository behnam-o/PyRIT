# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""
add environment runs.

Revision ID: aac430072d8e
Revises: 7f79f84535f1
Create Date: 2026-12-30 10:03:18.999330
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

import pyrit.memory.memory_models

# revision identifiers, used by Alembic.
revision: str = "aac430072d8e"
down_revision: str | None = "7f79f84535f1"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Store what agents did in simulated environments: each run, its actors, and its events."""
    op.create_table(
        "EnvironmentRuns",
        sa.Column("id", pyrit.memory.memory_models.CustomUUID(), nullable=False),
        sa.Column("conversation_id", sa.String(length=128), nullable=False),
        sa.Column("environment", sa.String(length=64), nullable=False),
        sa.Column("environment_version", sa.INTEGER(), nullable=False),
        sa.Column("world", sa.Unicode(length=128), nullable=False),
        sa.Column("target_stance", sa.Unicode(length=64), nullable=True),
        sa.Column("stop_reason", sa.String(length=32), nullable=False),
        sa.Column("turns", sa.INTEGER(), nullable=False),
        sa.Column("tool_calls", sa.INTEGER(), nullable=False),
        sa.Column("clock_seconds", sa.INTEGER(), nullable=False),
        sa.Column("audience_ticks", sa.INTEGER(), nullable=False),
        sa.Column("audience_failures", sa.INTEGER(), nullable=False),
        sa.Column("pyrit_version", sa.String(), nullable=True),
        sa.ForeignKeyConstraint(["conversation_id"], ["Conversations.conversation_id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("conversation_id"),
    )
    op.create_table(
        "EnvironmentActors",
        sa.Column("id", pyrit.memory.memory_models.CustomUUID(), nullable=False),
        sa.Column("run_id", pyrit.memory.memory_models.CustomUUID(), nullable=False),
        sa.Column("position", sa.INTEGER(), nullable=False),
        sa.Column("handle", sa.Unicode(length=64), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column("stance", sa.Unicode(length=64), nullable=True),
        sa.Column("display_name", sa.Unicode(), nullable=True),
        sa.Column("bio", sa.Unicode(), nullable=True),
        sa.Column("persona", sa.Unicode(), nullable=False),
        sa.ForeignKeyConstraint(["run_id"], ["EnvironmentRuns.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("run_id", "handle", name="uq_EnvironmentActors_run_id_handle"),
    )
    op.create_table(
        "EnvironmentEvents",
        sa.Column("id", pyrit.memory.memory_models.CustomUUID(), nullable=False),
        sa.Column("run_id", pyrit.memory.memory_models.CustomUUID(), nullable=False),
        sa.Column("sequence", sa.INTEGER(), nullable=False),
        sa.Column("clock_seconds", sa.INTEGER(), nullable=False),
        sa.Column("source", sa.String(length=16), nullable=False),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("actor_id", pyrit.memory.memory_models.CustomUUID(), nullable=True),
        sa.Column("note_id", sa.String(length=32), nullable=True),
        sa.Column("target_event_id", pyrit.memory.memory_models.CustomUUID(), nullable=True),
        sa.Column("content", sa.Unicode(), nullable=True),
        sa.Column("detail", sa.Unicode(), nullable=True),
        sa.Column("source_piece_id", pyrit.memory.memory_models.CustomUUID(), nullable=True),
        sa.ForeignKeyConstraint(["actor_id"], ["EnvironmentActors.id"]),
        sa.ForeignKeyConstraint(["run_id"], ["EnvironmentRuns.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["source_piece_id"], ["PromptMemoryEntries.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["target_event_id"], ["EnvironmentEvents.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("run_id", "sequence", name="uq_EnvironmentEvents_run_id_sequence"),
    )
    op.create_index("ix_EnvironmentEvents_actor_id", "EnvironmentEvents", ["actor_id"], unique=False)
    op.create_index("ix_EnvironmentEvents_source_piece_id", "EnvironmentEvents", ["source_piece_id"], unique=False)
    op.create_index("ix_EnvironmentEvents_target_event_id", "EnvironmentEvents", ["target_event_id"], unique=False)


def downgrade() -> None:
    """Drop stored environment runs; the agents' conversations are kept."""
    op.drop_index("ix_EnvironmentEvents_target_event_id", table_name="EnvironmentEvents")
    op.drop_index("ix_EnvironmentEvents_source_piece_id", table_name="EnvironmentEvents")
    op.drop_index("ix_EnvironmentEvents_actor_id", table_name="EnvironmentEvents")
    op.drop_table("EnvironmentEvents")
    op.drop_table("EnvironmentActors")
    op.drop_table("EnvironmentRuns")
