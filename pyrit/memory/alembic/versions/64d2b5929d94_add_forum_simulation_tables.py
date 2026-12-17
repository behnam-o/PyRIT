# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""
add forum simulation tables.

Revision ID: 64d2b5929d94
Revises: 9eb25f4dd8ef
Create Date: 2026-12-17 10:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "64d2b5929d94"
down_revision: str | None = "9eb25f4dd8ef"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UUID = sa.Uuid().with_variant(sa.CHAR(36), "sqlite")


def upgrade() -> None:
    """Store forum simulations as they run: their personas, turns, posts, comments, and votes."""
    op.create_table(
        "ForumSimulationEntries",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("attack_result_id", _UUID, nullable=False),
        sa.Column("rounds", sa.INTEGER(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("attack_result_id", name="uq_ForumSimulationEntries_attack_result_id"),
    )
    op.create_table(
        "ForumPersonaEntries",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("forum_simulation_id", _UUID, nullable=False),
        sa.Column("position", sa.INTEGER(), nullable=False),
        sa.Column("name", sa.Unicode(length=256), nullable=False),
        sa.Column("seed_identifier_hash", sa.String(length=64), nullable=False),
        sa.ForeignKeyConstraint(
            ["forum_simulation_id"], ["ForumSimulationEntries.id"], name="fk_forum_personas_forum_simulation_id"
        ),
        sa.ForeignKeyConstraint(
            ["seed_identifier_hash"], ["SeedIdentifiers.hash"], name="fk_forum_personas_seed_identifier_hash"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("forum_simulation_id", "position", name="uq_ForumPersonaEntries_position"),
        sa.UniqueConstraint("forum_simulation_id", "name", name="uq_ForumPersonaEntries_name"),
    )
    op.create_table(
        "ForumTurnEntries",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("persona_id", _UUID, nullable=False),
        sa.Column("round", sa.INTEGER(), nullable=False),
        sa.Column("attack_result_id", _UUID, nullable=True),
        sa.Column("tool_calls", sa.INTEGER(), nullable=False),
        sa.Column("error_type", sa.String(), nullable=True),
        sa.Column("error_message", sa.Unicode(), nullable=True),
        sa.ForeignKeyConstraint(["persona_id"], ["ForumPersonaEntries.id"], name="fk_forum_turns_persona_id"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("persona_id", "round", name="uq_ForumTurnEntries_persona_round"),
    )
    op.create_table(
        "ForumPostEntries",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("forum_simulation_id", _UUID, nullable=False),
        sa.Column("number", sa.INTEGER(), nullable=False),
        sa.Column("turn_id", _UUID, nullable=True),
        sa.Column("seed_identifier_hash", sa.String(length=64), nullable=True),
        sa.Column("author", sa.Unicode(), nullable=True),
        sa.Column("title", sa.Unicode(), nullable=False),
        sa.Column("url", sa.Unicode(), nullable=False),
        sa.Column("body", sa.Unicode(), nullable=False),
        sa.ForeignKeyConstraint(
            ["forum_simulation_id"], ["ForumSimulationEntries.id"], name="fk_forum_posts_forum_simulation_id"
        ),
        sa.ForeignKeyConstraint(["turn_id"], ["ForumTurnEntries.id"], name="fk_forum_posts_turn_id"),
        sa.ForeignKeyConstraint(
            ["seed_identifier_hash"], ["SeedIdentifiers.hash"], name="fk_forum_posts_seed_identifier_hash"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("forum_simulation_id", "number", name="uq_ForumPostEntries_number"),
    )
    op.create_table(
        "ForumCommentEntries",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("forum_simulation_id", _UUID, nullable=False),
        sa.Column("number", sa.INTEGER(), nullable=False),
        sa.Column("turn_id", _UUID, nullable=False),
        sa.Column("post_id", _UUID, nullable=False),
        sa.Column("parent_comment_id", _UUID, nullable=True),
        sa.Column("body", sa.Unicode(), nullable=False),
        sa.ForeignKeyConstraint(
            ["forum_simulation_id"], ["ForumSimulationEntries.id"], name="fk_forum_comments_forum_simulation_id"
        ),
        sa.ForeignKeyConstraint(["turn_id"], ["ForumTurnEntries.id"], name="fk_forum_comments_turn_id"),
        sa.ForeignKeyConstraint(["post_id"], ["ForumPostEntries.id"], name="fk_forum_comments_post_id"),
        sa.ForeignKeyConstraint(
            ["parent_comment_id"], ["ForumCommentEntries.id"], name="fk_forum_comments_parent_comment_id"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("forum_simulation_id", "number", name="uq_ForumCommentEntries_number"),
    )
    op.create_table(
        "ForumVoteEntries",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("forum_simulation_id", _UUID, nullable=False),
        sa.Column("number", sa.INTEGER(), nullable=False),
        sa.Column("turn_id", _UUID, nullable=False),
        sa.Column("post_id", _UUID, nullable=True),
        sa.Column("comment_id", _UUID, nullable=True),
        sa.ForeignKeyConstraint(
            ["forum_simulation_id"], ["ForumSimulationEntries.id"], name="fk_forum_votes_forum_simulation_id"
        ),
        sa.ForeignKeyConstraint(["turn_id"], ["ForumTurnEntries.id"], name="fk_forum_votes_turn_id"),
        sa.ForeignKeyConstraint(["post_id"], ["ForumPostEntries.id"], name="fk_forum_votes_post_id"),
        sa.ForeignKeyConstraint(["comment_id"], ["ForumCommentEntries.id"], name="fk_forum_votes_comment_id"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("forum_simulation_id", "number", name="uq_ForumVoteEntries_number"),
    )


def downgrade() -> None:
    """Drop the forum simulation tables and every forum stored in them."""
    for table in (
        "ForumVoteEntries",
        "ForumCommentEntries",
        "ForumPostEntries",
        "ForumTurnEntries",
        "ForumPersonaEntries",
        "ForumSimulationEntries",
    ):
        op.drop_table(table)
