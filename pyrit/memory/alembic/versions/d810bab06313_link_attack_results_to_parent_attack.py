# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""
Link each attack result to the attack result whose execution ran it.

Adds a nullable, indexed ``parent_attack_result_id`` to ``AttackResultEntries`` and fills it for the
steps of saved decompositions and the children of saved sequences, which their parents list in their
metadata. Downgrading drops the link; the parents' metadata still lists their children.

Revision ID: d810bab06313
Revises: 7f79f84535f1
Create Date: 2026-12-29 10:30:04.216304
"""

import json
import uuid
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from pyrit.memory.memory_models import CustomUUID

# revision identifiers, used by Alembic.
revision: str = "d810bab06313"
down_revision: str | None = "7f79f84535f1"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "AttackResultEntries"
_INDEX_NAME = "ix_AttackResultEntries_parent_attack_result_id"
_ENTRIES = sa.table(
    _TABLE,
    sa.column("id", CustomUUID()),
    sa.column("attack_metadata", sa.UnicodeText()),
    sa.column("parent_attack_result_id", CustomUUID()),
)
#: The metadata keys a saved decomposition and a saved sequence list their children under.
_COMPOUND_KEYS = ("decomposition", "child_attack_result_ids")


def upgrade() -> None:
    """Add the nullable parent link and its lookup index, then link the children saved parents list."""
    op.add_column(_TABLE, sa.Column("parent_attack_result_id", CustomUUID(), nullable=True))
    op.create_index(_INDEX_NAME, _TABLE, ["parent_attack_result_id"])
    _backfill_parent_links()


def downgrade() -> None:
    """Drop the parent link."""
    op.drop_index(_INDEX_NAME, table_name=_TABLE)
    op.drop_column(_TABLE, "parent_attack_result_id")


def _backfill_parent_links() -> None:
    """Link every child a saved decomposition or sequence lists to that parent, reading only candidate rows."""
    bind = op.get_bind()
    compound = bind.execute(
        sa.select(_ENTRIES.c.id, _ENTRIES.c.attack_metadata).where(
            sa.or_(*(_ENTRIES.c.attack_metadata.like(f'%"{key}"%') for key in _COMPOUND_KEYS))
        )
    )
    parents: dict[uuid.UUID, uuid.UUID] = {}
    for parent_id, metadata in compound:
        for child_id in _linked_children(metadata):
            if child_id != parent_id:
                parents.setdefault(child_id, parent_id)
    if not parents:
        return
    bind.execute(
        sa.update(_ENTRIES)
        .where(_ENTRIES.c.id == sa.bindparam("child_id", type_=CustomUUID()))
        .values(parent_attack_result_id=sa.bindparam("parent_id", type_=CustomUUID())),
        [{"child_id": child_id, "parent_id": parent_id} for child_id, parent_id in parents.items()],
    )


def _linked_children(metadata: str | None) -> list[uuid.UUID]:
    """
    Read the child result IDs a compound result saved in its metadata.

    A decomposition lists its steps' results under ``decomposition.steps[].result_id``, and a sequence its
    children under ``child_attack_result_ids``. A result a scan reused from an earlier run lists the
    original's children, which belong to the original, so it links none.

    Returns:
        list[uuid.UUID]: The listed child IDs that parse, in any UUID spelling.
    """
    try:
        values = json.loads(metadata or "{}")
    except ValueError:
        return []
    if not isinstance(values, dict) or values.get("cached_from_attack_result_id") is not None:
        return []
    decomposition = values.get("decomposition")
    steps = decomposition.get("steps") if isinstance(decomposition, dict) else None
    linked = [step.get("result_id") for step in steps if isinstance(step, dict)] if isinstance(steps, list) else []
    sequence = values.get("child_attack_result_ids")
    linked.extend(sequence if isinstance(sequence, list) else [])
    return [child_id for child_id in map(_parse_id, linked) if child_id is not None]


def _parse_id(value: object) -> uuid.UUID | None:
    """
    Parse a saved result ID.

    Returns:
        uuid.UUID | None: The ID, or None when the value isn't one.
    """
    if not isinstance(value, str):
        return None
    try:
        return uuid.UUID(value)
    except ValueError:
        return None
