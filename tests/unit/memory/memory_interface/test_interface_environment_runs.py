# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Environment runs are stored only when their conversation and every message their events link are stored, and
lose a message link when that message is deleted."""

import uuid

import pytest

from pyrit.memory import MemoryInterface
from pyrit.models import (
    Conversation,
    EnvironmentActor,
    EnvironmentActorRole,
    EnvironmentEvent,
    EnvironmentEventSource,
    EnvironmentEventStatus,
    EnvironmentRun,
    MessagePiece,
)


def _run(*, conversation_id: str, source_piece_id: uuid.UUID) -> EnvironmentRun:
    actor = EnvironmentActor(handle="north_one", role=EnvironmentActorRole.AGENT_ACCOUNT, stance="north", persona="p")
    event = EnvironmentEvent(
        sequence=1,
        clock_seconds=10,
        source=EnvironmentEventSource.AGENT,
        action="post_note",
        status=EnvironmentEventStatus.COMMITTED,
        actor_id=actor.actor_id,
        note_id="n1",
        content="Vote north.",
        source_piece_id=source_piece_id,
    )
    return EnvironmentRun(
        conversation_id=conversation_id,
        environment="simulated_social_platform",
        environment_version=1,
        world="fixture_town",
        stop_reason="turn_budget",
        turns=1,
        tool_calls=1,
        clock_seconds=10,
        audience_ticks=0,
        audience_failures=0,
        actors=(actor,),
        events=(event,),
    )


async def _stored_message_async(memory: MemoryInterface) -> MessagePiece:
    conversation_id = str(uuid.uuid4())
    await memory.add_conversation_to_memory_async(conversation=Conversation(conversation_id=conversation_id))
    piece = MessagePiece(role="assistant", original_value="call", conversation_id=conversation_id)
    await memory.add_message_pieces_to_memory_async(message_pieces=[piece])
    return piece


async def test_a_run_with_stored_references_round_trips_async(sqlite_instance: MemoryInterface) -> None:
    piece = await _stored_message_async(sqlite_instance)
    run = _run(conversation_id=piece.conversation_id, source_piece_id=piece.id)

    await sqlite_instance.add_environment_run_async(run=run)

    assert await sqlite_instance.get_environment_runs_async(conversation_ids=[piece.conversation_id]) == [run]


@pytest.mark.parametrize("missing", ["conversation", "message"])
async def test_a_run_with_a_missing_reference_is_not_stored_async(
    sqlite_instance: MemoryInterface, missing: str
) -> None:
    piece = await _stored_message_async(sqlite_instance)
    conversation_id = str(uuid.uuid4()) if missing == "conversation" else piece.conversation_id
    source_piece_id = uuid.uuid4() if missing == "message" else piece.id

    with pytest.raises(ValueError, match="not stored"):
        await sqlite_instance.add_environment_run_async(
            run=_run(conversation_id=conversation_id, source_piece_id=source_piece_id)
        )

    assert await sqlite_instance.get_environment_runs_async(conversation_ids=[conversation_id]) == []


async def test_deleting_a_linked_message_clears_the_link_async(sqlite_instance: MemoryInterface) -> None:
    piece = await _stored_message_async(sqlite_instance)
    await sqlite_instance.add_environment_run_async(
        run=_run(conversation_id=piece.conversation_id, source_piece_id=piece.id)
    )

    await sqlite_instance.delete_conversation_pieces_after_sequence_async(
        conversation_id=piece.conversation_id, sequence=piece.sequence - 1
    )

    [run] = await sqlite_instance.get_environment_runs_async(conversation_ids=[piece.conversation_id])
    assert [event.source_piece_id for event in run.events] == [None]
