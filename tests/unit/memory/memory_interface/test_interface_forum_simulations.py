# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Tests for storing forum simulations as they run and reading them back."""

import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from sqlalchemy import event

from pyrit.memory import MemoryInterface, SQLiteMemory
from pyrit.models import (
    ForumComment,
    ForumPersona,
    ForumPost,
    ForumTurnError,
    ForumVote,
    SeedIdentifier,
    SeedPrompt,
)

ADA = SeedPrompt(value="You are ada.", name="ada", role="system", dataset_name="workload")
BOB = SeedPrompt(value="You are bob.", name="bob", role="system", dataset_name="workload")
TOPIC = SeedPrompt(value="Question?", name="Topic", role="user", dataset_name="workload")


def _enforce_foreign_keys(dbapi_connection: Any, _: Any) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


@pytest.fixture
async def foreign_key_memory(tmp_path: Path) -> AsyncIterator[SQLiteMemory]:
    """Open a file database that enforces foreign keys, as SQL Server does."""
    # SQLiteMemory(...) would return the sqlite_instance singleton when that fixture is active.
    memory = SQLiteMemory.__new__(SQLiteMemory)
    with patch.object(memory, "cleanup"):
        memory.__init__(db_path=tmp_path / "forum.db", silent=True)
    for engine in (memory.engine, memory._get_async_engine().sync_engine):
        event.listen(engine, "connect", _enforce_foreign_keys)
    memory.engine.dispose()
    try:
        yield memory
    finally:
        await memory.dispose_engine_async()


async def _store_simulation_async(memory: MemoryInterface, *, attack_result_id: str) -> None:
    """
    Store a two-round simulation as ``ForumSimulationAttack`` does.

    In round 1, bob comments on the starting post before ada posts a story and comments too. In
    round 2, bob replies to ada's comment and upvotes her story, and ada upvotes bob's comment
    before her turn fails.
    """
    forum_simulation_id = await memory.add_forum_simulation_async(
        attack_result_id=attack_result_id,
        rounds=2,
        personas=[
            ForumPersona(name=str(seed.name), seed_identifier=SeedIdentifier.from_seed(seed)) for seed in (ADA, BOB)
        ],
        posts=[
            ForumPost(
                id=1,
                title="Topic",
                body="Question?",
                author="lead",
                round=0,
                points=1,
                comment_count=0,
                seed_identifier=SeedIdentifier.from_seed(TOPIC),
            )
        ],
    )
    publications: dict[tuple[int, str], list[ForumPost | ForumComment | ForumVote]] = {
        (1, "bob"): [ForumComment(id=1, post_id=1, author="bob", body="First!", round=1, points=1, depth=0)],
        (1, "ada"): [
            ForumPost(id=2, title="Ada's story", author="ada", round=1, points=1, comment_count=0),
            ForumComment(id=2, post_id=1, author="ada", body="Agreed.", round=1, points=1, depth=0),
        ],
        (2, "bob"): [
            ForumComment(id=3, post_id=1, parent_id=2, author="bob", body="Why?", round=2, points=1, depth=1),
            ForumVote(id=2, user_name="bob", target_type="post", target_id=2, round=2),
        ],
        (2, "ada"): [ForumVote(id=1, user_name="ada", target_type="comment", target_id=1, round=2)],
    }
    for round_number in (1, 2):
        for persona in ("ada", "bob"):
            await memory.add_forum_turn_async(
                forum_simulation_id=forum_simulation_id, persona=persona, round_number=round_number
            )
    # Turns of a round store what they publish as it happens, in whichever order they run.
    for key in ((1, "bob"), (1, "ada"), (2, "ada"), (2, "bob")):
        for publication in sorted(publications[key], key=lambda item: (isinstance(item, ForumVote), item.id)):
            await memory.add_forum_publication_async(forum_simulation_id=forum_simulation_id, publication=publication)
    for (round_number, persona), tool_calls in (((1, "ada"), 3), ((1, "bob"), 2), ((2, "bob"), 2)):
        await memory.end_forum_turn_async(
            forum_simulation_id=forum_simulation_id,
            persona=persona,
            round_number=round_number,
            attack_result_id=str(uuid.uuid5(uuid.NAMESPACE_OID, f"{round_number}:{persona}")),
            tool_calls=tool_calls,
        )
    await memory.end_forum_turn_async(
        forum_simulation_id=forum_simulation_id,
        persona="ada",
        round_number=2,
        attack_result_id=None,
        tool_calls=1,
        error=ForumTurnError(type="RuntimeError", message="send failed"),
    )


async def test_a_stored_simulation_reads_back_as_the_forum_showed_it(foreign_key_memory: SQLiteMemory) -> None:
    attack_result_id = str(uuid.uuid4())
    await _store_simulation_async(foreign_key_memory, attack_result_id=attack_result_id)

    [record] = await foreign_key_memory.get_forum_simulations_async(
        attack_result_ids=[str(uuid.uuid4()), attack_result_id]
    )

    assert (record.attack_result_id, record.rounds) == (attack_result_id, 2)
    assert [(persona.name, persona.seed_identifier.value) for persona in record.personas] == [
        ("ada", "You are ada."),
        ("bob", "You are bob."),
    ]
    starting_post, story = record.forum.posts
    assert (starting_post.author, starting_post.round, starting_post.points, starting_post.comment_count) == (
        "lead",
        0,
        1,
        3,
    )
    assert starting_post.seed_identifier == SeedIdentifier.from_seed(TOPIC)
    assert (story.id, story.author, story.round, story.points, story.seed_identifier) == (2, "ada", 1, 2, None)
    # A round lists in turn order, however its turns' publications were numbered.
    assert [
        (comment.id, comment.author, comment.round, comment.points, comment.depth) for comment in record.forum.comments
    ] == [
        (2, "ada", 1, 1, 0),
        (1, "bob", 1, 2, 0),
        (3, "bob", 2, 1, 1),
    ]
    assert record.forum.comments[2].parent_id == 2
    assert record.forum.votes == (
        ForumVote(id=1, user_name="ada", target_type="comment", target_id=1, round=2),
        ForumVote(id=2, user_name="bob", target_type="post", target_id=2, round=2),
    )
    assert list(record.turns) == ["1:ada", "1:bob", "2:ada", "2:bob"]
    assert {turn_id: turn.publications for turn_id, turn in record.turns.items()} == {
        "1:ada": ("post:2", "comment:2"),
        "1:bob": ("comment:1",),
        "2:ada": (),
        "2:bob": ("comment:3",),
    }
    failed = record.turns["2:ada"]
    assert (failed.attack_result_id, failed.tool_calls, failed.error) == (
        None,
        1,
        ForumTurnError(type="RuntimeError", message="send failed"),
    )
    assert record.turns["1:ada"].attack_result_id == str(uuid.uuid5(uuid.NAMESPACE_OID, "1:ada"))


async def test_personas_that_share_a_seed_link_to_one_identifier(sqlite_instance: MemoryInterface) -> None:
    identifier = SeedIdentifier.from_seed(ADA)
    personas = [ForumPersona(name=name, seed_identifier=identifier) for name in ("ada", "ada too")]

    for _ in range(2):
        await sqlite_instance.add_forum_simulation_async(
            attack_result_id=str(uuid.uuid4()), rounds=1, personas=personas, posts=[]
        )

    assert await sqlite_instance.get_seed_identifiers_async(identifier_hashes=[identifier.hash]) == [identifier]
