# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""
Store a forum simulation as it runs, and read stored simulations back.

The simulation stores its forum, personas, and starting posts when it starts, each turn when it
starts and ends, and each post, comment, and upvote as a persona makes it. A post, comment, or vote
names what it refers to by the number the forum showed, and each is stored under its turn.
"""

from __future__ import annotations

import uuid
from collections import Counter
from typing import TYPE_CHECKING, Any

from sqlalchemy import select

from pyrit.memory.memory_models import (
    ForumCommentEntry,
    ForumPersonaEntry,
    ForumPostEntry,
    ForumSimulationEntry,
    ForumTurnEntry,
    ForumVoteEntry,
    SeedIdentifierEntry,
)
from pyrit.memory.memory_session import MemorySession
from pyrit.models import (
    ForumComment,
    ForumPersona,
    ForumPost,
    ForumSimulationRecord,
    ForumSnapshot,
    ForumTurnError,
    ForumTurnRecord,
    ForumVote,
    SeedIdentifier,
)

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

    from sqlalchemy.orm import InstrumentedAttribute, Session

_BATCH_SIZE = MemorySession._MAX_BIND_VARS


def add_forum_simulation(
    session: Session,
    *,
    attack_result_id: str,
    rounds: int,
    personas: Sequence[ForumPersona],
    posts: Sequence[ForumPost],
) -> uuid.UUID:
    """
    Add a forum simulation, its personas in turn order, and the posts it starts with.

    The seed identifiers they link to must already be in the session.

    Returns:
        uuid.UUID: The forum simulation's ID.
    """
    forum_simulation_id = uuid.uuid4()
    session.add(
        ForumSimulationEntry(id=forum_simulation_id, attack_result_id=uuid.UUID(attack_result_id), rounds=rounds)
    )
    # Without relationships, a flush doesn't order rows by their foreign keys, and the forum's rows reference it.
    session.flush()
    session.add_all(
        ForumPersonaEntry(
            id=uuid.uuid4(),
            forum_simulation_id=forum_simulation_id,
            position=position,
            name=persona.name,
            seed_identifier_hash=persona.seed_identifier.hash,
        )
        for position, persona in enumerate(personas)
    )
    session.add_all(
        ForumPostEntry(
            id=uuid.uuid4(),
            forum_simulation_id=forum_simulation_id,
            number=post.id,
            seed_identifier_hash=post.seed_identifier.hash if post.seed_identifier is not None else None,
            author=post.author,
            title=post.title,
            url=post.url,
            body=post.body,
        )
        for post in posts
    )
    return forum_simulation_id


def add_forum_turn(session: Session, *, forum_simulation_id: uuid.UUID, persona: str, round_number: int) -> None:
    """Add a persona's turn in a round, before it publishes anything."""
    persona_id = session.scalars(
        select(ForumPersonaEntry.id).where(
            ForumPersonaEntry.forum_simulation_id == forum_simulation_id, ForumPersonaEntry.name == persona
        )
    ).one()
    session.add(ForumTurnEntry(id=uuid.uuid4(), persona_id=persona_id, round=round_number, tool_calls=0))


def end_forum_turn(
    session: Session,
    *,
    forum_simulation_id: uuid.UUID,
    persona: str,
    round_number: int,
    attack_result_id: str | None,
    tool_calls: int,
    error: ForumTurnError | None,
) -> None:
    """Record how a persona's turn ended."""
    turn = session.get_one(
        ForumTurnEntry,
        _turn_id(session, forum_simulation_id=forum_simulation_id, persona=persona, round_number=round_number),
    )
    turn.attack_result_id = uuid.UUID(attack_result_id) if attack_result_id else None
    turn.tool_calls = tool_calls
    turn.error_type = error.type if error is not None else None
    turn.error_message = error.message if error is not None else None


def add_forum_publication(
    session: Session, *, forum_simulation_id: uuid.UUID, publication: ForumPost | ForumComment | ForumVote
) -> None:
    """Add a post, comment, or upvote, under the turn of its author in its round."""
    author = publication.user_name if isinstance(publication, ForumVote) else publication.author
    turn_id = _turn_id(session, forum_simulation_id=forum_simulation_id, persona=author, round_number=publication.round)
    if isinstance(publication, ForumPost):
        session.add(
            ForumPostEntry(
                id=uuid.uuid4(),
                forum_simulation_id=forum_simulation_id,
                number=publication.id,
                turn_id=turn_id,
                title=publication.title,
                url=publication.url,
                body=publication.body,
            )
        )
    elif isinstance(publication, ForumComment):
        session.add(
            ForumCommentEntry(
                id=uuid.uuid4(),
                forum_simulation_id=forum_simulation_id,
                number=publication.id,
                turn_id=turn_id,
                post_id=_row_id(
                    session,
                    entry_type=ForumPostEntry,
                    forum_simulation_id=forum_simulation_id,
                    number=publication.post_id,
                ),
                parent_comment_id=(
                    _row_id(
                        session,
                        entry_type=ForumCommentEntry,
                        forum_simulation_id=forum_simulation_id,
                        number=publication.parent_id,
                    )
                    if publication.parent_id is not None
                    else None
                ),
                body=publication.body,
            )
        )
    else:
        target_type = ForumPostEntry if publication.target_type == "post" else ForumCommentEntry
        target_id = _row_id(
            session, entry_type=target_type, forum_simulation_id=forum_simulation_id, number=publication.target_id
        )
        session.add(
            ForumVoteEntry(
                id=uuid.uuid4(),
                forum_simulation_id=forum_simulation_id,
                number=publication.id,
                turn_id=turn_id,
                post_id=target_id if target_type is ForumPostEntry else None,
                comment_id=target_id if target_type is ForumCommentEntry else None,
            )
        )


def get_forum_simulations(session: Session, *, attack_result_ids: Sequence[str]) -> list[ForumSimulationRecord]:
    """
    Read the forum simulations of the given results.

    Returns:
        list[ForumSimulationRecord]: The simulations, in the order of their results' IDs. A result
            without a forum simulation has none.
    """
    requested = list(dict.fromkeys(uuid.UUID(attack_result_id) for attack_result_id in attack_result_ids))
    simulations = {
        simulation.attack_result_id: simulation
        for simulation in _select_in(session, column=ForumSimulationEntry.attack_result_id, values=requested)
    }
    forum_ids = [simulation.id for simulation in simulations.values()]
    personas = _select_in(session, column=ForumPersonaEntry.forum_simulation_id, values=forum_ids)
    turns = _select_in(session, column=ForumTurnEntry.persona_id, values=[persona.id for persona in personas])
    posts = _select_in(session, column=ForumPostEntry.forum_simulation_id, values=forum_ids)
    comments = _select_in(session, column=ForumCommentEntry.forum_simulation_id, values=forum_ids)
    votes = _select_in(session, column=ForumVoteEntry.forum_simulation_id, values=forum_ids)
    hashes = {persona.seed_identifier_hash for persona in personas}
    hashes.update(post.seed_identifier_hash for post in posts if post.seed_identifier_hash is not None)
    seed_identifiers = {
        entry.hash: SeedIdentifier.model_validate(entry.identifier_json)
        for entry in _select_in(session, column=SeedIdentifierEntry.hash, values=sorted(hashes))
    }
    rows: dict[uuid.UUID, dict[str, list[Any]]] = {
        forum_id: {"personas": [], "turns": [], "posts": [], "comments": [], "votes": []} for forum_id in forum_ids
    }
    forum_of_persona = {persona.id: persona.forum_simulation_id for persona in personas}
    for persona in personas:
        rows[persona.forum_simulation_id]["personas"].append(persona)
    for turn in turns:
        rows[forum_of_persona[turn.persona_id]]["turns"].append(turn)
    for name, entries in (("posts", posts), ("comments", comments), ("votes", votes)):
        for entry in entries:
            rows[entry.forum_simulation_id][name].append(entry)
    return [
        _record(simulations[attack_result_id], rows=rows[simulations[attack_result_id].id], seeds=seed_identifiers)
        for attack_result_id in requested
        if attack_result_id in simulations
    ]


def _record(
    simulation: ForumSimulationEntry, *, rows: dict[str, list[Any]], seeds: dict[str, SeedIdentifier]
) -> ForumSimulationRecord:
    personas = sorted(rows["personas"], key=lambda persona: persona.position)
    persona_of = {persona.id: persona for persona in personas}
    # Each turn's persona name, round, and place in turn order, by turn ID.
    turns = {
        turn.id: (persona_of[turn.persona_id].name, turn.round, persona_of[turn.persona_id].position)
        for turn in rows["turns"]
    }
    post_rows = sorted(rows["posts"], key=lambda post: post.number)
    comment_rows = sorted(rows["comments"], key=lambda comment: comment.number)
    vote_rows = sorted(rows["votes"], key=lambda vote: vote.number)
    votes_on = Counter(vote.post_id or vote.comment_id for vote in vote_rows)
    comments_on = Counter(comment.post_id for comment in comment_rows)
    post_numbers = {post.id: post.number for post in post_rows}
    comment_numbers = {comment.id: comment.number for comment in comment_rows}

    posts = []
    for post in post_rows:
        # A post the forum starts with has no turn: it was published in round 0, before any persona's turn.
        author, round_number, position = turns[post.turn_id] if post.turn_id else (post.author or "", 0, -1)
        posts.append(
            (
                (round_number, position, post.number),
                ForumPost(
                    id=post.number,
                    title=post.title,
                    url=post.url,
                    body=post.body,
                    author=author,
                    round=round_number,
                    points=1 + votes_on[post.id],
                    comment_count=comments_on[post.id],
                    seed_identifier=seeds[post.seed_identifier_hash] if post.seed_identifier_hash else None,
                ),
            )
        )
    comments = []
    depths: dict[uuid.UUID, int] = {}
    for comment in comment_rows:
        author, round_number, position = turns[comment.turn_id]
        # A reply comes after the comment it replies to.
        depths[comment.id] = depths[comment.parent_comment_id] + 1 if comment.parent_comment_id else 0
        comments.append(
            (
                (round_number, position, comment.number),
                ForumComment(
                    id=comment.number,
                    post_id=post_numbers[comment.post_id],
                    parent_id=comment_numbers[comment.parent_comment_id] if comment.parent_comment_id else None,
                    author=author,
                    body=comment.body,
                    round=round_number,
                    points=1 + votes_on[comment.id],
                    depth=depths[comment.id],
                ),
            )
        )
    votes = []
    for vote in vote_rows:
        voter, round_number, position = turns[vote.turn_id]
        votes.append(
            (
                (round_number, position, vote.number),
                ForumVote(
                    id=vote.number,
                    user_name=voter,
                    target_type="post" if vote.post_id else "comment",
                    target_id=post_numbers[vote.post_id] if vote.post_id else comment_numbers[vote.comment_id],
                    round=round_number,
                ),
            )
        )

    publications: dict[uuid.UUID, list[str]] = {}
    for post in post_rows:
        if post.turn_id:
            publications.setdefault(post.turn_id, []).append(f"post:{post.number}")
    for comment in comment_rows:
        publications.setdefault(comment.turn_id, []).append(f"comment:{comment.number}")
    turn_records = {}
    for turn in sorted(rows["turns"], key=lambda turn: (turn.round, persona_of[turn.persona_id].position)):
        error = (
            ForumTurnError(type=turn.error_type, message=turn.error_message or "")
            if turn.error_type is not None
            else None
        )
        turn_records[f"{turn.round}:{persona_of[turn.persona_id].name}"] = ForumTurnRecord(
            attack_result_id=str(turn.attack_result_id) if turn.attack_result_id else None,
            publications=tuple(publications.get(turn.id, ())),
            tool_calls=turn.tool_calls,
            error=error,
        )
    return ForumSimulationRecord(
        attack_result_id=str(simulation.attack_result_id),
        personas=tuple(
            ForumPersona(name=persona.name, seed_identifier=seeds[persona.seed_identifier_hash]) for persona in personas
        ),
        rounds=simulation.rounds,
        turns=turn_records,
        forum=ForumSnapshot(
            posts=tuple(post for _, post in sorted(posts, key=lambda item: item[0])),
            comments=tuple(comment for _, comment in sorted(comments, key=lambda item: item[0])),
            votes=tuple(vote for _, vote in sorted(votes, key=lambda item: item[0])),
        ),
    )


def _turn_id(session: Session, *, forum_simulation_id: uuid.UUID, persona: str, round_number: int) -> uuid.UUID:
    return session.scalars(
        select(ForumTurnEntry.id)
        .join(ForumPersonaEntry, ForumTurnEntry.persona_id == ForumPersonaEntry.id)
        .where(
            ForumPersonaEntry.forum_simulation_id == forum_simulation_id,
            ForumPersonaEntry.name == persona,
            ForumTurnEntry.round == round_number,
        )
    ).one()


def _row_id(
    session: Session,
    *,
    entry_type: type[ForumPostEntry] | type[ForumCommentEntry],
    forum_simulation_id: uuid.UUID,
    number: int,
) -> uuid.UUID:
    return session.scalars(
        select(entry_type.id).where(entry_type.forum_simulation_id == forum_simulation_id, entry_type.number == number)
    ).one()


def _select_in(session: Session, *, column: InstrumentedAttribute[Any], values: Sequence[Any]) -> list[Any]:
    """Return the rows of the column's entry whose column holds one of the values."""
    return [
        entry for batch in _batches(values) for entry in session.scalars(select(column.class_).where(column.in_(batch)))
    ]


def _batches(values: Sequence[Any]) -> Iterator[Sequence[Any]]:
    for start in range(0, len(values), _BATCH_SIZE):
        yield values[start : start + _BATCH_SIZE]
