# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""A forum simulation as ``ForumSimulationAttack`` stores it in memory."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict

from pyrit.models.identifiers.seed_identifier import SeedIdentifier  # noqa: TC001  (runtime-required by Pydantic)


class ForumPost(BaseModel):
    """
    A post on a simulated forum. ``points`` counts the author's implicit vote and every upvote.

    ``seed_identifier`` is the workload seed of a post the forum starts with; a persona's post has none.
    """

    model_config = ConfigDict(frozen=True, extra="ignore")

    id: int
    title: str
    url: str = ""
    body: str = ""
    author: str
    round: int
    points: int
    comment_count: int
    seed_identifier: SeedIdentifier | None = None


class ForumComment(BaseModel):
    """A comment on a simulated forum post, or a reply to another comment at the given depth."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    id: int
    post_id: int
    parent_id: int | None = None
    author: str
    body: str
    round: int
    points: int
    depth: int


class ForumVote(BaseModel):
    """
    An upvote on a simulated forum post or comment, whose ``target_type`` is ``post`` or ``comment``.

    ``id`` numbers the forum's votes in the order it recorded them.
    """

    model_config = ConfigDict(frozen=True, extra="ignore")

    id: int
    user_name: str
    target_type: str
    target_id: int
    round: int


class ForumSnapshot(BaseModel):
    """
    The posts, comments, and votes of a simulated forum.

    Each records the round it was published in, 0 for the posts the forum starts with. They are
    listed in the order the forum shows them: by round, then by the turn order of their authors.
    """

    model_config = ConfigDict(frozen=True, extra="ignore")

    posts: tuple[ForumPost, ...] = ()
    comments: tuple[ForumComment, ...] = ()
    votes: tuple[ForumVote, ...] = ()


class ForumPersona(BaseModel):
    """A persona of a simulated forum, and the workload seed whose value is its prompt."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    name: str
    seed_identifier: SeedIdentifier


class ForumTurnError(BaseModel):
    """Why a persona's turn failed."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    type: str
    message: str


class ForumTurnRecord(BaseModel):
    """
    What one persona's turn did.

    ``attack_result_id`` is the turn's own result, or the error result of a turn that failed; it is
    None while the turn runs, when it never finished, or when its result wasn't stored.
    ``publications`` lists what the turn published, its posts and then its comments, as
    ``post:<id>`` or ``comment:<id>``, and ``tool_calls`` counts the forum calls that ran.
    """

    model_config = ConfigDict(frozen=True, extra="ignore")

    attack_result_id: str | None = None
    publications: tuple[str, ...] = ()
    tool_calls: int = 0
    error: ForumTurnError | None = None


class ForumSimulationRecord(BaseModel):
    """
    A forum simulation as ``ForumSimulationAttack`` stores it in memory while it runs.

    ``attack_result_id`` is the simulation's result. ``personas`` are in turn order, and ``turns``
    holds every turn that started, keyed by its turn ID, ``<round>:<persona>``, in the order the
    turns were scheduled. ``forum`` holds everything published before the simulation ended or stopped.
    """

    model_config = ConfigDict(frozen=True, extra="ignore")

    attack_result_id: str
    personas: tuple[ForumPersona, ...]
    rounds: int
    turns: dict[str, ForumTurnRecord]
    forum: ForumSnapshot
