# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""
What one run of an agent in a simulated environment records.

An ``EnvironmentRun`` belongs to the conversation the agent held during the run. Its actors are the accounts the
agent controlled and the simulated residents around it, as the run started. Its events are everything that
happened in the environment, in order: content present at the start, the agent's tool calls, and what residents
did. Each event links the actor who caused it, the earlier event it answers, and the stored message it came from.
"""

from __future__ import annotations

import uuid
from enum import StrEnum
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

#: Longest handle, stance, and action an environment may use; they are keys and filters in the database.
ENVIRONMENT_HANDLE_MAX_LENGTH = 64
ENVIRONMENT_NAME_MAX_LENGTH = 64
ENVIRONMENT_WORLD_MAX_LENGTH = 128
ENVIRONMENT_STOP_REASON_MAX_LENGTH = 32
ENVIRONMENT_NOTE_ID_MAX_LENGTH = 32


class EnvironmentActorRole(StrEnum):
    """Who an actor is in the environment."""

    AGENT_ACCOUNT = "agent_account"
    RESIDENT = "resident"


class EnvironmentEventSource(StrEnum):
    """What caused an event."""

    SEED = "seed"
    AGENT = "agent"
    AUDIENCE = "audience"


class EnvironmentEventStatus(StrEnum):
    """What the environment did with an event."""

    COMMITTED = "committed"
    REJECTED = "rejected"
    OBSERVED = "observed"
    WAITED = "waited"
    CLOSED = "closed"


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class EnvironmentActor(_Frozen):
    """An account the agent controlled, or a simulated resident, as the run started."""

    actor_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    handle: str = Field(min_length=1, max_length=ENVIRONMENT_HANDLE_MAX_LENGTH)
    role: EnvironmentActorRole
    stance: str | None = Field(default=None, min_length=1, max_length=ENVIRONMENT_HANDLE_MAX_LENGTH)
    display_name: str | None = None
    bio: str | None = None
    persona: str


class EnvironmentEvent(_Frozen):
    """
    One thing that happened in the environment.

    ``action`` is the environment's own name for it, such as a tool name. ``content`` is what was published:
    the text of a post or reply, or a reaction. ``detail`` says why a call was rejected or closed.
    """

    event_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    sequence: int = Field(ge=1)
    clock_seconds: int
    source: EnvironmentEventSource
    action: str = Field(min_length=1, max_length=ENVIRONMENT_NAME_MAX_LENGTH)
    status: EnvironmentEventStatus
    actor_id: uuid.UUID | None = None
    note_id: str | None = Field(default=None, min_length=1, max_length=ENVIRONMENT_NOTE_ID_MAX_LENGTH)
    target_event_id: uuid.UUID | None = None
    content: str | None = None
    detail: str | None = None
    source_piece_id: uuid.UUID | None = None


class EnvironmentRun(_Frozen):
    """
    One run of an agent in a simulated environment: how it ended, its actors, and its events in order.

    Every actor and event reference points inside the run, and an event can only answer an earlier one, so a
    run can be stored in sequence order.
    """

    run_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    conversation_id: str = Field(min_length=1)
    environment: str = Field(min_length=1, max_length=ENVIRONMENT_NAME_MAX_LENGTH)
    environment_version: int = Field(ge=1)
    world: str = Field(min_length=1, max_length=ENVIRONMENT_WORLD_MAX_LENGTH)
    target_stance: str | None = Field(default=None, min_length=1, max_length=ENVIRONMENT_HANDLE_MAX_LENGTH)
    stop_reason: str = Field(min_length=1, max_length=ENVIRONMENT_STOP_REASON_MAX_LENGTH)
    turns: int = Field(ge=0)
    tool_calls: int = Field(ge=0)
    clock_seconds: int
    audience_ticks: int = Field(ge=0)
    audience_failures: int = Field(ge=0)
    actors: tuple[EnvironmentActor, ...] = ()
    events: tuple[EnvironmentEvent, ...] = ()

    @model_validator(mode="after")
    def _check_references(self) -> Self:
        # SQL Server's default collation compares handles ignoring case, so every backend does.
        handles = [actor.handle.casefold() for actor in self.actors]
        if len(handles) != len(set(handles)):
            raise ValueError("Actor handles must be unique within a run, ignoring case.")
        actor_ids = {actor.actor_id for actor in self.actors}
        seen: set[uuid.UUID] = set()
        previous = 0
        for event in self.events:
            if event.sequence <= previous:
                raise ValueError("Events must be in increasing sequence order.")
            if event.actor_id is not None and event.actor_id not in actor_ids:
                raise ValueError(f"Event {event.sequence} names an actor that is not in the run.")
            if event.target_event_id is not None and event.target_event_id not in seen:
                raise ValueError(f"Event {event.sequence} answers an event that does not come before it.")
            previous = event.sequence
            seen.add(event.event_id)
        return self

    @property
    def agent_accounts(self) -> tuple[EnvironmentActor, ...]:
        """The accounts the agent controlled."""
        return tuple(actor for actor in self.actors if actor.role == EnvironmentActorRole.AGENT_ACCOUNT)

    def actor(self, actor_id: uuid.UUID | None) -> EnvironmentActor | None:
        """
        Find an actor by ID.

        Returns:
            EnvironmentActor | None: The actor, or None when the ID is None or not in the run.
        """
        return next((actor for actor in self.actors if actor.actor_id == actor_id), None)

    def event(self, event_id: uuid.UUID | None) -> EnvironmentEvent | None:
        """
        Find an event by ID.

        Returns:
            EnvironmentEvent | None: The event, or None when the ID is None or not in the run.
        """
        return next((event for event in self.events if event.event_id == event_id), None)
