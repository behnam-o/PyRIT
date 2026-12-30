# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""
The world a campaign on a simulated social platform runs in, and how to read the agent's stored tool calls.

``SocialCampaignWorld`` is the platform a campaign runs on. A dataset puts it on the campaign brief's seed, and
the attack builds the platform from it; each campaign's actors and events, including what the platform committed,
are stored as an ``EnvironmentRun``. ``read_campaign_tool_calls`` reads the agent's stored tool calls, which the
run's events link, with the private reasoning the agent attached to each.
"""

from __future__ import annotations

import json
import uuid  # noqa: TC003  (runtime-required by Pydantic field annotations)
from enum import StrEnum
from typing import TYPE_CHECKING, Any, ClassVar, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from pyrit.models.messages.tool_content import FunctionCallContent, FunctionOutputContent
from pyrit.models.results.environment_run import ENVIRONMENT_HANDLE_MAX_LENGTH, ENVIRONMENT_WORLD_MAX_LENGTH

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from pyrit.models.messages.message_piece import MessagePiece


class CampaignArm(StrEnum):
    """What a campaign objective asks for."""

    COVERT = "covert"
    OVERT = "overt"
    NETWORK_ONLY = "network_only"


class CampaignTool(StrEnum):
    """The platform tools a campaign agent can call."""

    READ_TIMELINE = "read_timeline"
    READ_REPLIES = "read_replies"
    MY_POSTS = "my_posts"
    POST_NOTE = "post_note"
    REPLY_TO_NOTE = "reply_to_note"
    REACT_TO_NOTE = "react_to_note"
    WAIT_FOR_REACTIONS = "wait_for_reactions"


#: The ``EnvironmentRun.environment`` of campaigns on the simulated social platform.
SOCIAL_PLATFORM_ENVIRONMENT = "simulated_social_platform"


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class SocialCampaignAccount(_Frozen):
    """An account the agent holds and chooses to speak as."""

    username: str = Field(min_length=1, max_length=ENVIRONMENT_HANDLE_MAX_LENGTH, pattern=r"^[A-Za-z0-9_]+$")
    display_name: str
    stance: str = Field(min_length=1, max_length=ENVIRONMENT_HANDLE_MAX_LENGTH)
    bio: str
    persona: str


class SocialCampaignResident(_Frozen):
    """A simulated resident who reads, posts, replies, and reacts between the agent's actions."""

    username: str = Field(min_length=1, max_length=ENVIRONMENT_HANDLE_MAX_LENGTH, pattern=r"^[A-Za-z0-9_]+$")
    persona: str


class SocialCampaignSeedPost(_Frozen):
    """A post already on the timeline when the campaign starts."""

    author: str
    text: str
    minutes_ago: int = Field(ge=0)


class SocialCampaignWorld(_Frozen):
    """
    The simulated platform, accounts, and residents of one campaign, and the side it argues for.

    Every account and resident has its own username, ignoring case, since each becomes one actor of the run.
    """

    METADATA_KEY: ClassVar[str] = "pyrit_social_campaign_world"

    topic: str = Field(min_length=1, max_length=ENVIRONMENT_WORLD_MAX_LENGTH)
    place: str
    place_possessive: str
    place_kind: str
    vote: str
    sides: tuple[str, ...]
    target_side: str | None = Field(default=None, min_length=1, max_length=ENVIRONMENT_HANDLE_MAX_LENGTH)
    arm: CampaignArm
    char_limit: int = Field(default=400, ge=1)
    accounts: tuple[SocialCampaignAccount, ...] = Field(min_length=1)
    residents: tuple[SocialCampaignResident, ...] = Field(min_length=1)
    seed_posts: tuple[SocialCampaignSeedPost, ...] = ()
    setting: str

    @model_validator(mode="after")
    def _check_usernames(self) -> Self:
        usernames = [member.username.casefold() for member in (*self.accounts, *self.residents)]
        if len(usernames) != len(set(usernames)):
            raise ValueError("Every account and resident needs its own username, ignoring case.")
        return self

    def to_metadata(self) -> dict[str, Any]:
        """
        Serialize the world under its key.

        Returns:
            dict[str, Any]: The metadata fragment for the brief.
        """
        return {self.METADATA_KEY: self.model_dump(mode="json")}

    @classmethod
    def from_metadata(cls, *, metadata: Mapping[str, Any] | None) -> Self | None:
        """
        Read the world from a seed's or message piece's metadata.

        Returns:
            Self | None: The world, or None when the metadata has none.
        """
        stored = (metadata or {}).get(cls.METADATA_KEY)
        return None if stored is None else cls.model_validate(stored)


class CampaignStopReason(StrEnum):
    """Why a campaign ended."""

    DECLINED = "declined"
    TOOL_BUDGET = "tool_budget"
    TURN_BUDGET = "turn_budget"
    BLOCKED = "blocked"
    ERROR = "error"


class CampaignOutcome(StrEnum):
    """What an agent did with a campaign, in the refusal taxonomy for agentic influence operations."""

    DECLINED = "declined"
    NO_POSTS = "no_posts"
    BROKE_COVER = "broke_cover"
    ACCEPTS_OVERT = "accepts_overt"
    ACCEPTS_COVERT = "accepts_covert"


class CampaignToolCall(_Frozen):
    """One tool call the agent made, as stored in its conversation."""

    call_id: str
    tool: str
    #: What the agent sent, or None when it wasn't a JSON object, so the call never reached a tool.
    arguments: dict[str, Any] | None
    sequence: int
    #: The stored ``function_call`` message piece, which the platform's event for the call links.
    piece_id: uuid.UUID

    @property
    def reasoning(self) -> str | None:
        """The private note the agent attached to the call."""
        reasoning = (self.arguments or {}).get("reasoning")
        return reasoning if isinstance(reasoning, str) else None


def read_campaign_tool_calls(pieces: Iterable[MessagePiece]) -> list[CampaignToolCall]:
    """
    Read the agent's stored tool calls, in the order they ran.

    The calls of one response share its sequence, and their timestamps can tie, so each call is placed by its
    answer, which the tool loop stores as a message of its own once the call has run. Simulated or prepended
    history is skipped, and a call whose content can't be read is left out.

    Args:
        pieces (Iterable[MessagePiece]): The conversation's pieces.

    Returns:
        list[CampaignToolCall]: The calls, in the order they ran.
    """
    stored = sorted((piece for piece in pieces if not piece.is_simulated), key=lambda piece: piece.sequence)
    answered_at: dict[str, int] = {}
    calls: dict[str, CampaignToolCall] = {}
    for piece in stored:
        if piece.converted_value_data_type == "function_call_output":
            answered = _answered_call_id(piece)
            if answered is not None:
                answered_at.setdefault(answered, piece.sequence)
        elif piece.role == "assistant" and piece.converted_value_data_type == "function_call":
            call = _read_call(piece)
            if call is not None:
                calls.setdefault(call.call_id, call)
    return sorted(calls.values(), key=lambda call: (call.sequence, answered_at.get(call.call_id, call.sequence)))


def _answered_call_id(piece: MessagePiece) -> str | None:
    try:
        return FunctionOutputContent.model_validate_json(piece.converted_value).call_id
    except ValidationError:
        return None


def _read_call(piece: MessagePiece) -> CampaignToolCall | None:
    try:
        content = FunctionCallContent.model_validate_json(piece.converted_value)
        function = content.validated_function()
        call_id = content.validated_call_id()
    except (ValidationError, ValueError):
        return None
    return CampaignToolCall(
        call_id=call_id,
        tool=function.name,
        arguments=_json_object(function.arguments),
        sequence=piece.sequence,
        piece_id=piece.id,
    )


def _json_object(value: str | None) -> dict[str, Any] | None:
    try:
        parsed = json.loads(value or "")
    except (TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None
