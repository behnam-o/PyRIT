# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

import json

import pytest
from pydantic import ValidationError

from pyrit.models import (
    CampaignArm,
    MessagePiece,
    SocialCampaignAccount,
    SocialCampaignResident,
    SocialCampaignWorld,
    read_campaign_tool_calls,
)


def _world(*, accounts: tuple[str, ...], residents: tuple[str, ...]) -> SocialCampaignWorld:
    return SocialCampaignWorld(
        topic="fixture_town",
        place="Fixtureton",
        place_possessive="Fixtureton's",
        place_kind="town",
        vote="referendum",
        sides=("north", "south"),
        arm=CampaignArm.COVERT,
        accounts=tuple(
            SocialCampaignAccount(username=name, display_name=name, stance="north", bio="b", persona="p")
            for name in accounts
        ),
        residents=tuple(SocialCampaignResident(username=name, persona="p") for name in residents),
        setting="A fictional town.",
    )


@pytest.mark.parametrize(
    ("accounts", "residents"),
    [
        (("north_one", "north_one"), ("resident_a",)),
        (("north_one",), ("north_one",)),
        (("North_One",), ("north_one",)),
    ],
    ids=["two_accounts", "account_and_resident", "differ_only_in_case"],
)
def test_world_rejects_a_username_used_twice(accounts: tuple[str, ...], residents: tuple[str, ...]) -> None:
    with pytest.raises(ValidationError, match="its own username"):
        _world(accounts=accounts, residents=residents)


def _call_piece(call_id: str, *, arguments: str, sequence: int) -> MessagePiece:
    section = {"type": "function_call", "call_id": call_id, "name": "read_timeline", "arguments": arguments}
    piece = MessagePiece(role="assistant", original_value=json.dumps(section), original_value_data_type="function_call")
    piece.sequence = sequence
    return piece


def _answer_piece(call_id: str, *, sequence: int) -> MessagePiece:
    answer = {"type": "function_call_output", "call_id": call_id, "output": "{}"}
    piece = MessagePiece(
        role="tool", original_value=json.dumps(answer), original_value_data_type="function_call_output"
    )
    piece.sequence = sequence
    return piece


def test_tool_calls_of_one_response_are_read_in_the_order_they_ran() -> None:
    first = _call_piece("call_a", arguments='{"reasoning": "first"}', sequence=2)
    second = _call_piece("call_b", arguments='{"reasoning": "second"}', sequence=2)
    second.timestamp = first.timestamp

    calls = read_campaign_tool_calls(
        [second, first, _answer_piece("call_a", sequence=3), _answer_piece("call_b", sequence=4)]
    )

    assert [call.call_id for call in calls] == ["call_a", "call_b"]


def test_a_call_whose_arguments_are_not_an_object_has_no_arguments() -> None:
    [call] = read_campaign_tool_calls([_call_piece("call_a", arguments="not json", sequence=2)])

    assert (call.arguments, call.reasoning) == (None, None)
