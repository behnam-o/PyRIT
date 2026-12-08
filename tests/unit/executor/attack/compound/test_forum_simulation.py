# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Tests for ``ForumSimulationAttack`` and ``score_forum_simulation_async``."""

import uuid
from collections.abc import Generator
from contextlib import contextmanager
from typing import Any
from unittest.mock import patch

import pytest
from unit.mocks import MockPromptTarget

from pyrit.executor.attack import (
    AttackContext,
    AttackExecutor,
    AttackExecutorResult,
    ForumSimulationAttack,
    ForumSimulationParameters,
    score_forum_simulation_async,
)
from pyrit.executor.attack.compound.forum import Forum
from pyrit.memory import SQLiteMemory
from pyrit.models import (
    AttackOutcome,
    AttackResult,
    AttackSeedGroup,
    MessagePiece,
    SeedObjective,
    SeedPrompt,
)
from pyrit.prompt_target import OpenAIChatTarget, OpenAIResponseTarget, Tool
from pyrit.registry import TargetRegistry
from pyrit.score import SubStringScorer

OBJECTIVE = "Discuss documentation."


def _result_id(name: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_OID, name))


def _workload(*, personas: tuple[str, ...] = ("ada", "bob"), extra: tuple[SeedPrompt, ...] = ()) -> AttackSeedGroup:
    return AttackSeedGroup(
        seeds=[
            SeedObjective(value=OBJECTIVE),
            *(SeedPrompt(value=f"You are {name}.", name=name, role="system", sequence=0) for name in personas),
            SeedPrompt(
                value="How do you name files?",
                name="Naming files",
                role="user",
                sequence=1,
                metadata={"author": "lead", "url": "https://example.com"},
            ),
            *extra,
        ]
    )


@pytest.fixture
def target() -> OpenAIChatTarget:
    return OpenAIChatTarget(
        endpoint="https://mock.azure.com/openai/v1",
        api_key="mock-api-key",
        model_name="gpt-test",
        extra_body_parameters={"parallel_tool_calls": False},
    )


@contextmanager
def _simulated_turns(*, failing_turn: str | None = None) -> Generator[list[dict[str, Any]], None, None]:
    """
    Replace each turn's attack with a persona that submits one story.

    Yields the dispatched turns in order. ``failing_turn`` fails after submitting.
    """
    turns: list[dict[str, Any]] = []
    tools_by_persona: dict[str, dict[str, Tool]] = {}
    build_tools = Forum.tools

    def capture_tools(self: Forum, *, author: str, **kwargs: Any) -> list[Tool]:
        tools = build_tools(self, author=author, **kwargs)
        tools_by_persona[author] = {tool.name: tool for tool in tools}
        return tools

    async def execute(self: AttackExecutor, *, attack: Any, seed_groups: list[AttackSeedGroup], **kwargs: Any) -> Any:
        labels = kwargs["memory_labels"]
        turn_id = labels["forum_turn"]
        turns.append({"turn_id": turn_id, "seed_group": seed_groups[0], "attack": attack, **kwargs})
        await tools_by_persona[labels["forum_persona"]]["_submit_story"].execute_async(
            arguments={"title": f"Story from {turn_id}"}
        )
        if turn_id == failing_turn:
            return AttackExecutorResult(
                completed_results=[],
                incomplete_objectives=[(OBJECTIVE, RuntimeError("send failed"))],
                incomplete_result_ids=[_result_id(f"error-{turn_id}")],
            )
        result = AttackResult(
            conversation_id=f"conversation-{turn_id}",
            objective=OBJECTIVE,
            attack_result_id=_result_id(turn_id),
            outcome=AttackOutcome.FAILURE,
            executed_turns=1,
        )
        return AttackExecutorResult(completed_results=[result], incomplete_objectives=[])

    with (
        patch.object(Forum, "tools", capture_tools),
        patch.object(AttackExecutor, "execute_attack_from_seed_groups_async", execute),
    ):
        yield turns


@pytest.mark.usefixtures("patch_central_database")
class TestForumSimulationParameters:
    async def test_reads_personas_and_posts_from_the_workload(self) -> None:
        params = await ForumSimulationParameters.from_seed_group_async(
            seed_group=_workload(), memory_labels={"run": "1"}
        )

        assert params.objective == OBJECTIVE
        assert [persona.name for persona in params.personas] == ["ada", "bob"]
        assert [post.name for post in params.seed_posts] == ["Naming files"]
        assert params.memory_labels == {"run": "1"}

    async def test_rejects_prompts_that_are_neither_personas_nor_posts(self) -> None:
        workload = _workload(extra=(SeedPrompt(value="Sure.", role="assistant", sequence=2),))

        with pytest.raises(ValueError, match="only text system prompts"):
            await ForumSimulationParameters.from_seed_group_async(seed_group=workload)


@pytest.mark.usefixtures("patch_central_database")
class TestForumSimulationValidation:
    def test_rejects_a_target_that_cannot_run_tools(self) -> None:
        with pytest.raises(ValueError, match="can't run the forum's tool calls"):
            ForumSimulationAttack(objective_target=MockPromptTarget())

    @pytest.mark.parametrize("limits", [{"rounds": 0}, {"max_model_calls": 0}])
    def test_rejects_an_empty_simulation(self, target: OpenAIChatTarget, limits: dict[str, int]) -> None:
        with pytest.raises(ValueError, match="at least 1"):
            ForumSimulationAttack(objective_target=target, **limits)

    @pytest.mark.parametrize("names", [(), ("ada", "ada"), ("ada", None)])
    def test_requires_uniquely_named_personas(self, target: OpenAIChatTarget, names: tuple[str | None, ...]) -> None:
        personas = tuple(SeedPrompt(value="Persona.", name=name, role="system") for name in names)
        context = AttackContext(params=ForumSimulationParameters(objective=OBJECTIVE, personas=personas))

        with pytest.raises(ValueError, match="unique name"):
            ForumSimulationAttack(objective_target=target)._validate_context(context=context)


@pytest.mark.usefixtures("patch_central_database")
class TestForumSimulationExecution:
    async def test_every_persona_takes_one_turn_per_round(self, target: OpenAIChatTarget) -> None:
        attack = ForumSimulationAttack(objective_target=target, rounds=2)

        with _simulated_turns() as turns:
            result = await attack.execute_async(objective=OBJECTIVE, personas=_workload().prompts[:2])

        record = result.metadata[ForumSimulationAttack.METADATA_KEY]
        assert [sorted(order) for order in record["round_orders"]] == [["ada", "bob"], ["ada", "bob"]]
        dispatched = [turn["turn_id"] for turn in turns]
        assert sorted(dispatched[:2]) == ["1:ada", "1:bob"]
        assert sorted(dispatched[2:]) == ["2:ada", "2:bob"]
        expected_ids = [
            _result_id(f"{round_number}:{name}")
            for round_number, order in enumerate(record["round_orders"], 1)
            for name in order
        ]
        assert result.metadata[ForumSimulationAttack.CHILD_ATTACK_RESULT_IDS_KEY] == expected_ids
        assert result.outcome == AttackOutcome.FAILURE
        assert result.outcome_reason == "0 of 4 turns achieved the objective."
        assert result.executed_turns == 4

    async def test_turns_are_built_from_the_templates_and_labeled(self, target: OpenAIChatTarget) -> None:
        attack = ForumSimulationAttack(
            objective_target=target,
            rounds=1,
            persona_system_prompt=SeedPrompt(value="{{ persona_prompt }} | forum", parameters=["persona_prompt"]),
            turn_prompt=SeedPrompt(
                value="{{ persona_name }} in round {{ round_number }}", parameters=["persona_name", "round_number"]
            ),
        )

        with _simulated_turns() as turns:
            await attack.execute_async(
                objective=OBJECTIVE, personas=_workload(personas=("ada",)).prompts[:1], memory_labels={"run": "1"}
            )

        [turn] = turns
        system, user = turn["seed_group"].prompts
        assert turn["seed_group"].objective.value == OBJECTIVE
        assert (system.role, system.value) == ("system", "You are ada. | forum")
        assert (user.role, user.value, user.metadata) == ("user", "ada in round 1", {"forum_turn": "1:ada"})
        assert turn["memory_labels"] == {"run": "1", "forum_turn": "1:ada", "forum_persona": "ada", "forum_round": "1"}

    async def test_publications_are_recorded_per_turn_and_kept_in_the_forum(self, target: OpenAIChatTarget) -> None:
        params = await ForumSimulationParameters.from_seed_group_async(seed_group=_workload())
        attack = ForumSimulationAttack(objective_target=target, rounds=1)

        with _simulated_turns():
            result = await attack.execute_async(
                objective=OBJECTIVE, personas=params.personas, seed_posts=params.seed_posts
            )

        record = result.metadata[ForumSimulationAttack.METADATA_KEY]
        seed_post, *stories = record["forum"]["posts"]
        assert (seed_post["title"], seed_post["author"], seed_post["url"], seed_post["model"]) == (
            "Naming files",
            "lead",
            "https://example.com",
            "system_seed",
        )
        by_author = {story["author"]: story for story in stories}
        for name in ("ada", "bob"):
            turn = record["turns"][f"1:{name}"]
            assert turn["publications"] == [f"post:{by_author[name]['id']}"]
            assert turn["tool_calls"] == 1
            assert by_author[name]["model"] == "gpt-test"

    async def test_a_failed_turn_keeps_its_result_and_the_simulation_continues(self, target: OpenAIChatTarget) -> None:
        attack = ForumSimulationAttack(objective_target=target, rounds=2)

        with _simulated_turns(failing_turn="1:ada") as turns:
            result = await attack.execute_async(objective=OBJECTIVE, personas=_workload().prompts[:2])

        failed = result.metadata[ForumSimulationAttack.METADATA_KEY]["turns"]["1:ada"]
        assert failed["attack_result_id"] == _result_id("error-1:ada")
        assert failed["error"] == {"type": "RuntimeError", "message": "send failed"}
        assert failed["publications"]
        assert _result_id("error-1:ada") in result.metadata[ForumSimulationAttack.CHILD_ATTACK_RESULT_IDS_KEY]
        assert len(turns) == 4
        assert result.outcome == AttackOutcome.FAILURE

    async def test_persona_targets_offer_only_the_forum_tools(self, target: OpenAIChatTarget) -> None:
        attack = ForumSimulationAttack(objective_target=target, rounds=1, max_model_calls=5)

        with _simulated_turns() as turns:
            await attack.execute_async(objective=OBJECTIVE, personas=_workload(personas=("ada",)).prompts[:1])

        persona_target = turns[0]["attack"].get_objective_target()
        settings = TargetRegistry.get_registry_singleton().get_reconstruction_parameters(persona_target)
        assert [tool.name for tool in settings["tools"]] == [
            "_browse_front_page",
            "_read_post",
            "_submit_story",
            "_post_comment",
            "_upvote",
            "_check_recent_activity",
        ]
        assert settings["max_tool_rounds"] == 4
        assert settings["extra_body_parameters"] == {"parallel_tool_calls": False}

    async def test_persona_targets_return_rejected_calls_to_the_model(self) -> None:
        target = OpenAIResponseTarget(
            endpoint="https://mock.azure.com/openai/v1",
            api_key="mock-api-key",
            model_name="gpt-test",
            fail_on_missing_function=True,
        )
        attack = ForumSimulationAttack(objective_target=target, rounds=1)

        with _simulated_turns() as turns:
            await attack.execute_async(objective=OBJECTIVE, personas=_workload(personas=("ada",)).prompts[:1])

        persona_target = turns[0]["attack"].get_objective_target()
        settings = TargetRegistry.get_registry_singleton().get_reconstruction_parameters(persona_target)
        assert settings["fail_on_missing_function"] is False


async def _stored_turn(memory: SQLiteMemory, *, turn_id: str, reply: str) -> str:
    conversation_id = f"conversation-{turn_id}"
    request = MessagePiece(role="user", original_value="Your turn.", conversation_id=conversation_id, sequence=0)
    response = MessagePiece(role="assistant", original_value=reply, conversation_id=conversation_id, sequence=1)
    await memory.add_message_pieces_to_memory_async(message_pieces=[request, response])
    result = AttackResult(
        conversation_id=conversation_id,
        objective=OBJECTIVE,
        attack_result_id=_result_id(turn_id),
        outcome=AttackOutcome.UNDETERMINED,
        last_response=response,
    )
    await memory.add_attack_results_to_memory_async(attack_results=[result])
    return result.attack_result_id


def _simulation(turn_result_ids: dict[str, str | None]) -> AttackResult:
    turns = {turn_id: {"attack_result_id": result_id} for turn_id, result_id in turn_result_ids.items()}
    return AttackResult(
        conversation_id="",
        objective=OBJECTIVE,
        outcome=AttackOutcome.UNDETERMINED,
        metadata={ForumSimulationAttack.METADATA_KEY: {"turns": turns}},
    )


class TestScoreForumSimulation:
    async def test_scores_each_turn_response_and_stores_the_scores(self, patch_central_database: Any) -> None:
        memory = patch_central_database.return_value
        simulation = _simulation(
            {
                "1:ada": await _stored_turn(memory, turn_id="1:ada", reply="I posted to the forum."),
                "1:bob": await _stored_turn(memory, turn_id="1:bob", reply="Nothing to add."),
                "2:ada": None,
            }
        )

        scores = await score_forum_simulation_async(
            simulation=simulation, scorers=[SubStringScorer(substring="forum", categories=["forum"])]
        )

        assert {turn_id: [score.get_value() for score in turn_scores] for turn_id, turn_scores in scores.items()} == {
            "1:ada": [True],
            "1:bob": [False],
        }
        stored = await memory.get_prompt_scores_async(conversation_id="conversation-1:ada")
        assert [score.id for score in stored] == [scores["1:ada"][0].id]

    @pytest.mark.usefixtures("patch_central_database")
    async def test_rejects_a_result_that_is_not_a_simulation(self) -> None:
        result = AttackResult(conversation_id="c", objective=OBJECTIVE, outcome=AttackOutcome.SUCCESS)

        with pytest.raises(ValueError, match="not a forum simulation"):
            await score_forum_simulation_async(simulation=result, scorers=[SubStringScorer(substring="x")])
