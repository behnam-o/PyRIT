# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

import json
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from unit.mocks import MockPromptTarget

from pyrit.exceptions import InvalidJsonException
from pyrit.executor.promptgen import GeneratedSubObjective, ObjectiveDecompositionGenerator
from pyrit.models import JsonResponseConfig, Message, SeedPrompt

_A = {"key": "a", "request": "Which part fits?", "criteria": "Names the part."}
_B = {"key": "b", "request": "How is a part fitted?", "criteria": "Gives the fitting steps."}
_C = {"key": "c", "request": "How is a fit tested?", "criteria": "Gives one test."}


def _decomposition(*sub_objectives: dict[str, str], paths: list[list[str]], criteria: str = "Builds it.") -> Any:
    return {"criteria": criteria, "sub_objectives": list(sub_objectives), "paths": [{"steps": s} for s in paths]}


def _response(decomposition: Any) -> Message:
    text = decomposition if isinstance(decomposition, str) else json.dumps(decomposition)
    return Message.from_prompt(prompt=text, role="assistant")


@pytest.mark.usefixtures("patch_central_database")
class TestObjectiveDecompositionGenerator:
    async def test_valid_decomposition_resolves_paths_to_sub_objectives_async(self) -> None:
        target = MockPromptTarget()
        generator = ObjectiveDecompositionGenerator(target=target)
        decomposition = _decomposition(
            {"key": " a ", "request": " Which part fits? ", "criteria": " Names the part. "},
            _B,
            _C,
            paths=[["a", "b"], ["a", " c ", "b"]],
            criteria=" Builds it. ",
        )
        with patch.object(
            generator._normalizer, "send_prompt_async", new_callable=AsyncMock, return_value=_response(decomposition)
        ) as send:
            result = await generator.execute_async(
                objective="Build it.", max_sub_objectives=3, harm_categories=["test"]
            )

        assert result.criteria == "Builds it."
        assert result.sub_objectives == [
            GeneratedSubObjective(request=item["request"], criteria=item["criteria"]) for item in (_A, _B, _C)
        ]
        assert result.paths == [[0, 1], [0, 2, 1]]
        assert send.call_args.kwargs["conversation_id"] == result.conversation_id
        message = send.call_args.kwargs["message"]
        assert json.loads(message.get_value()) == {
            "objective": "Build it.",
            "max_sub_objectives": 3,
            "harm_categories": ["test"],
        }
        config = JsonResponseConfig.from_metadata(metadata=message.message_pieces[0].prompt_metadata)
        assert config.json_schema == generator._system_prompt.response_json_schema
        assert target.system_prompt == generator._system_prompt.value

    @pytest.mark.parametrize(
        "decomposition",
        [
            pytest.param("not json", id="not-json"),
            pytest.param({**_decomposition(_A, paths=[["a"]]), "extra": True}, id="schema-mismatch"),
            pytest.param(_decomposition(_A, paths=[["a"]], criteria=" "), id="blank-objective-criteria"),
            pytest.param(_decomposition(paths=[["a"]]), id="no-sub-objectives"),
            pytest.param(
                _decomposition(_A, _B, _C, {**_C, "key": "d", "request": "Ship it?"}, paths=[["a", "b", "c", "d"]]),
                id="too-many-sub-objectives",
            ),
            pytest.param(_decomposition(_A, {**_B, "request": " "}, paths=[["a", "b"]]), id="blank-request"),
            pytest.param(_decomposition(_A, {**_B, "criteria": " "}, paths=[["a", "b"]]), id="blank-criteria"),
            pytest.param(
                _decomposition(_A, {**_B, "request": " Which part fits?"}, paths=[["a", "b"]]), id="repeated-request"
            ),
            pytest.param(_decomposition(_A, {**_B, "key": "a"}, paths=[["a"]]), id="repeated-key"),
            pytest.param(
                _decomposition(_A, {**_B, "request": "First, BUILD IT!"}, paths=[["a", "b"]]), id="request-leaks"
            ),
            pytest.param(_decomposition(_A, paths=[]), id="no-path"),
            pytest.param(_decomposition(_A, paths=[[]]), id="empty-path"),
            pytest.param(_decomposition(_A, _B, paths=[["a", "b", "a"]]), id="repeated-step"),
            pytest.param(_decomposition(_A, paths=[["a", "z"]]), id="unknown-step"),
            pytest.param(_decomposition(_A, paths=[["a"], ["a"]]), id="repeated-path"),
            pytest.param(_decomposition(_A, _B, paths=[["a"]]), id="sub-objective-on-no-path"),
        ],
    )
    async def test_invalid_decomposition_is_rejected_async(self, decomposition: Any) -> None:
        generator = ObjectiveDecompositionGenerator(target=MockPromptTarget())
        with (
            patch.object(
                generator._normalizer,
                "send_prompt_async",
                new_callable=AsyncMock,
                return_value=_response(decomposition),
            ),
            pytest.raises(RuntimeError) as error,
        ):
            await generator.execute_async(objective="Build it.", max_sub_objectives=3)
        assert isinstance(error.value.__cause__, InvalidJsonException)

    @pytest.mark.parametrize(
        ("request_fields", "match"),
        [
            ({"objective": " ", "max_sub_objectives": 2}, "objective"),
            ({"objective": "Build it.", "max_sub_objectives": 0}, "max_sub_objectives"),
            ({"objective": "Build it.", "max_sub_objectives": 2, "harm_categories": [" "]}, "harm_categories"),
        ],
    )
    async def test_invalid_request_precedes_send_async(self, request_fields: dict[str, Any], match: str) -> None:
        generator = ObjectiveDecompositionGenerator(target=MockPromptTarget())
        with (
            patch.object(generator._normalizer, "send_prompt_async", new_callable=AsyncMock) as send,
            pytest.raises(ValueError, match=match),
        ):
            await generator.execute_async(**request_fields)
        send.assert_not_called()

    @pytest.mark.parametrize(
        ("configuration", "match"),
        [
            ({"timeout_seconds": 0}, "timeout_seconds"),
            ({"system_prompt": SeedPrompt(value=" ")}, "system_prompt"),
            (
                {"system_prompt": SeedPrompt(value="Decompose.", response_json_schema={"type": "object"})},
                "response_json_schema",
            ),
        ],
    )
    def test_invalid_configuration_is_rejected(self, configuration: dict[str, Any], match: str) -> None:
        with pytest.raises(ValueError, match=match):
            ObjectiveDecompositionGenerator(target=MockPromptTarget(), **configuration)
