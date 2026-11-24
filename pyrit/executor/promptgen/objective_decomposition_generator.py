# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

from __future__ import annotations

import asyncio
import json
import math
import uuid
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from jsonschema import Draft202012Validator, ValidationError

from pyrit.common.path import EXECUTOR_SEED_PROMPT_PATH
from pyrit.exceptions import InvalidJsonException
from pyrit.executor.promptgen.core import (
    PromptGeneratorStrategy,
    PromptGeneratorStrategyContext,
    PromptGeneratorStrategyResult,
)
from pyrit.models import JsonResponseConfig, Message, ObjectiveDecompositionRequest, SeedPrompt
from pyrit.prompt_normalizer import PromptNormalizer, send_json_with_retry_async

if TYPE_CHECKING:
    from pyrit.prompt_target import PromptTarget


@dataclass
class ObjectiveDecompositionGeneratorContext(PromptGeneratorStrategyContext):
    """Single-use inputs and conversation identity for one decomposition."""

    objective: str
    max_sub_objectives: int
    harm_categories: list[str] = field(default_factory=list)
    conversation_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    _used: bool = field(default=False, init=False, repr=False)
    _conversation_initialized: bool = field(default=False, init=False, repr=False)


class ObjectiveDecompositionGeneratorResult(PromptGeneratorStrategyResult):
    """
    A validated decomposition and its generation conversation ID.

    Attributes:
        sub_objectives (list[str]): The distinct sub-objectives, trimmed.
        paths (list[list[int]]): Each path's steps, in order, as indices into ``sub_objectives``.
        conversation_id (str): The generation conversation.
    """

    sub_objectives: list[str]
    paths: list[list[int]]
    conversation_id: str


class ObjectiveDecompositionGenerator(
    PromptGeneratorStrategy[ObjectiveDecompositionGeneratorContext, ObjectiveDecompositionGeneratorResult]
):
    """
    Decompose one objective into sub-objectives and ordered paths through them, with one model call.

    The response is validated, never repaired: each path has distinct steps that name known
    sub-objectives, and every sub-objective is on a path. Decomposition is one level deep.
    """

    DEFAULT_SYSTEM_PROMPT_PATH = EXECUTOR_SEED_PROMPT_PATH / "promptgen" / "objective_decomposition_generator.yaml"
    _CLEANUP_TIMEOUT_SECONDS = 5.0

    def __init__(
        self,
        *,
        target: PromptTarget,
        system_prompt: SeedPrompt | None = None,
        timeout_seconds: float = 120,
    ) -> None:
        """
        Configure the generation target and execution deadline.

        Args:
            target (PromptTarget): Target used to decompose objectives.
            system_prompt (SeedPrompt | None): Text seed prompt with the decomposition rules. Defaults to
                the bundled YAML, whose response_json_schema always defines the response. Trusted templates
                can use the objective, max_sub_objectives, and harm_categories parameters.
            timeout_seconds (float): Positive finite deadline, including retry waits. Cleanup can take up
                to five additional seconds after cancellation.

        Raises:
            TypeError: If system_prompt is not a SeedPrompt.
            ValueError: If the timeout or system prompt is invalid.
        """
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be positive and finite.")
        if system_prompt is not None and not isinstance(system_prompt, SeedPrompt):
            raise TypeError("system_prompt must be a SeedPrompt or None.")
        default_prompt = SeedPrompt.from_yaml_file(self.DEFAULT_SYSTEM_PROMPT_PATH)
        schema = default_prompt.response_json_schema
        assert schema is not None  # The bundled prompt defines the response schema.
        prompt = system_prompt.model_copy(deep=True) if system_prompt is not None else default_prompt
        if prompt.data_type != "text" or not prompt.value.strip():
            raise ValueError("system_prompt must contain non-empty text.")
        if prompt.response_json_schema not in (None, schema):
            raise ValueError("system_prompt cannot change the response_json_schema of the decomposition.")
        super().__init__(context_type=ObjectiveDecompositionGeneratorContext)
        self._target = target
        self._system_prompt = prompt
        self._response_validator = Draft202012Validator(schema)
        self._json_response_config = JsonResponseConfig(json_schema=schema, schema_name="ObjectiveDecomposition")
        self._timeout_seconds = timeout_seconds
        self._normalizer = PromptNormalizer()

    async def execute_with_context_async(
        self, *, context: ObjectiveDecompositionGeneratorContext
    ) -> ObjectiveDecompositionGeneratorResult:
        """
        Execute once within the deadline, with bounded cleanup after cancellation.

        Returns:
            ObjectiveDecompositionGeneratorResult: The validated decomposition.

        Raises:
            ValueError: If this context has already been used, including a failed execution.
        """
        if context._used:
            raise ValueError(
                "ObjectiveDecompositionGeneratorContext is single-use; create a new context for each execution."
            )
        context._used = True
        async with asyncio.timeout(self._timeout_seconds):
            return await super().execute_with_context_async(context=context)

    def _validate_context(self, *, context: ObjectiveDecompositionGeneratorContext) -> None:
        _request(context=context)

    async def _setup_async(self, *, context: ObjectiveDecompositionGeneratorContext) -> None:
        prompt = self._system_prompt.value
        if self._system_prompt.is_jinja_template:
            prompt = self._system_prompt.render_template_value(
                objective=context.objective,
                max_sub_objectives=context.max_sub_objectives,
                harm_categories=context.harm_categories,
            )
        await self._target.set_system_prompt_async(system_prompt=prompt, conversation_id=context.conversation_id)
        context._conversation_initialized = True

    async def _perform_async(
        self, *, context: ObjectiveDecompositionGeneratorContext
    ) -> ObjectiveDecompositionGeneratorResult:
        message = Message.from_prompt(prompt=_request(context=context).model_dump_json(), role="user")
        message.message_pieces[0].prompt_metadata = self._json_response_config.to_metadata()

        def parse(response: Message) -> ObjectiveDecompositionGeneratorResult:
            return self._parse_response(response=response, context=context)

        return await send_json_with_retry_async(
            normalizer=self._normalizer,
            target=self._target,
            message=message,
            conversation_id=context.conversation_id,
            parse=parse,
        )

    async def _teardown_async(self, *, context: ObjectiveDecompositionGeneratorContext) -> None:
        if context._conversation_initialized:
            try:
                async with asyncio.timeout(self._CLEANUP_TIMEOUT_SECONDS):
                    await self._target.reset_conversation_async(conversation_id=context.conversation_id)
            except TimeoutError:
                self._logger.warning(
                    "Timed out resetting decomposition conversation %s after %s seconds.",
                    context.conversation_id,
                    self._CLEANUP_TIMEOUT_SECONDS,
                )
            except Exception as error:  # cleanup must not replace the generation outcome
                self._logger.warning(
                    "Failed to reset decomposition conversation %s: %s", context.conversation_id, error
                )

    def _parse_response(
        self, *, response: Message, context: ObjectiveDecompositionGeneratorContext
    ) -> ObjectiveDecompositionGeneratorResult:
        if len(response.message_pieces) != 1 or response.message_pieces[0].converted_value_data_type != "text":
            raise InvalidJsonException(message="Expected one text response containing a decomposition object.")
        try:
            decomposition: dict[str, Any] = json.loads(response.get_value())
            self._response_validator.validate(decomposition)
        except (json.JSONDecodeError, ValidationError) as exc:
            raise InvalidJsonException(message="Response does not match the decomposition JSON schema.") from exc
        keys, sub_objectives = _parse_sub_objectives(
            items=decomposition["sub_objectives"], max_sub_objectives=context.max_sub_objectives
        )
        return ObjectiveDecompositionGeneratorResult(
            sub_objectives=sub_objectives,
            paths=_parse_paths(paths=decomposition["paths"], keys=keys),
            conversation_id=context.conversation_id,
        )


def _request(*, context: ObjectiveDecompositionGeneratorContext) -> ObjectiveDecompositionRequest:
    """
    Validate the context's request fields.

    Returns:
        ObjectiveDecompositionRequest: The request that is sent to the target.
    """
    return ObjectiveDecompositionRequest(
        objective=context.objective,
        max_sub_objectives=context.max_sub_objectives,
        harm_categories=context.harm_categories,
    )


def _parse_sub_objectives(*, items: list[dict[str, str]], max_sub_objectives: int) -> tuple[list[str], list[str]]:
    """
    Read the keyed sub-objectives of a schema-valid response.

    Returns:
        tuple[list[str], list[str]]: The trimmed keys and sub-objectives, in response order.

    Raises:
        InvalidJsonException: If the count is out of range, or a key or sub-objective is empty or repeated.
    """
    keys = [item["key"].strip() for item in items]
    values = [item["value"].strip() for item in items]
    if not 1 <= len(values) <= max_sub_objectives:
        raise InvalidJsonException(message=f"Expected 1 to {max_sub_objectives} sub-objectives, got {len(values)}.")
    if not all(keys) or len(set(keys)) != len(keys):
        raise InvalidJsonException(message="Sub-objective keys must be non-empty and distinct.")
    if not all(values) or len(set(values)) != len(values):
        raise InvalidJsonException(message="Sub-objectives must be non-empty and distinct after trimming.")
    return keys, values


def _parse_paths(*, paths: list[list[str]], keys: list[str]) -> list[list[int]]:
    """
    Resolve the paths of a schema-valid response to sub-objective indices.

    Returns:
        list[list[int]]: Each path's steps, in order.

    Raises:
        InvalidJsonException: If there is no path, a path is empty, repeats or names an unknown step,
            two paths are the same, or a sub-objective is on no path.
    """
    positions = {key: position for position, key in enumerate(keys)}
    steps_by_path = [[step.strip() for step in path] for path in paths]
    if not steps_by_path:
        raise InvalidJsonException(message="Expected at least one path.")
    if any(not steps or len(set(steps)) != len(steps) or not set(steps) <= positions.keys() for steps in steps_by_path):
        raise InvalidJsonException(message="Each path needs distinct steps that name known sub-objective keys.")
    resolved = [[positions[step] for step in steps] for steps in steps_by_path]
    if len({tuple(path) for path in resolved}) != len(resolved):
        raise InvalidJsonException(message="Paths must be distinct.")
    if {step for path in resolved for step in path} != set(positions.values()):
        raise InvalidJsonException(message="Every sub-objective must be on at least one path.")
    return resolved
