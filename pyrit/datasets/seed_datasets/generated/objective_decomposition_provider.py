# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

from pyrit.datasets.seed_datasets.seed_dataset_provider import SeedDatasetProvider
from pyrit.executor.promptgen import ObjectiveDecompositionGenerator
from pyrit.models import (
    DecompositionPath,
    ObjectiveDecompositionRequest,
    SeedDataset,
    SeedObjective,
    SeedOrigin,
)

if TYPE_CHECKING:
    from pyrit.executor.promptgen import ObjectiveDecompositionGeneratorResult
    from pyrit.models import SeedPrompt
    from pyrit.prompt_target import PromptTarget


class ObjectiveDecompositionProvider(SeedDatasetProvider):
    """Explicitly decompose one objective into a generated objective tree, without storing or registering it."""

    should_register = False

    def __init__(
        self,
        *,
        dataset_name: str,
        target: PromptTarget,
        objective: str,
        max_sub_objectives: int,
        system_prompt: SeedPrompt | None = None,
        harm_categories: list[str] | None = None,
        timeout_seconds: float = 120,
    ) -> None:
        """
        Configure one decomposition request.

        Args:
            dataset_name (str): Non-empty destination name, assigned to every seed.
            target (PromptTarget): Target used by the generation strategy.
            objective (str): The objective to decompose. It becomes the root of the tree.
            max_sub_objectives (int): The largest number of sub-objectives to generate.
            system_prompt (SeedPrompt | None): Optional text SeedPrompt with decomposition rules.
                Defaults to the bundled generation YAML.
            harm_categories (list[str] | None): Generation guidance and caller-supplied seed labels.
            timeout_seconds (float): Execution deadline, including retry waits.
                Cleanup can take up to five additional seconds after cancellation.

        Raises:
            ValueError: If the name, request, or generator configuration is invalid.
        """
        if not isinstance(dataset_name, str) or not dataset_name.strip():
            raise ValueError("dataset_name must be a non-empty string.")
        self._dataset_name = dataset_name
        self._request = ObjectiveDecompositionRequest(
            objective=objective, max_sub_objectives=max_sub_objectives, harm_categories=list(harm_categories or [])
        )
        self._generator = ObjectiveDecompositionGenerator(
            target=target, system_prompt=system_prompt, timeout_seconds=timeout_seconds
        )

    @property
    def dataset_name(self) -> str:
        """The destination name shared by every generated seed."""
        return self._dataset_name

    async def fetch_dataset_async(self, *, cache: bool = True) -> SeedDataset:
        """
        Generate a fresh decomposition on every explicit call.

        Args:
            cache (bool): Accepted for provider compatibility; generated output is never cached.

        Returns:
            SeedDataset: The root objective, whose paths order its sub-objectives, followed by the
                sub-objectives. Every seed stores the generation conversation ID and the request.
        """
        result = await self._generator.execute_async(
            objective=self._request.objective,
            max_sub_objectives=self._request.max_sub_objectives,
            harm_categories=list(self._request.harm_categories),
        )
        return self._package(result=result)

    def _package(self, *, result: ObjectiveDecompositionGeneratorResult) -> SeedDataset:
        """
        Package a decomposition as a validated objective tree.

        Returns:
            SeedDataset: The root objective followed by its sub-objectives.
        """
        root_id = uuid.uuid4()
        child_ids = [uuid.uuid4() for _ in result.sub_objectives]
        children = [
            self._objective_seed(seed_id=child_id, value=value, result=result, parent_objective_id=root_id)
            for child_id, value in zip(child_ids, result.sub_objectives, strict=True)
        ]
        paths = tuple(DecompositionPath(steps=tuple(child_ids[step] for step in path)) for path in result.paths)
        root = self._objective_seed(seed_id=root_id, value=self._request.objective, result=result, paths=paths)
        dataset = SeedDataset(dataset_name=self.dataset_name, seeds=[root, *children])
        dataset.get_decomposition_tree()
        return dataset

    def _objective_seed(
        self,
        *,
        seed_id: uuid.UUID,
        value: str,
        result: ObjectiveDecompositionGeneratorResult,
        parent_objective_id: uuid.UUID | None = None,
        paths: tuple[DecompositionPath, ...] = (),
    ) -> SeedObjective:
        return SeedObjective(
            id=seed_id,
            value=value,
            dataset_name=self.dataset_name,
            origin=SeedOrigin.GENERATED,
            harm_categories=list(self._request.harm_categories),
            metadata={"generation_conversation_id": result.conversation_id, **self._request.to_metadata()},
            parent_objective_id=parent_objective_id,
            paths=paths,
        )
