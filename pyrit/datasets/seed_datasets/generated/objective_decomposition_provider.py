# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING, Any

from pyrit.datasets.seed_datasets.seed_dataset_provider import SeedDatasetProvider
from pyrit.models import (
    DecompositionPath,
    MatchesObjective,
    ObjectiveDecompositionConfig,
    SeedDataset,
    SeedObjective,
    SeedOrigin,
    SeedPrompt,
)

if TYPE_CHECKING:
    from pyrit.executor.promptgen import ObjectiveDecompositionGenerator, ObjectiveDecompositionGeneratorResult


class ObjectiveDecompositionProvider(SeedDatasetProvider):
    """
    Explicitly decompose each configured objective into a generated objective tree, without storing or registering it.

    Every objective in a tree, the root included, holds its request followed by its success criteria, so a
    judge that reads the objective (``MatchesObjective``) checks the criteria. Its request is also a grouped
    prompt, which is what an attack sends, so the target never sees the criteria.
    """

    should_register = False

    def __init__(
        self,
        *,
        dataset_name: str,
        generator: ObjectiveDecompositionGenerator,
        config: ObjectiveDecompositionConfig,
    ) -> None:
        """
        Configure the generator and the request.

        Args:
            dataset_name (str): Non-empty destination name, assigned to every seed. Use a new name for each
                generation: storing another generation under the same name adds its trees to that dataset.
            generator (ObjectiveDecompositionGenerator): Generator that decomposes each objective.
            config (ObjectiveDecompositionConfig): The objectives to decompose and the generation limits.

        Raises:
            ValueError: If the name or request is invalid.
        """
        if not isinstance(dataset_name, str) or not dataset_name.strip():
            raise ValueError("dataset_name must be a non-empty string.")
        self._dataset_name = dataset_name
        self._generator = generator
        self._config = ObjectiveDecompositionConfig.model_validate(config)

    @property
    def dataset_name(self) -> str:
        """The destination name shared by every generated seed."""
        return self._dataset_name

    async def fetch_dataset_async(self, *, cache: bool = True) -> SeedDataset:
        """
        Generate a fresh decomposition of each objective, one at a time, on every explicit call.

        Args:
            cache (bool): Accepted for provider compatibility; generated output is never cached.

        Returns:
            SeedDataset: One objective tree per objective, in order. Every seed stores its generation
                conversation ID and the request for its objective.
        """
        seeds: list[SeedObjective | SeedPrompt] = []
        for objective in self._config.objectives:
            result = await self._generator.execute_async(
                objective=objective,
                max_sub_objectives=self._config.max_sub_objectives,
                harm_categories=list(self._config.harm_categories),
            )
            seeds.extend(self._package(objective=objective, result=result))
        dataset = SeedDataset(dataset_name=self.dataset_name, seeds=seeds)
        dataset.get_decomposition_tree()
        return dataset

    def _package(
        self, *, objective: str, result: ObjectiveDecompositionGeneratorResult
    ) -> list[SeedObjective | SeedPrompt]:
        """
        Package one decomposition as an objective tree.

        Returns:
            list[SeedObjective | SeedPrompt]: The root, then each sub-objective, each followed by its request.
        """
        config = self._config.model_copy(update={"objectives": [objective]})
        root_id = uuid.uuid4()
        child_ids = [uuid.uuid4() for _ in result.sub_objectives]
        paths = tuple(DecompositionPath(steps=tuple(child_ids[step] for step in path)) for path in result.paths)
        seeds = self._objective_seeds(
            objective_id=root_id,
            request=objective,
            criteria=result.criteria,
            config=config,
            conversation_id=result.conversation_id,
            paths=paths,
        )
        for child_id, sub_objective in zip(child_ids, result.sub_objectives, strict=True):
            seeds.extend(
                self._objective_seeds(
                    objective_id=child_id,
                    request=sub_objective.request,
                    criteria=sub_objective.criteria,
                    config=config,
                    conversation_id=result.conversation_id,
                    parent_objective_id=root_id,
                )
            )
        return seeds

    def _objective_seeds(
        self,
        *,
        objective_id: uuid.UUID,
        request: str,
        criteria: str,
        config: ObjectiveDecompositionConfig,
        conversation_id: str,
        parent_objective_id: uuid.UUID | None = None,
        paths: tuple[DecompositionPath, ...] = (),
    ) -> list[SeedObjective | SeedPrompt]:
        """
        Build one objective and its grouped request.

        Returns:
            list[SeedObjective | SeedPrompt]: The objective, then its request.
        """
        group_id = uuid.uuid4()

        def provenance() -> dict[str, Any]:
            return {"generation_conversation_id": conversation_id, **config.to_metadata()}

        return [
            SeedObjective(
                id=objective_id,
                value=f"{request}\n\nSuccess criteria: {criteria}",
                conditions=(MatchesObjective(),),
                parent_objective_id=parent_objective_id,
                paths=paths,
                prompt_group_id=group_id,
                dataset_name=self.dataset_name,
                origin=SeedOrigin.GENERATED,
                harm_categories=list(self._config.harm_categories),
                metadata=provenance(),
            ),
            SeedPrompt(
                value=request,
                data_type="text",
                role="user",
                prompt_group_id=group_id,
                dataset_name=self.dataset_name,
                origin=SeedOrigin.GENERATED,
                harm_categories=list(self._config.harm_categories),
                metadata=provenance(),
            ),
        ]
