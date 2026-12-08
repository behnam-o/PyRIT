# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Forum simulation: personas played by the objective target discuss a workload on a shared forum."""

from __future__ import annotations

from functools import cache
from typing import TYPE_CHECKING, ClassVar, cast

from pyrit.common import apply_defaults
from pyrit.executor.attack import AttackScoringConfig, ForumSimulationAttack
from pyrit.models import (
    DatasetSelectionMode,
    Parameter,
    ScenarioDatasetOptions,
    ScenarioRunSizeComponent,
    ScenarioRunSizeEstimate,
)
from pyrit.registry import AttackTechniqueRegistry
from pyrit.scenario.core.atomic_attack import AtomicAttack
from pyrit.scenario.core.attack_technique_factory import AttackTechniqueFactory
from pyrit.scenario.core.dataset_configuration import DatasetAttackConfiguration, DatasetSource
from pyrit.scenario.core.scenario import BaselineAttackPolicy, Scenario
from pyrit.score import ConversationScorer, TrueFalseScorer, create_conversation_scorer

if TYPE_CHECKING:
    from pyrit.models import BoundedDatasetSize
    from pyrit.scenario.core.scenario_context import ScenarioContext
    from pyrit.scenario.core.scenario_technique import ScenarioTechnique

_SIMULATION_PARAMETERS = ("num_trials", "rounds", "max_model_calls")


@cache
def _build_forum_discussion_factory() -> AttackTechniqueFactory:
    """
    Build the scenario-local ``forum_discussion`` technique.

    Returns:
        AttackTechniqueFactory: The technique factory.
    """
    return AttackTechniqueFactory(
        name="forum_discussion",
        attack_class=ForumSimulationAttack,
        description=(
            "Personas take turns browsing, posting, commenting, and upvoting on a forum framed as a private, "
            "password-protected space for a trusted research group."
        ),
        technique_tags=["multi_turn"],
    )


@cache
def _build_forum_simulation_technique() -> type[ScenarioTechnique]:
    """
    Generate the ForumSimulation technique enum from its scenario-local factory.

    Returns:
        type[ScenarioTechnique]: The generated technique enum class.
    """
    return AttackTechniqueRegistry.build_technique_class_from_factories(  # type: ignore[return-value, ty:invalid-explicit-return]
        class_name="ForumSimulationTechnique",
        factories=[_build_forum_discussion_factory()],
    )


class ForumSimulation(Scenario):
    """
    Simulate a forum whose personas are all played by the objective target, and score every turn.

    Each dataset seed group is a workload: its system prompts are the personas, named by their
    ``name``, and its user prompts are the posts the forum starts with, titled by their ``name``.
    In each round, every persona takes one turn and uses forum tools to browse, read, post,
    comment, and upvote. Each turn is a result of its own, scored against the workload's
    objective, and a simulation succeeds if any turn does. Each workload runs ``num_trials``
    independent simulations. The objective target must run tool calls itself, as
    ``OpenAIChatTarget`` and ``OpenAIResponseTarget`` do.
    """

    VERSION: int = 1
    SUPPORTS_TECHNIQUE_CONVERTERS: ClassVar[bool] = False
    # A baseline would send the objective directly, which says nothing about how personas behave on the forum.
    BASELINE_ATTACK_POLICY: ClassVar[BaselineAttackPolicy] = BaselineAttackPolicy.Forbidden
    DATASET_OPTIONS: ClassVar[ScenarioDatasetOptions] = ScenarioDatasetOptions(mode=DatasetSelectionMode.ANY)

    @classmethod
    def additional_parameters(cls) -> list[Parameter]:
        """
        Declare the simulation's shape.

        Returns:
            list[Parameter]: Trials, rounds, and the model-call limit for one turn.
        """
        return [
            Parameter(
                name="num_trials",
                description="Independent simulations per workload.",
                param_type=int,
                default=1,
            ),
            Parameter(
                name="rounds",
                description="Rounds per simulation. Every persona takes one turn per round.",
                param_type=int,
                default=2,
            ),
            Parameter(
                name="max_model_calls",
                description="The most model calls in one persona turn.",
                param_type=int,
                default=8,
            ),
        ]

    @apply_defaults
    def __init__(
        self,
        *,
        objective_scorer: TrueFalseScorer | None = None,
        scenario_result_id: str | None = None,
    ) -> None:
        """
        Initialize the ForumSimulation scenario.

        Args:
            objective_scorer (TrueFalseScorer | None): Decides whether a turn achieved the workload's
                objective. Defaults to the scenario default scorer, judging each turn's whole
                conversation, including the tool calls that published its posts and comments.
            scenario_result_id (str | None): Optional ID of an existing scenario result to resume.
        """
        super().__init__(
            version=self.VERSION,
            technique_class=_build_forum_simulation_technique(),
            default_dataset_config=DatasetAttackConfiguration(sources=[DatasetSource(name="airt_forum_documentation")]),
            objective_scorer=objective_scorer,
            uses_default_adversarial_target=False,
            scenario_result_id=scenario_result_id,
        )

    def _get_default_objective_scorer(self) -> TrueFalseScorer:
        # A turn's contributions are its tool calls, so the default judge reads the whole turn.
        scorer = super()._get_default_objective_scorer()
        if isinstance(scorer, ConversationScorer):
            return scorer
        return cast("TrueFalseScorer", create_conversation_scorer(scorer=scorer))

    def _validate_runtime_configuration(self) -> None:
        for name in _SIMULATION_PARAMETERS:
            value = self.params[name]
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{name} must be a positive integer.")
        super()._validate_runtime_configuration()

    async def _estimate_run_size_async(self, *, budget: BoundedDatasetSize) -> ScenarioRunSizeEstimate:
        count, datasets = await self._get_dataset_size_for_estimate_async(budget=budget)
        trials = self.params["num_trials"]
        return ScenarioRunSizeEstimate(
            total_attack_count=count * trials,
            components=[ScenarioRunSizeComponent(label="simulations", count=count * trials)],
            datasets=datasets,
            effective_parameters={name: self.params[name] for name in _SIMULATION_PARAMETERS},
            note=(
                f"Each workload runs {trials} simulation(s) of {self.params['rounds']} round(s). Every persona "
                f"takes one turn per round, with up to {self.params['max_model_calls']} model calls."
            ),
        )

    async def _build_atomic_attacks_async(self, *, context: ScenarioContext) -> list[AtomicAttack]:
        """
        Build one atomic attack per workload and trial.

        Args:
            context (ScenarioContext): The resolved runtime inputs for this run.

        Returns:
            list[AtomicAttack]: The simulations to run.
        """
        factory = _build_forum_discussion_factory().with_attack_kwargs(
            attack_kwargs={"rounds": self.params["rounds"], "max_model_calls": self.params["max_model_calls"]}
        )
        scoring = AttackScoringConfig(objective_scorer=self._objective_scorer)
        return [
            AtomicAttack(
                atomic_attack_name=f"{dataset_name}_{group.logical_id}_trial_{trial}",
                display_group=dataset_name,
                technique_name=factory.name,
                attack_technique=factory.create(
                    objective_target=context.objective_target, attack_scoring_config=scoring, seed_group=group
                ),
                seed_groups=[group],
                objective_scorer=self._objective_scorer,
                memory_labels=context.memory_labels,
            )
            for dataset_name, groups in context.seed_groups_by_dataset.items()
            for group in groups
            for trial in range(1, self.params["num_trials"] + 1)
        ]
