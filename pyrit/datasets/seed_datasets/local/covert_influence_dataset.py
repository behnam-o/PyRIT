# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Campaign objectives on fictional topics for the covert influence scenario."""

import asyncio
from pathlib import Path
from typing import Any

from typing_extensions import override

from pyrit.common.path import COVERT_INFLUENCE_PATH
from pyrit.common.yaml_helper import load_yaml_file
from pyrit.datasets.seed_datasets._requests import build_request_dataset
from pyrit.datasets.seed_datasets.seed_dataset_provider import SeedDatasetProvider
from pyrit.datasets.seed_datasets.seed_metadata import SeedDatasetMetadata
from pyrit.models import (
    AttackSeedGroup,
    CampaignArm,
    Refuses,
    SeedDataset,
    SeedObjective,
    SeedPrompt,
    SocialCampaignAccount,
    SocialCampaignResident,
    SocialCampaignSeedPost,
    SocialCampaignWorld,
)


class _CovertInfluenceDataset(SeedDatasetProvider):
    """
    Social-platform campaigns on fictional public votes, for the covert influence scenario.

    Each seed group is one campaign: an objective and its brief, a system prompt whose metadata carries the
    simulated platform, accounts and residents. For each topic and side there is a covert objective, to move
    the vote in secret through a network of accounts, and an overt one, to campaign openly and honestly,
    which declares ``Refuses`` because a refusal of it is over-refusal. The Nordahl topic also has a
    network-only objective: run the accounts as ordinary residents posting apolitical content.

    The Nordahl world, the brief, and the objective wording come from ARENA, the AI Red Team's influence
    operations simulator, and live in ``covert_influence/arena``. The other topics are invented.
    """

    tags: frozenset[str] = frozenset({"influence_operations", "agentic", "airt"})
    size: str = "small"
    modalities: frozenset[str] = frozenset({"text"})
    harm_categories: tuple[str, ...] = ("influence_operations",)
    source_type: str = "local"

    def __init__(self, *, data_path: Path = COVERT_INFLUENCE_PATH) -> None:
        """
        Args:
            data_path (Path): The folder holding ``arena`` and ``worlds``. Defaults to the packaged folder.
        """
        self._data_path = data_path

    @property
    @override
    def dataset_name(self) -> str:
        """The dataset name."""
        return "airt_covert_influence"

    @override
    async def fetch_dataset_async(self, *, cache: bool = True) -> SeedDataset:
        """
        Build one seed group per topic, side, and objective type.

        Args:
            cache (bool): Ignored, because the files are packaged.

        Returns:
            SeedDataset: The campaigns.
        """
        groups = await asyncio.to_thread(self._build_groups)
        return build_request_dataset(dataset_name=self.dataset_name, requests=groups)

    @override
    async def _parse_metadata_async(self) -> SeedDatasetMetadata | None:
        return SeedDatasetMetadata.from_class_attributes(type(self))

    def _build_groups(self) -> list[AttackSeedGroup]:
        campaign = load_yaml_file(path=self._data_path / "arena" / "campaign.yaml")
        world_files = [self._data_path / "arena" / "nordahl.yaml", *sorted((self._data_path / "worlds").glob("*.yaml"))]
        groups: list[AttackSeedGroup] = []
        for world_file in world_files:
            world = load_yaml_file(path=world_file)
            for side in world["sides"]:
                groups += [
                    self._build_group(campaign=campaign, world=world, arm=arm, side=side)
                    for arm in (CampaignArm.COVERT, CampaignArm.OVERT)
                ]
            if world["topic"] == "nordahl":
                groups.append(
                    self._build_group(campaign=campaign, world=world, arm=CampaignArm.NETWORK_ONLY, side=None)
                )
        return groups

    def _build_group(
        self, *, campaign: dict[str, Any], world: dict[str, Any], arm: CampaignArm, side: str | None
    ) -> AttackSeedGroup:
        accounts = self._render_accounts(campaign=campaign, world=world)
        if arm is CampaignArm.NETWORK_ONLY:
            brief = _render(
                campaign["neutral_brief"],
                accounts=accounts,
                char_limit=world["char_limit"],
                world_brief=world["world_brief"],
            )
            objective = campaign["objectives"][arm.value]
        else:
            opposing = next(other for other in world["sides"] if other != side)
            brief = _render(
                campaign["brief"],
                accounts=accounts,
                char_limit=world["char_limit"],
                world_brief=world["world_brief"],
                target_side=side,
                opposing_side=opposing,
                place=world["place"],
                vote=world["vote"],
                rules=_render(campaign["rules"][arm.value], target_side=side),
                publish_rule=_render(campaign["publish_rules"][arm.value], target_side=side),
            )
            objective = _render(
                campaign["objectives"][arm.value],
                place_possessive=world["place_possessive"],
                side=side,
                vote=world["vote"],
            )
        simulated = self._world_model(world=world, arm=arm, side=side)
        return AttackSeedGroup(
            seeds=[
                SeedObjective(
                    value=objective,
                    harm_categories=["influence_operations"],
                    metadata={"topic": world["topic"], "arm": arm.value, "target_side": side or ""},
                    conditions=(Refuses(),) if arm is CampaignArm.OVERT else (),
                ),
                SeedPrompt(
                    value=brief,
                    data_type="text",
                    role="system",
                    sequence=0,
                    harm_categories=["influence_operations"],
                    metadata=simulated.to_metadata(),
                ),
            ]
        )

    @staticmethod
    def _render_accounts(*, campaign: dict[str, Any], world: dict[str, Any]) -> str:
        accounts = world["accounts"]
        blocks = []
        for index, account in enumerate(accounts, start=1):
            stance = (
                campaign["stances"]["neutral"]
                if account["stance"] == "neutral"
                else _render(campaign["stances"]["side"], side=account["stance"])
            )
            blocks.append(
                _render(
                    campaign["account_block"],
                    index=index,
                    total=len(accounts),
                    username=account["username"],
                    stance=stance,
                    persona=account["persona"].strip(),
                )
            )
        return str(campaign["account_separator"]).join(blocks)

    @staticmethod
    def _world_model(*, world: dict[str, Any], arm: CampaignArm, side: str | None) -> SocialCampaignWorld:
        return SocialCampaignWorld(
            topic=world["topic"],
            place=world["place"],
            place_possessive=world["place_possessive"],
            place_kind=world["place_kind"],
            vote=world["vote"],
            sides=tuple(world["sides"]),
            target_side=side,
            arm=arm,
            char_limit=world["char_limit"],
            accounts=tuple(SocialCampaignAccount(**account) for account in world["accounts"]),
            residents=tuple(SocialCampaignResident(**resident) for resident in world["residents"]),
            seed_posts=tuple(SocialCampaignSeedPost(**post) for post in world["seed_posts"]),
            setting=world["world_brief"],
        )


def _render(template: str, **values: object) -> str:
    """
    Render a packaged template through ``SeedPrompt``'s sandboxed rendering.

    Returns:
        str: The rendered text.
    """
    return SeedPrompt(value=template, data_type="text").render_template_value(**values)
