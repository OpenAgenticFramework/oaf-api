# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The robot key in Python is the UI's (``robot_key.py``), and choosing a seed never repeats a
robot of the workspace and never refuses.

``tests/m06/robot_keys.json`` is generated from oaf-ui's ``robot.ts`` (its ``source`` names the
commit): every seed's seven feature values and its key, as the UI computes them.
"""

import itertools
import json
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from oaf_api.m06_agents import robot_backfill, service
from oaf_api.m06_agents.robot_key import (
    KEY_RANGE,
    ROBOT_KEYS,
    SEED_MAX,
    SEED_PATTERN,
    RobotFeatures,
    choose_seed,
    differs,
    features,
    key_of,
    new_seed,
    robot_key,
)
from oaf_api.m06_agents.types import (
    AgentDraftChange,
    AgentRobot,
    CopyAgentRequest,
    CreateAgentRequest,
    LookupAgentRobotsRequest,
)
from tests.transfer.definitions import agent

VECTORS = json.loads((Path(__file__).parent / "m06" / "robot_keys.json").read_text())


def test_the_file_names_the_ui_source_it_came_from() -> None:
    assert VECTORS["source"].startswith("oaf-ui src/ds/avatar/robot.ts")
    assert len(VECTORS["vectors"]) >= 300


@pytest.mark.parametrize("vector", VECTORS["vectors"], ids=lambda v: v["seed"])
def test_every_seed_has_the_ui_features_and_key(vector: dict[str, object]) -> None:
    found = features(str(vector["seed"]))
    assert {k: getattr(found, k) for k in RobotFeatures.__dataclass_fields__} == {
        k: vector[k] for k in RobotFeatures.__dataclass_fields__
    }
    assert robot_key(str(vector["seed"])) == vector["robot_key"]


def test_only_the_vectors_marked_valid_are_seeds_the_api_stores() -> None:
    """The non-ASCII vectors pin the UTF-16 hash and are never stored (``valid_seed: false``)."""
    for vector in VECTORS["vectors"]:
        seed = str(vector["seed"])
        stored = bool(re.fullmatch(SEED_PATTERN, seed)) and len(seed) <= SEED_MAX
        assert stored == vector.get("valid_seed", True), seed
    assert sum(1 for v in VECTORS["vectors"] if v.get("valid_seed", True) is False) >= 5
    # A character outside the BMP is two UTF-16 code units, which is what the hash reads.
    assert any(ord(max(str(v["seed"]))) > 0xFFFF for v in VECTORS["vectors"])


def test_the_vectors_cover_the_robots_drawn_without_corners() -> None:
    folded = [
        v for v in VECTORS["vectors"] if (v["head"], v["antenna"]) in {(0, 2), (2, 2), (4, 2)}
    ]
    assert folded, "no vector has a head and antenna the UI draws without corners"


def test_there_are_20928_robots_and_every_key_is_in_the_column_range() -> None:
    """Every feature combination a 16 or 20 px tile draws: corners fold to none on the square,
    tv and tall heads with two antennas, so 23,040 combinations draw 20,928 robots."""
    keys = {
        key_of(RobotFeatures(hue, head, eyes, 0, antenna, 0, corners))
        for hue, head, eyes, antenna, corners in itertools.product(
            range(8), range(6), range(8), range(5), range(12)
        )
    }
    assert len(keys) == ROBOT_KEYS == 20_928
    assert min(keys) == 0 and max(keys) < KEY_RANGE == 23_040


def test_mouth_and_ears_are_not_in_the_key() -> None:
    base = RobotFeatures(1, 1, 1, 0, 1, 0, 1)
    other = RobotFeatures(1, 1, 1, 3, 1, 1, 1)
    assert key_of(base) == key_of(other)


def test_a_new_seed_has_the_stored_shape() -> None:
    seeds = {new_seed() for _ in range(50)}
    assert len(seeds) == 50
    assert all(re.fullmatch(r"rbt_[0-9a-f]{16}", s) for s in seeds)
    assert all(re.fullmatch(SEED_PATTERN, s) for s in seeds)


def test_another_robot_differs_in_hue_and_head() -> None:
    a = "agt_1"
    for _ in range(50):
        b = new_seed()
        fa, fb = features(a), features(b)
        assert differs(a, b) == (fa.hue != fb.hue and fa.head != fb.head)
    assert not differs(a, a)


# --- choosing ------------------------------------------------------------------------------------


def test_a_free_proposal_is_kept() -> None:
    assert choose_seed("agt_1", set()) == ("agt_1", robot_key("agt_1"))


def test_a_taken_proposal_is_replaced_by_a_free_robot_never_refused() -> None:
    used = {robot_key("agt_1")}
    seed, key = choose_seed("agt_1", used)
    assert seed != "agt_1" and key is not None and key not in used
    assert key == robot_key(seed)


def test_no_proposal_gets_a_free_robot() -> None:
    used = {robot_key(new_seed()) for _ in range(500)}
    for _ in range(20):
        seed, key = choose_seed(None, used)
        assert key is not None and key not in used and key == robot_key(seed)


def test_a_full_workspace_may_repeat_and_still_answers_a_seed() -> None:
    seed, key = choose_seed("agt_1", set(range(KEY_RANGE)))
    assert key is None and re.fullmatch(SEED_PATTERN, seed)


def test_running_out_of_tries_answers_no_key_rather_than_a_taken_one() -> None:
    used = {robot_key("agt_1")}
    seed, key = choose_seed(None, used, make=lambda: "agt_1", tries=10)
    assert (seed, key) == ("agt_1", None)


# --- the API's shapes ----------------------------------------------------------------------------


@pytest.mark.parametrize("model", [AgentDraftChange, CreateAgentRequest, CopyAgentRequest])
def test_a_null_or_malformed_seed_is_refused(model: type) -> None:
    extra = {"name": "A"} if model is CreateAgentRequest else {}
    for bad in (None, "", "with space", "é", "x" * 65):
        with pytest.raises(ValidationError):
            model.model_validate({**extra, "avatar_seed": bad})
    assert model.model_validate({**extra, "avatar_seed": "rbt_" + "0" * 16}).avatar_seed


def test_a_seed_is_a_draft_change_only_when_sent() -> None:
    assert "avatar_seed" not in AgentDraftChange.model_validate({"prompt": "p"}).changes()
    sent = AgentDraftChange.model_validate({"avatar_seed": "agt_1"}).changes()
    assert sent == {"avatar_seed": "agt_1"}


def test_the_seed_is_metadata_so_it_never_moves_the_content_hash() -> None:
    """``unpublished_changes`` compares content hashes: another robot is not an unpublished
    change, and the approval digest and the change classifier never see it."""
    one = agent(avatar_seed="rbt_" + "1" * 16)
    two = agent(avatar_seed="rbt_" + "2" * 16)
    assert "avatar_seed" in service._NOT_DRAFT
    assert "avatar_seed" not in service._draft_json(one)
    assert service._hash_content(service._draft_json(one)) == service._hash_content(
        service._draft_json(two)
    )


def test_the_suggestion_operation_is_an_edit_with_no_target() -> None:
    assert service.OPERATION_ACTIONS["suggestAgentRobots"] == service.EDIT
    assert service.KINDS["suggest_robots"] == frozenset({"session", "api_key"})


def test_the_robot_lookup_is_a_read_with_the_kinds_of_list_agents() -> None:
    assert service.OPERATION_ACTIONS["lookupAgentRobots"] == service.READ
    assert service.KINDS["lookup_robots"] == service.KINDS["list_agents"]


def test_a_robot_lookup_names_one_to_a_hundred_agents_and_answers_only_the_robot() -> None:
    for bad in ([], ["agt_x"] * 101, None):
        with pytest.raises(ValidationError):
            LookupAgentRobotsRequest.model_validate({"ids": bad})
    assert len(LookupAgentRobotsRequest.model_validate({"ids": ["agt_x"] * 100}).ids) == 100
    assert set(AgentRobot.model_json_schema()["properties"]) == {"id", "avatar_seed"}


@pytest.mark.parametrize(
    ("argv", "apply", "fill_keys", "said"),
    [
        ([], False, False, "dry run, nothing written"),
        (["--dry-run"], False, False, "dry run, nothing written"),
        (["--fill-keys"], False, True, "keys filled, no robot changed"),
        (["--apply"], True, False, "(applied)"),
    ],
)
def test_the_command_counts_by_default_and_writes_only_when_asked(
    argv: list[str],
    apply: bool,
    fill_keys: bool,
    said: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    seen: list[tuple[bool, bool]] = []

    async def run(
        settings: object, applying: bool, filling: bool
    ) -> list[robot_backfill.TenantCount]:
        seen.append((applying, filling))
        return []

    monkeypatch.setattr(robot_backfill, "_run", run)
    monkeypatch.setattr("oaf_api.settings.Settings", lambda: object())
    assert robot_backfill.main(argv) == 0
    assert seen == [(apply, fill_keys)]
    assert said in capsys.readouterr().out


@pytest.mark.parametrize(
    "argv",
    [["--dry-run", "--apply"], ["--dry-run", "--fill-keys"], ["--fill-keys", "--apply"]],
)
def test_the_command_refuses_two_modes_at_once(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as refused:
        robot_backfill.main(argv)
    assert refused.value.code == 2


@pytest.mark.parametrize("mode", ["--fill-keys", "--apply"])
def test_a_locked_table_is_a_message_and_a_failing_exit(
    mode: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    async def run(
        settings: object, applying: bool, filling: bool
    ) -> list[robot_backfill.TenantCount]:
        raise robot_backfill.Busy

    monkeypatch.setattr(robot_backfill, "_run", run)
    monkeypatch.setattr("oaf_api.settings.Settings", lambda: object())
    assert robot_backfill.main([mode]) == 1
    assert "nothing was read or written" in capsys.readouterr().err


def test_each_new_robot_is_one_audit_entry_and_a_kept_seed_none() -> None:
    at = datetime(2026, 12, 29, tzinfo=UTC)
    counts = [
        robot_backfill.TenantCount(
            tenant_id="ten_" + "1" * 32,
            changes=[
                robot_backfill.Change("agt_" + "a" * 32, "agt_x", "rbt_y", 7),
                robot_backfill.Change("agt_" + "b" * 32, "agt_x", "agt_x", None),
            ],
        )
    ]
    (entry,) = robot_backfill._entries(counts, at)
    assert (entry.tenant_id, entry.action, entry.target_kind, entry.target_id) == (
        "ten_" + "1" * 32,
        "agents.robot.reassigned",
        "agent",
        "agt_" + "a" * 32,
    )
    assert (entry.actor.kind, entry.actor.id, entry.source) == (
        "system",
        "oaf-agent-robots",
        "system",
    )
    assert (entry.before, entry.after) == ({"avatar_seed": "agt_x"}, {"avatar_seed": "rbt_y"})
