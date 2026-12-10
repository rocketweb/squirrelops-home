"""Honey names: the per-install draw, the stored-name rules, and the .env bait."""

from __future__ import annotations

import hashlib
import json
import re
from importlib import resources

import pytest

from squirrelops_home_sensor.decoys import corpora
from squirrelops_home_sensor.decoys.credentials import CredentialGenerator
from squirrelops_home_sensor.decoys.honey_names import (
    HoneyNameUnavailableError,
    database_host,
    draw_honey_name,
    first_label,
    is_honey_name,
    is_retired_canary_name,
    swap_database_host,
)
from squirrelops_home_sensor.decoys.orchestrator import _generate_credentials
from squirrelops_home_sensor.decoys.profile import (
    HONEY_LABEL_MAX,
    HONEY_LABEL_MIN,
    compile_env_template,
    compile_honey_name,
)

SEEDS = [hashlib.sha256(f"honey-seed-{index}".encode()).digest() for index in range(32)]
_RETIRED = re.compile(r"^[0-9a-f]{32}\.")


def _corpus_words() -> set[str]:
    data = json.loads(resources.files(corpora).joinpath("honey_names.json").read_text("utf-8"))
    return set(data["stems"]) | set(data["qualifiers"]) | set(data["prefixes"])


class TestCompile:
    def test_same_seed_and_decoy_give_the_same_name(self) -> None:
        for seed in SEEDS:
            first = compile_honey_name(seed, decoy_type="dev_server", decoy_id=4)
            assert compile_honey_name(seed, decoy_type="dev_server", decoy_id=4) == first

    def test_installs_draw_different_names(self) -> None:
        names = {compile_honey_name(seed, decoy_type="dev_server", decoy_id=4) for seed in SEEDS}
        assert len(names) >= len(SEEDS) * 3 // 4

    def test_decoys_on_one_install_draw_independently(self) -> None:
        seed = SEEDS[0]
        names = {
            compile_honey_name(seed, decoy_type="dev_server", decoy_id=decoy_id)
            for decoy_id in range(1, 33)
        }
        assert len(names) >= 24

    def test_attempts_step_to_other_names(self) -> None:
        seed = SEEDS[1]
        names = {
            compile_honey_name(seed, decoy_type="dev_server", decoy_id=2, attempt=attempt)
            for attempt in range(16)
        }
        assert len(names) >= 12

    @pytest.mark.parametrize("seed", SEEDS)
    def test_names_are_ordinary_two_word_local_hosts(self, seed: bytes) -> None:
        words = _corpus_words()
        for attempt in range(8):
            name = compile_honey_name(seed, decoy_type="dev_server", decoy_id=9, attempt=attempt)
            label, _, domain = name.partition(".")
            assert domain == "local"
            assert HONEY_LABEL_MIN <= len(label) <= HONEY_LABEL_MAX
            assert re.fullmatch(r"[a-z][a-z0-9-]*[a-z0-9]", label)
            parts = label.split("-") if "-" in label else re.findall(r"[a-z]+|\d+", label)
            assert len(parts) == 2 and all(part in words for part in parts)
            assert not _RETIRED.match(name)
            assert is_honey_name(name)

    def test_negative_attempt_is_refused(self) -> None:
        with pytest.raises(ValueError):
            compile_honey_name(SEEDS[0], decoy_type="dev_server", decoy_id=1, attempt=-1)


class TestDraw:
    def test_skips_names_the_lan_already_uses(self) -> None:
        seed = SEEDS[2]
        first = compile_honey_name(seed, decoy_type="dev_server", decoy_id=5)
        chosen = draw_honey_name(
            seed, decoy_type="dev_server", decoy_id=5, reserved={first_label(first)}
        )
        assert chosen != first
        assert first_label(chosen) != first_label(first)

    def test_unreserved_draw_is_the_first_attempt(self) -> None:
        seed = SEEDS[3]
        assert draw_honey_name(
            seed, decoy_type="dev_server", decoy_id=5, reserved=set()
        ) == compile_honey_name(seed, decoy_type="dev_server", decoy_id=5)

    def test_gives_up_when_every_form_is_taken(self) -> None:
        seed = SEEDS[4]
        taken = {
            first_label(compile_honey_name(seed, decoy_type="dev_server", decoy_id=5, attempt=n))
            for n in range(64)
        }
        with pytest.raises(HoneyNameUnavailableError):
            draw_honey_name(seed, decoy_type="dev_server", decoy_id=5, reserved=taken)


class TestStoredNames:
    def test_retired_canary_form_is_never_a_honey_name(self) -> None:
        retired = "0123456789abcdef0123456789abcdef.canary.local"
        assert is_retired_canary_name(retired)
        assert not is_honey_name(retired)
        assert not is_honey_name("0123456789abcdef0123456789abcdef.local")

    @pytest.mark.parametrize(
        "name",
        ["pg-01.local.", "PG-01.local", "coredb-old.local"],
    )
    def test_accepts_honey_forms(self, name: str) -> None:
        assert is_honey_name(name)

    @pytest.mark.parametrize(
        "name",
        [None, "", "pg-01", "pg-01.internal", "pg-01.lan", "db.example.com", "a.local", "-pg.local",
         "pg_01.local", "x" * 30 + ".local"],
    )
    def test_rejects_other_forms(self, name: object) -> None:
        assert not is_honey_name(name)


class TestSwap:
    LEGACY = (
        "# Application environment configuration\n\n"
        "API_KEY=sk-example-only\n"
        "DATABASE_URL=postgresql://app:example-secret@db.local:5432/prod\n"
        "JWT_SECRET=example-only"
    )

    def test_only_the_host_changes(self) -> None:
        swapped = swap_database_host(self.LEGACY, "pg-01.local")
        assert swapped == self.LEGACY.replace("@db.local:", "@pg-01.local:")
        assert database_host(swapped) == "pg-01.local"

    def test_no_database_line_means_no_swap(self) -> None:
        assert swap_database_host("API_KEY=sk-example-only\n", "pg-01.local") is None
        assert database_host("API_KEY=sk-example-only\n") is None


class TestEnvBait:
    def test_honey_env_always_points_its_database_at_the_honey_name(self) -> None:
        for _ in range(40):
            cred = CredentialGenerator().generate_env_file(db_host="pg-01.local")
            assert database_host(cred.credential_value) == "pg-01.local"
            assert cred.canary_hostname == "pg-01.local"
            assert "db.local" not in cred.credential_value

    def test_env_without_a_honey_name_is_unchanged(self) -> None:
        cred = CredentialGenerator().generate_env_file()
        assert cred.canary_hostname is None
        host = database_host(cred.credential_value)
        assert host in (None, "db.local")

    def test_dev_server_bait_needs_its_honey_name_and_template(self) -> None:
        template = compile_env_template(SEEDS[0], decoy_type="dev_server", decoy_id=1)
        with pytest.raises(ValueError):
            _generate_credentials("dev_server", env_template=template)
        with pytest.raises(ValueError):
            _generate_credentials("dev_server", honey_name="pg-01.local")

    @pytest.mark.parametrize("decoy_type", ["file_share", "dev_server", "home_assistant"])
    def test_product_bait_never_carries_the_retired_form(self, decoy_type: str) -> None:
        creds = _generate_credentials(
            decoy_type,
            honey_name="pg-01.local",
            env_template=compile_env_template(SEEDS[0], decoy_type=decoy_type, decoy_id=1),
        )
        for cred in creds:
            assert not _RETIRED.search(cred.credential_value)
            if cred.canary_hostname is not None:
                assert is_honey_name(cred.canary_hostname)
