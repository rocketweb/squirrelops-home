"""The dev server .env's drawn template values, and upgrading legacy files to them."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from importlib import resources

import pytest

from squirrelops_home_sensor.decoys import corpora
from squirrelops_home_sensor.decoys.credentials import (
    LEGACY_ENV_TEMPLATE,
    apply_env_template,
    has_legacy_env_template,
)
from squirrelops_home_sensor.decoys.profile import EnvTemplate, compile_env_template

SEEDS = [hashlib.sha256(f"env-template-seed-{index}".encode()).digest() for index in range(64)]
_SENTRY = re.compile(
    r"^(?:sentry\.io/(?P<legacy>\d{7})"
    r"|o(?P<org>\d{6,7})\.ingest\.sentry\.io/(?P<project>\d{7})"
    r"|o(?P<org16>\d{16})\.ingest\.us\.sentry\.io/(?P<project16>\d{16}))$"
)
LEGACY = (
    "# Application environment configuration\n\n"
    "API_KEY=sk-example-only\n"
    "DATABASE_URL=postgresql://app:example-only@pg-01.local:5432/prod\n"
    "REDIS_URL=redis://localhost:6379/0\n"
    "SENTRY_DSN=https://0123456789abcdef0123456789abcdef@sentry.io/123456\n"  # secretscan:allow
    "JWT_SECRET=example-only"
)


def _corpus() -> dict:
    return json.loads(resources.files(corpora).joinpath("env_template.json").read_text("utf-8"))


def _template(seed: bytes, decoy_id: int = 7) -> EnvTemplate:
    return compile_env_template(seed, decoy_type="dev_server", decoy_id=decoy_id)


class TestCompile:
    def test_same_seed_and_decoy_give_the_same_values(self) -> None:
        for seed in SEEDS[:8]:
            assert _template(seed) == _template(seed)

    def test_decoys_on_one_install_draw_independently(self) -> None:
        paths = {_template(SEEDS[0], decoy_id).sentry_path for decoy_id in range(1, 17)}
        assert len(paths) == 16

    def test_every_value_comes_from_the_corpus(self) -> None:
        corpus = _corpus()

        def values(field: str) -> set[str]:
            return {entry["value"] for entry in corpus[field]}

        for seed in SEEDS:
            template = _template(seed)
            assert (template.header or "") in values("header")
            assert template.db_user in values("db_user")
            assert template.db_name in values("db_name")
            assert template.redis_url in values("redis_url")

    def test_no_draw_uses_the_shared_header_or_sentry_project(self) -> None:
        for seed in SEEDS:
            template = _template(seed)
            assert template.header != LEGACY_ENV_TEMPLATE.header
            assert template.sentry_path != LEGACY_ENV_TEMPLATE.sentry_path

    def test_sentry_paths_take_a_real_dsn_shape(self) -> None:
        shapes = set()
        for seed in SEEDS:
            match = _SENTRY.fullmatch(_template(seed).sentry_path)
            assert match, _template(seed).sentry_path
            if match["org16"]:
                assert int(match["project16"]) > int(match["org16"])
                shapes.add("us")
            else:
                shapes.add("legacy" if match["legacy"] else "org")
        assert shapes == {"legacy", "org", "us"}

    def test_draws_cover_most_of_each_list(self) -> None:
        corpus = _corpus()
        for field in ("header", "db_user", "db_name", "redis_url"):
            drawn = {getattr(_template(seed), field) or "" for seed in SEEDS}
            assert len(drawn) >= len(corpus[field]) - 1, field


class TestApply:
    TEMPLATE = EnvTemplate(
        header="# Do not commit this file",
        db_user="postgres",
        db_name="app_production",
        redis_url="redis://127.0.0.1:6379",
        sentry_path="o447951.ingest.sentry.io/5428557",
    )

    def test_replaces_only_the_shared_values(self) -> None:
        assert apply_env_template(LEGACY, self.TEMPLATE) == (
            "# Do not commit this file\n\n"
            "API_KEY=sk-example-only\n"
            "DATABASE_URL=postgresql://postgres:example-only@pg-01.local:5432/app_production\n"
            "REDIS_URL=redis://127.0.0.1:6379\n"
            "SENTRY_DSN=https://0123456789abcdef0123456789abcdef"  # secretscan:allow
            "@o447951.ingest.sentry.io/5428557\n"
            "JWT_SECRET=example-only"
        )

    def test_no_header_drops_the_header_and_its_blank_line(self) -> None:
        template = dataclasses.replace(self.TEMPLATE, header=None)
        upgraded = apply_env_template(LEGACY, template)
        assert upgraded.startswith("API_KEY=sk-example-only\n")

    def test_lines_the_file_lacks_are_not_added(self) -> None:
        legacy = "# Application environment configuration\n\nJWT_SECRET=example-only"
        assert apply_env_template(legacy, self.TEMPLATE) == (
            "# Do not commit this file\n\nJWT_SECRET=example-only"
        )

    @pytest.mark.parametrize("header", [None, "# Server"])
    def test_a_drawn_file_is_never_mistaken_for_legacy(self, header: str | None) -> None:
        template = dataclasses.replace(self.TEMPLATE, header=header)
        upgraded = apply_env_template(LEGACY, template)
        assert not has_legacy_env_template(upgraded)
        assert apply_env_template(upgraded, self.TEMPLATE) == upgraded

    def test_a_file_that_only_mentions_the_header_later_is_not_legacy(self) -> None:
        content = "API_KEY=sk-example-only\n# Application environment configuration"
        assert not has_legacy_env_template(content)
        assert apply_env_template(content, self.TEMPLATE) == content
