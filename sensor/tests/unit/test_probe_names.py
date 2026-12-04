"""Properties of the name-probe's names.

The names are the deception: they must look like ordinary stray lookups from
this LAN, never collide with any name that exists, never repeat, and never be
learnable from the public source.
"""

from __future__ import annotations

import ast
import hashlib
import re
import statistics
from collections import Counter
from pathlib import Path

import pytest

from squirrelops_home_sensor.decoys.profile import _corpus, compile_name_probe_profile
from squirrelops_home_sensor.security import name_probe, name_wire, probe_names
from squirrelops_home_sensor.security.probe_names import (
    DEFAULT_MAX_LENGTH,
    NETBIOS_MAX_LENGTH,
    LanVocabulary,
    ProbeNameGenerator,
    canonical,
    is_plausible,
)

SEEDS = [hashlib.sha256(f"name-probe-seed-{index}".encode()).digest() for index in range(12)]
LAN = [
    "test-host-a", "test-host-b", "office-printer", "living-tv", "nas-1", "studio-mini",
    "media-pi", "kitchen-tablet", "garage-cam", "den-desktop",
]
DECOYS = ["files-backup", "dev-server", "homeassistant"]
HONEY = ["dbhost-old", "backup-nas"]
SAMPLE = 3000


def _draw_many(seed: bytes, count: int, *, reserved: set[str], max_length: int) -> list[str]:
    generator = ProbeNameGenerator(compile_name_probe_profile(seed))
    vocabulary = LanVocabulary.from_names(LAN)
    used: set[str] = set()
    names = []
    for _ in range(count):
        name = generator.draw(
            vocabulary,
            reserved=reserved,
            max_length=max_length,
            is_used=lambda candidate: canonical(candidate) in used,
        )
        used.add(canonical(name))
        names.append(name)
    return names


def _reserved() -> set[str]:
    return {canonical(name) for name in LAN + DECOYS + HONEY}


def test_never_emits_an_inventory_decoy_or_honey_name_and_never_repeats() -> None:
    reserved = _reserved()
    names = _draw_many(SEEDS[0], SAMPLE, reserved=reserved, max_length=NETBIOS_MAX_LENGTH)
    keys = [canonical(name) for name in names]
    assert not reserved & set(keys)
    assert len(set(keys)) == len(keys)


@pytest.mark.parametrize("max_length", [NETBIOS_MAX_LENGTH, DEFAULT_MAX_LENGTH])
def test_every_name_is_a_plausible_single_label(max_length: int) -> None:
    for name in _draw_many(SEEDS[1], 800, reserved=_reserved(), max_length=max_length):
        assert is_plausible(name, max_length), name
        assert "." not in name
        assert not re.search(r"\d{5,}", name)


def test_length_and_character_distribution_match_the_reference_names() -> None:
    corpus = _corpus("lookup_names")
    reference = LAN + corpus["devices"] + corpus["places"] + corpus["legacy"]
    names = _draw_many(SEEDS[2], SAMPLE, reserved=_reserved(), max_length=NETBIOS_MAX_LENGTH)

    ref_mean = statistics.mean(len(name) for name in LAN)
    mean = statistics.mean(len(name) for name in names)
    # Stray lookups are the length of the names around them, give or take.
    assert abs(mean - ref_mean) < 3.5, (mean, ref_mean)

    def char_profile(values: list[str]) -> dict[str, float]:
        counts = Counter()
        for value in values:
            for char in value:
                counts["digit" if char.isdigit() else "sep" if char in "-_" else "alpha"] += 1
        total = sum(counts.values())
        return {key: counts[key] / total for key in ("alpha", "digit", "sep")}

    generated, expected = char_profile(names), char_profile(reference)
    assert generated["alpha"] > 0.8
    assert generated["digit"] < 0.08
    assert abs(generated["sep"] - expected["sep"]) < 0.08


def test_installs_draw_from_different_distributions() -> None:
    profiles = [compile_name_probe_profile(seed) for seed in SEEDS]
    fingerprints = {
        (p.shape_weights, p.devices, p.places, p.legacy, p.mean_interval_seconds) for p in profiles
    }
    assert len(fingerprints) == len(SEEDS)
    # And one install's profile is stable across restarts.
    assert compile_name_probe_profile(SEEDS[0]) == compile_name_probe_profile(SEEDS[0])


def test_follow_up_rate_is_per_install_and_bounded() -> None:
    rates = {compile_name_probe_profile(seed).follow_up_percent for seed in SEEDS}
    assert all(30 <= rate <= 70 for rate in rates)
    assert len(rates) > 1


def test_recurring_names_are_per_install_and_bounded() -> None:
    profiles = [compile_name_probe_profile(seed) for seed in SEEDS]
    for profile in profiles:
        assert 2 <= profile.recurring_slots <= 4
        assert 12 * 3600 <= profile.recurring_mean_gap_seconds <= 48 * 3600
        low, high = profile.recurring_life_seconds
        assert 3 * 86400 <= low < high <= 30 * 86400
    assert len({profile.recurring_mean_gap_seconds for profile in profiles}) > 1


def test_a_draw_reports_the_shape_it_built() -> None:
    generator = ProbeNameGenerator(compile_name_probe_profile(SEEDS[0]))
    lan = LanVocabulary.from_names(["test-host-a", "test-host-b"])
    shapes = {
        generator.draw_with_shape(lan, reserved=set(), max_length=DEFAULT_MAX_LENGTH)[1]
        for _ in range(300)
    }
    assert shapes == set(probe_names.NAME_PROBE_SHAPES)
    # With nothing on the LAN to mistype, nothing is reported as a typo.
    empty = LanVocabulary.from_names([])
    assert probe_names.NAME_SHAPE_TYPO not in {
        generator.draw_with_shape(empty, reserved=set(), max_length=DEFAULT_MAX_LENGTH)[1]
        for _ in range(300)
    }


def test_names_follow_the_lan_separator_style() -> None:
    generator = ProbeNameGenerator(compile_name_probe_profile(SEEDS[3]))
    underscore_lan = LanVocabulary.from_names(["alpha_host", "beta_box", "gamma_nas", "delta_tv"])
    names = [
        generator.draw(underscore_lan, reserved=set(), max_length=DEFAULT_MAX_LENGTH)
        for _ in range(400)
    ]
    with_separator = [name for name in names if "-" in name or "_" in name]
    assert sum("_" in name for name in with_separator) > len(with_separator) / 2


def test_without_lan_names_the_corpus_still_yields_names() -> None:
    generator = ProbeNameGenerator(compile_name_probe_profile(SEEDS[4]))
    empty = LanVocabulary.from_names([])
    assert generator.draw(empty, reserved=set(), max_length=NETBIOS_MAX_LENGTH)


# -- Wire-literal lint ---------------------------------------------------------

_NAME_MODULES = [probe_names, name_probe, name_wire]
_VERSION_SHAPED = re.compile(r"(?<![\d.])\d+\.\d+\.\d+(?![\d.])")
_SERVER_SHAPED = re.compile(r"(?i)\b(nginx|apache|express|home assistant)\s*/?\s*\d")


def _literals(module) -> list[str]:
    tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
    return [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]


@pytest.mark.parametrize("module", _NAME_MODULES, ids=lambda m: m.__name__.rsplit(".", 1)[-1])
def test_name_modules_carry_no_version_or_server_literals(module) -> None:
    offenders = [
        text[:60]
        for text in _literals(module)
        if _VERSION_SHAPED.search(text) or _SERVER_SHAPED.search(text)
    ]
    assert offenders == []


def test_no_word_in_a_probe_name_comes_from_a_source_literal() -> None:
    """Every word of every name comes from the LAN or the corpus, never the code.

    A word that is a literal in the public source would be a constant an
    attacker could recognise on the wire.
    """
    literal_words = set()
    for module in _NAME_MODULES:
        for text in _literals(module):
            literal_words |= {word.casefold() for word in re.findall(r"[A-Za-z]{3,}", text)}
    corpus = _corpus("lookup_names")
    allowed = {
        word.casefold()
        for word in LAN + [w for values in corpus.values() for w in values]
        for word in re.split(r"[-_\d]+", word)
        if word
    }
    names = []
    for seed in SEEDS[:4]:
        names += _draw_many(seed, 500, reserved=_reserved(), max_length=DEFAULT_MAX_LENGTH)
    from_source = Counter()
    for name in names:
        for word in re.split(r"[-_\d]+", name.casefold()):
            if (
                len(word) >= 3
                and word in literal_words
                and word not in allowed
                # A typing slip on a LAN or corpus word is still that word.
                and not any(_one_edit(word, known) for known in allowed)
            ):
                from_source[word] += 1
    assert not from_source, f"probe names contain words that are source literals: {from_source}"


def _one_edit(a: str, b: str) -> bool:
    """True when ``a`` is one transposition, deletion, insertion, or substitution from ``b``."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diffs = [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]
        if len(diffs) == 1:
            return True
        return (
            len(diffs) == 2
            and diffs[1] == diffs[0] + 1
            and a[diffs[0]] == b[diffs[1]]
            and a[diffs[1]] == b[diffs[0]]
        )
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    return any(long_[:i] + long_[i + 1 :] == short for i in range(len(long_)))
