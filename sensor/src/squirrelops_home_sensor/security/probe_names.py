"""Draw names for the name-probe.

A name must read like a lookup this host would make by mistake: a hostname
from this LAN with a typing slip, a stale device or share name built from
words this LAN already uses, an appliance that was retired years ago. The
install's profile fixes the mix of shapes and the vocabulary; each draw is
made with the CSPRNG. Names never come from a literal in this module.

Constraints that hold for every draw:

- a single label of ordinary length, letters first, no long digit runs;
- not a name anything on this LAN, a decoy, or a planted bait file uses;
- never a name an earlier probe used (the caller supplies that check). The
  caller asks a few earlier names again on its own schedule; a draw is always
  a new name.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from squirrelops_home_sensor.decoys.profile import (
    NAME_PROBE_SHAPES,
    NameProbeProfile,
    derive_key,
)

NAME_SHAPE_TYPO, NAME_SHAPE_STALE, NAME_SHAPE_LEGACY = NAME_PROBE_SHAPES

_LABEL = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*[A-Za-z0-9]$")
_TOKEN_SPLIT = re.compile(r"[-_.\s]+|(?<=[A-Za-z])(?=\d)|(?<=\d)(?=[A-Za-z])")
_DIGIT_RUN = re.compile(r"\d{5,}")
_CONSONANT_RUN = re.compile(r"[bcdfghjklmnpqrstvwxz]{6,}", re.IGNORECASE)
_REPEATED_SEPARATOR = re.compile(r"[-_]{2,}")

MIN_LENGTH = 3
# NetBIOS names are at most fifteen characters; a host that sends NetBIOS
# lookups is held to that for every protocol so one name fits all of them.
NETBIOS_MAX_LENGTH = 15
DEFAULT_MAX_LENGTH = 24
_MAX_ATTEMPTS = 400

# Adjacent keys on a US keyboard, for substitution slips.
_KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm")


class NoNameAvailableError(RuntimeError):
    """No acceptable name could be drawn; the round is skipped."""


@dataclass(frozen=True)
class LanVocabulary:
    """What this LAN's own names look like."""

    labels: tuple[str, ...]
    tokens: tuple[str, ...]
    separator: str | None
    capitalised: bool

    @classmethod
    def from_names(cls, names: Iterable[str]) -> LanVocabulary:
        labels: list[str] = []
        tokens: list[str] = []
        separators = {"-": 0, "_": 0, "": 0}
        capitalised = 0
        for raw in names:
            label = host_label(raw)
            if label is None:
                continue
            labels.append(label)
            if "-" in label:
                separators["-"] += 1
            elif "_" in label:
                separators["_"] += 1
            else:
                separators[""] += 1
            if label[0].isupper():
                capitalised += 1
            for token in _TOKEN_SPLIT.split(label):
                if token.isalpha() and 2 <= len(token) <= 10:
                    tokens.append(token)
        separator = None
        if labels:
            separator = max(separators, key=lambda key: separators[key])
        return cls(
            labels=tuple(dict.fromkeys(labels)),
            tokens=tuple(dict.fromkeys(tokens)),
            separator=separator,
            capitalised=bool(labels) and capitalised * 2 > len(labels),
        )


def host_label(raw: object) -> str | None:
    """The first label of a host name, if it is a plausible host label."""
    if not isinstance(raw, str):
        return None
    label = raw.strip().rstrip(".").split(".", 1)[0]
    if not 2 <= len(label) <= 63 or not _LABEL.fullmatch(label):
        return None
    return label


def canonical(name: str) -> str:
    """The form two names are compared in: case-folded first label."""
    return name.strip().rstrip(".").split(".", 1)[0].casefold()


def history_key(seed: bytes) -> bytes:
    """The key ``name_probe_history`` digests probed names under."""
    return derive_key(seed, "name_probe", "history")


def history_digest(key: bytes, name: str) -> str:
    """The keyed digest ``name_probe_history`` stores for a probed name, never the name."""
    return hmac.new(key, canonical(name).encode("utf-8"), hashlib.sha256).hexdigest()


def is_plausible(name: str, max_length: int) -> bool:
    if not MIN_LENGTH <= len(name) <= max_length:
        return False
    if not _LABEL.fullmatch(name):
        return False
    if _DIGIT_RUN.search(name) or _REPEATED_SEPARATOR.search(name):
        return False
    letters = [char for char in name if char.isalpha()]
    if len(letters) < 3:
        return False
    return not _CONSONANT_RUN.search(name)


class ProbeNameGenerator:
    """Draw one fresh, plausible, non-colliding name per call."""

    def __init__(
        self,
        profile: NameProbeProfile,
        *,
        rng: secrets.SystemRandom | None = None,
    ) -> None:
        self._profile = profile
        self._rng = rng or secrets.SystemRandom()

    def draw(
        self,
        vocabulary: LanVocabulary,
        *,
        reserved: set[str],
        max_length: int,
        is_used: Callable[[str], bool] = lambda _name: False,
    ) -> str:
        """Return a name not in ``reserved`` (compared canonically) and not used."""
        return self.draw_with_shape(
            vocabulary, reserved=reserved, max_length=max_length, is_used=is_used
        )[0]

    def draw_with_shape(
        self,
        vocabulary: LanVocabulary,
        *,
        reserved: set[str],
        max_length: int,
        is_used: Callable[[str], bool] = lambda _name: False,
    ) -> tuple[str, str]:
        """As :meth:`draw`, with the shape the name was built from."""
        shapes = [shape for shape, _weight in self._profile.shape_weights]
        weights = [weight for _shape, weight in self._profile.shape_weights]
        for _ in range(_MAX_ATTEMPTS):
            shape = self._rng.choices(shapes, weights=weights, k=1)[0]
            candidate = self._build(shape, vocabulary)
            if candidate is None or not is_plausible(candidate, max_length):
                continue
            key = canonical(candidate)
            if key in reserved or is_used(candidate):
                continue
            if shape == NAME_SHAPE_TYPO and not vocabulary.labels:
                # With no LAN labels to mistype, the typo shape builds a stale name.
                shape = NAME_SHAPE_STALE
            return candidate, shape
        raise NoNameAvailableError("no acceptable probe name in this round")

    # -- Shapes --------------------------------------------------------------

    def _build(self, shape: str, vocabulary: LanVocabulary) -> str | None:
        if shape == NAME_SHAPE_TYPO:
            return self._typo(vocabulary)
        if shape == NAME_SHAPE_STALE:
            return self._stale(vocabulary)
        return self._legacy(vocabulary)

    def _separator(self, vocabulary: LanVocabulary) -> str:
        if vocabulary.separator is not None and self._rng.randrange(100) < 80:
            return vocabulary.separator
        return self._profile.separator

    def _styled(self, word: str, vocabulary: LanVocabulary) -> str:
        if vocabulary.capitalised and word.islower():
            return word[:1].upper() + word[1:]
        return word

    def _suffix(self) -> str:
        if self._rng.randrange(100) >= self._profile.suffix_percent:
            return ""
        if self._rng.randrange(2):
            return str(1 + self._rng.randrange(9))
        return self._rng.choice(self._profile.qualifiers)

    def _typo(self, vocabulary: LanVocabulary) -> str | None:
        if not vocabulary.labels:
            return self._stale(vocabulary)
        label = self._rng.choice(vocabulary.labels)
        letters = [index for index, char in enumerate(label) if char.isalpha()]
        if len(letters) < 4:
            return None
        chars = list(label)
        slip = self._rng.randrange(4)
        position = self._rng.choice(letters[1:])
        if slip == 0 and position + 1 < len(chars) and chars[position + 1].isalpha():
            chars[position], chars[position + 1] = chars[position + 1], chars[position]
        elif slip == 1:
            del chars[position]
        elif slip == 2:
            chars.insert(position, chars[position])
        else:
            neighbour = _keyboard_neighbour(chars[position], self._rng)
            if neighbour is None:
                return None
            chars[position] = neighbour
        result = "".join(chars)
        return None if result == label else result

    def _stale(self, vocabulary: LanVocabulary) -> str | None:
        separator = self._separator(vocabulary)
        pool_first = list(self._profile.places)
        if vocabulary.tokens:
            # Words this LAN already uses read most like its own stale names.
            pool_first += list(vocabulary.tokens) * 2
        first = self._styled(self._rng.choice(pool_first), vocabulary)
        second = self._styled(self._rng.choice(self._profile.devices), vocabulary)
        if canonical(first) == canonical(second):
            return None
        parts = [first, second] if self._rng.randrange(4) else [second, first]
        suffix = self._suffix()
        name = separator.join(parts)
        if suffix:
            name = name + (suffix if suffix.isdigit() and self._rng.randrange(2) else separator + suffix)
        return name

    def _legacy(self, vocabulary: LanVocabulary) -> str | None:
        separator = self._separator(vocabulary)
        stem = self._styled(self._rng.choice(self._profile.legacy), vocabulary)
        roll = self._rng.randrange(3)
        if roll == 0:
            return stem + str(self._rng.randrange(1, 100))
        if roll == 1:
            place = self._styled(self._rng.choice(self._profile.places), vocabulary)
            return separator.join((place, stem))
        suffix = self._suffix() or self._rng.choice(self._profile.qualifiers)
        return stem + separator + suffix



def _keyboard_neighbour(char: str, rng: secrets.SystemRandom) -> str | None:
    lower = char.lower()
    for row in _KEYBOARD_ROWS:
        index = row.find(lower)
        if index < 0:
            continue
        options = [row[i] for i in (index - 1, index + 1) if 0 <= i < len(row)]
        pick = rng.choice(options)
        return pick.upper() if char.isupper() else pick
    return None
