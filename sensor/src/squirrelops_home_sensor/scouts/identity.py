"""Stable, host-scoped replacements for identifiers in textual representations."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from uuid import UUID

from squirrelops_home_sensor.decoys.profile import derive_key

_UDN = re.compile(
    r"(?i)(\buuid:|\b(?:uuid|udn|device[_-]?id)[\"']?\s*[:=>]\s*[\"']?)"
    r"([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{32})\b"
)
_SERIAL = re.compile(
    r"(?i)(\b(?:serial(?:[_-]?(?:number|no))?|s/n)[\"']?\s*[:=>]\s*[\"']?)"
    r"([a-z0-9]{6,32})(?=[\"'<\s,}]|$)"
)
_MAC = re.compile(
    r"(?i)(?<![a-z0-9])(?:[0-9a-f]{12}|(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}|"
    r"(?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2}|(?:[0-9a-f]{1,2}-){5}[0-9a-f]{1,2})(?![a-z0-9])"
)


def _canonical_mac(text: str) -> str:
    if not _MAC.fullmatch(text):
        return ""
    return "".join(part.zfill(2) for part in re.split("[:-]", text.replace(".", ""))).lower()


@dataclass(frozen=True)
class HostIdentity:
    key: bytes = field(repr=False)
    source_mac: str | None = None

    def rewrite(self, text: str) -> str:
        def uuid(match: re.Match[str]) -> str:
            original = match[2]
            value = UUID(original)
            raw = bytearray(derive_key(self.key, "uuid", value.hex, length=16))
            raw[6] = raw[6] & 15 | value.bytes[6] & 240
            raw[8] = raw[8] & 63 | value.bytes[8] & 192
            replacement = UUID(bytes=bytes(raw))
            result = str(replacement) if "-" in original else replacement.hex
            return match[1] + (result.upper() if original.isupper() else result)

        def serial(match: re.Match[str]) -> str:
            original = match[2]
            if not any(c.isdigit() for c in original):
                return match[0]
            raw = derive_key(self.key, "serial", original.lower())

            def char(c: str, b: int) -> str:
                if c.isdigit():
                    return str(b % 10)
                return chr(ord("A" if c.isupper() else "a") + b % 26)

            return match[1] + "".join(char(c, b) for c, b in zip(original, raw, strict=False))

        if sum(1 for _ in _UDN.finditer(text)) + sum(1 for _ in _SERIAL.finditer(text)) > 128:
            raise ValueError("Identifier budget exceeded")
        text = _UDN.sub(uuid, text)
        text = _SERIAL.sub(serial, text)
        if not self.source_mac:
            return text
        known = _canonical_mac(self.source_mac)
        if not known:
            return text
        replacement = known[:6] + derive_key(self.key, "mac", known, length=3).hex()

        def mac(match: re.Match[str]) -> str:
            original = match[0]
            if _canonical_mac(original) != known:
                return original
            if "." in original:
                value = ".".join(replacement[i : i + 4] for i in range(0, 12, 4))
            elif ":" in original or "-" in original:
                sep = ":" if ":" in original else "-"
                parts = [replacement[i : i + 2] for i in range(0, 12, 2)]
                if len(original) < 17:
                    parts = [p.lstrip("0") or "0" for p in parts]
                value = sep.join(parts)
            else:
                value = replacement
            return value.upper() if original.isupper() else value

        return _MAC.sub(mac, text)
