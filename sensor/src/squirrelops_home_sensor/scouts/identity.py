"""Stable, host-scoped replacements for identifiers in textual representations."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from uuid import UUID

from squirrelops_home_sensor.decoys.profile import derive_key

_UDN = re.compile(
    r"(?i)(\buuid:|\b(?:uuid|udn)[\"']?\s*[:=>]\s*[\"']?)([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\b"
)
_SERIAL = re.compile(
    r"(?i)(\bserial(?:number|_number)?[\"']?\s*[:=>]\s*[\"']?)([a-z0-9]{6,32})(?=[\"'<\s,}]|$)"
)
_MAC = re.compile(r"(?i)(?<![a-z0-9])(?:[0-9a-f]{2}[:-]?){5}[0-9a-f]{2}(?![a-z0-9])")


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
            result = str(UUID(bytes=bytes(raw)))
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
        known = self.source_mac.replace(":", "").replace("-", "").lower()
        replacement = known[:6] + derive_key(self.key, "mac", known, length=3).hex()

        def mac(match: re.Match[str]) -> str:
            original = match[0]
            if original.replace("-", "").replace(":", "").lower() != known:
                return original
            sep = original[2] if len(original) == 17 else ""
            value = sep.join(replacement[i : i + 2] for i in range(0, 12, 2))
            return value.upper() if original.isupper() else value

        return _MAC.sub(mac, text)
