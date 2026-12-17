"""Public service metadata from the existing Bonjour browse window."""

from __future__ import annotations

import re
from dataclasses import dataclass

# Only service descriptors. In particular, no account names, arbitrary URLs,
# authentication material, room names or free-form comments.
_FIELDS = frozenset(
    {
        "txtvers",
        "qtotal",
        "rp",
        "ty",
        "product",
        "pdl",
        "color",
        "duplex",
        "pwg-raster-document-type-supported",
        "model",
        "version",
        "vers",
        "protovers",
        "srcvers",
        "flags",
        "features",
        "sf",
        "ff",
        "am",
        "cn",
        "et",
        "md",
        "ch",
        "sr",
        "ss",
        "tp",
        "vn",
        "vs",
        "uuid",
        "deviceid",
        "path",
    }
)


@dataclass(frozen=True)
class ServiceRecord:
    kind: str
    port: int
    properties: tuple[tuple[str, str], ...]

    @classmethod
    def parse(cls, kind, port, properties) -> ServiceRecord | None:
        if not isinstance(kind, str) or not re.fullmatch(
            r"_[a-z0-9-]{1,32}\._tcp(?:\.local\.)?", kind
        ):
            return None
        if type(port) is not int or not 1 <= port <= 65535 or not isinstance(properties, dict):
            return None
        props = {}
        size = 0
        for k, v in properties.items():
            if isinstance(k, bytes):
                k = k.decode("ascii", "replace")
            if isinstance(v, bytes):
                v = v.decode("utf-8", "replace")
            if not isinstance(k, str) or k.lower() not in _FIELDS or not isinstance(v, str):
                continue
            if k.lower() in ("rp", "path") and not re.fullmatch(r"[/\w.-]{1,128}", v):
                continue
            length = len(k) + 1 + len(v.encode("utf-8"))
            if length > 255 or not v.isprintable() or size + length > 1024 or len(props) >= 24:
                continue
            props[k] = v
            size += length
        return cls(kind.removesuffix(".local."), port, tuple(sorted(props.items())))

    def as_dict(self):
        return {"kind": self.kind, "port": self.port, "properties": dict(self.properties)}

    @classmethod
    def unpack(cls, rows) -> tuple[ServiceRecord, ...]:
        if not isinstance(rows, list):
            return ()
        return tuple(
            record
            for row in rows[:12]
            if isinstance(row, dict)
            and (record := cls.parse(row.get("kind"), row.get("port"), row.get("properties")))
        )

    def publish(self, identity) -> dict[str, str]:
        out = {}
        for key, original in self.properties:
            value = original
            if key.lower() == "uuid":
                value = identity.rewrite("uuid:" + value)[5:]
            else:
                value = identity.rewrite(value)
            if key.lower() in ("deviceid", "uuid") and value == original:
                continue
            out[key] = value
        return out
