"""Remove device identifiers from outbound alert text (#113).

Each outbound method has an Include Device Identifiers setting (push has
none and is always off). The structured fields it governs, ``source.mac``
and ``source.device_id`` in the response event and the MAC and device id
fields in Slack, were already left out when it was off. Free text was not:
device alert summaries named the MAC, Router Guard titles and summaries name
claiming MACs and addresses, and an ARP conflict summary lists addresses.

The dispatcher applies these rules to every title and summary it renders for
a method with identifiers off, whatever produced the alert:

* ``hide_macs`` for the title: a MAC never reaches the method.
* ``hide_addresses`` for the summary: neither a MAC nor an IP address does.

Titles keep IP addresses: the source IP is a documented field of every
channel that has one, and a title names it by design.

The patterns are strict. A MAC is six one- or two-digit hex groups joined by
``:`` or ``-`` (the macOS ARP table drops leading zeros), or three
four-digit groups joined by ``.``. An IP candidate is replaced only if
``ipaddress`` parses it, so a time of day or a version string stays.
"""

from __future__ import annotations

import ipaddress
import re

HIDDEN = "[hidden]"

_MAC = re.compile(
    r"(?<![0-9A-Fa-f:-])"
    r"(?:(?:[0-9A-Fa-f]{1,2}[:-]){5}[0-9A-Fa-f]{1,2}"
    r"|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4})"
    # A full stop may end the sentence; one followed by hex continues a token.
    r"(?![0-9A-Fa-f:-]|\.[0-9A-Fa-f])"
)
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
# Hex groups with at least two colons, an optional embedded IPv4 tail, and an
# optional zone. Validated before anything is replaced.
_IPV6 = re.compile(
    r"(?<![0-9A-Za-z:.])"
    r"(?=[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:)"
    r"[0-9A-Fa-f:.]*[0-9A-Fa-f][0-9A-Fa-f:.]*"
    r"(?:%[0-9A-Za-z_.-]+)?"
    r"(?![0-9A-Za-z:])"
)


def _if_address(match: re.Match[str]) -> str:
    text = match.group(0)
    # A full stop that ends the sentence is not part of the address.
    candidate = text.rstrip(".")
    try:
        ipaddress.ip_address(candidate.split("%", 1)[0])
    except ValueError:
        return text
    return HIDDEN + text[len(candidate):]


def hide_macs(text: str) -> str:
    """``text`` with every MAC address replaced by ``[hidden]``."""
    return _MAC.sub(HIDDEN, text)


def hide_addresses(text: str) -> str:
    """``text`` with every MAC, IPv4, and IPv6 address replaced by ``[hidden]``."""
    text = hide_macs(text)
    text = _IPV6.sub(_if_address, text)
    return _IPV4.sub(_if_address, text)
