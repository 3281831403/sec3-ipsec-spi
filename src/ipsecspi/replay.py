"""IPsec security parameter index and anti-replay window checks.

Eight functions form the public surface of the module: parse_packet, check_spi,
check_protocol, in_window, check_replay, verify_integrity, update_window and
replay_batch.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

DEFAULT_WINDOW = 64
SUPPORTED_PROTOCOLS = frozenset({"esp", "ah"})


def _sa_list(sas: Any) -> list[dict[str, Any]]:
    """Normalize a security association collection into a list of dicts."""
    if sas is None:
        return []
    if isinstance(sas, Mapping):
        if "spi" in sas:
            return [dict(sas)]
        result: list[dict[str, Any]] = []
        for key, value in sas.items():
            if isinstance(value, Mapping):
                item = dict(value)
                item.setdefault("spi", key)
                result.append(item)
        return result
    try:
        return [dict(sa) for sa in sas if isinstance(sa, Mapping)]
    except TypeError:
        return []


def _find_sa(sas: Any, spi: Any) -> dict[str, Any] | None:
    for sa in _sa_list(sas):
        if sa.get("spi") == spi:
            return sa
    return None


def parse_packet(pkt: Mapping[str, Any]) -> dict[str, Any]:
    """Parse the security fields carried by a packet.

    The returned mapping always has the keys spi, protocol, seq and icv.
    Unsupported protocols and non-integer sequence numbers are rejected.
    """
    protocol = pkt.get("protocol")
    if protocol not in SUPPORTED_PROTOCOLS:
        raise ValueError("unsupported protocol")
    if pkt.get("spi") is None:
        raise ValueError("missing security parameter index")
    seq = pkt.get("seq")
    if not isinstance(seq, int) or isinstance(seq, bool):
        raise ValueError("invalid sequence number")

    return {
        "spi": pkt.get("spi"),
        "protocol": protocol,
        "seq": seq,
        "icv": pkt.get("icv"),
    }


def check_spi(spi: int, sas: Any) -> bool:
    """Return True when the SPI belongs to a negotiated security association."""
    associations = _sa_list(sas)
    if not isinstance(spi, int) or isinstance(spi, bool):
        return False
    return any(sa.get("spi") == spi for sa in associations)


def check_protocol(pkt: Mapping[str, Any], sa: Mapping[str, Any]) -> bool:
    """Return True when the packet SPI and protocol belong to the same SA."""
    if not isinstance(sa, Mapping):
        return False
    spi = pkt.get("spi")
    return (
        spi is not None
        and spi == sa.get("spi")
        and pkt.get("protocol") == sa.get("protocol")
    )


def in_window(seq: int, expected: int, window: int) -> bool:
    """Return True when seq falls inside the receive window.

    expected is the next sequence number the receiver expects and window is
    the configured receive window size.
    """
    if seq < 0:
        return False
    lowest = expected - window
    return seq > lowest


def check_replay(state: Mapping[str, Any], seq: int) -> bool:
    """Return True when seq has not already been accepted.

    state carries the next expected sequence number, the configured window
    size and the sequence numbers still tracked as seen.
    """
    if seq < 0:
        return False
    seen = state.get("seen") or set()
    return seq not in seen


def verify_integrity(pkt: Mapping[str, Any], sa: Mapping[str, Any]) -> bool:
    """Return True when the packet integrity check value matches the SA."""
    icv = pkt.get("icv")
    return icv is not None and icv == sa.get("icv")


def update_window(state: Mapping[str, Any], seq: int) -> dict[str, Any]:
    """Return the receive window after seq has been accepted."""
    seen = set(state.get("seen", set()))
    seen.add(seq)
    return {
        "expected": max(state.get("expected", 1), seq + 1),
        "window": state.get("window", DEFAULT_WINDOW),
        "seen": seen,
        "accepted": True,
    }


def replay_batch(
    packets: Iterable[Mapping[str, Any]], sas: Any
) -> dict[str, Any]:
    """Validate packets independently and report per-packet results.

    The result contains results, accepted and rejected. Each entry in results
    is True only when the corresponding packet passed every check.
    """
    results: list[bool] = []
    for pkt in packets:
        state = {"expected": 1, "window": DEFAULT_WINDOW, "seen": set()}
        parsed = parse_packet(pkt)
        sa = _find_sa(sas, parsed.get("spi")) or {}
        ok = check_spi(parsed.get("spi"), sas)
        ok = ok and check_protocol(parsed, sa)
        ok = ok and verify_integrity(parsed, sa)
        ok = ok and in_window(parsed["seq"], state["expected"], state["window"])
        ok = ok and check_replay(state, parsed["seq"])
        results.append(bool(ok))

    accepted = sum(1 for value in results if value)
    return {
        "results": results,
        "accepted": accepted,
        "rejected": len(results) - accepted,
    }