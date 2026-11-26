"""Public tests for the IPsec SPI and anti-replay window checks."""

from ipsecspi import (
    check_replay,
    check_spi,
    in_window,
    parse_packet,
    replay_batch,
)

ICV_A = "aa" * 16
ICV_B = "bb" * 16

SAS = [
    {"spi": 0x1001, "protocol": "esp", "icv": ICV_A},
    {"spi": 0x2002, "protocol": "ah", "icv": ICV_B},
]


def make_packet(
    spi: int = 0x1001,
    protocol: str = "esp",
    seq: int = 1,
    icv: str = ICV_A,
) -> dict:
    return {"spi": spi, "protocol": protocol, "seq": seq, "icv": icv}


def test_parse_packet_reads_fields_and_requires_spi():
    packet = make_packet(seq=7)
    assert parse_packet(packet) == {
        "spi": 0x1001,
        "protocol": "esp",
        "seq": 7,
        "icv": ICV_A,
    }
    missing_spi_rejected = False
    try:
        parse_packet({"protocol": "esp", "seq": 7, "icv": ICV_A})
    except ValueError:
        missing_spi_rejected = True
    assert missing_spi_rejected is True


def test_check_spi_rejects_unnegotiated_index():
    assert check_spi(0x1001, SAS) is True
    assert check_spi(0x9009, SAS) is False


def test_in_window_accepts_older_sequence_inside_configured_window():
    assert in_window(7, 10, 64) is True
    assert in_window(6, 10, 4) is False


def test_check_replay_rejects_seen_duplicate():
    state = {"expected": 10, "window": 64, "seen": {5}}
    assert check_replay(state, 5) is False
    assert check_replay(state, 9) is True


def test_replay_batch_checks_two_packets_independently():
    packets = [make_packet(seq=100), make_packet(seq=10)]
    result = replay_batch(packets, SAS)
    assert result["results"] == [True, True]
    assert result["accepted"] == 2
    assert result["rejected"] == 0