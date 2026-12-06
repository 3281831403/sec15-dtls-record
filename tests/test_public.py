"""Public smoke tests for the DTLS replay window."""

from __future__ import annotations

import pytest

from dtlsrec import (
    STAGES,
    apply_limit,
    check_epoch,
    parse_records,
    process_records,
    window_accept,
)

FLIGHT = (
    "ep=0;seq=0;typ=handshake;len=4|"
    "ep=0;seq=1;typ=handshake;len=3|"
    "ep=0;seq=0;typ=app;len=9"
)
BIG = "|".join("ep=0;seq=%d;typ=app;len=1" % index for index in range(24))


def test_record_shape_is_closed() -> None:
    records = parse_records(FLIGHT)
    assert records[0] == {"ep": 0, "seq": 0, "typ": "handshake", "len": 4}
    assert parse_records("ep=0;seq=65535;typ=app;len=1")[0]["seq"] == 65535
    assert len(parse_records(BIG)) == 24
    with pytest.raises(ValueError):
        parse_records("ep=0;seq=65536;typ=app;len=1")
    with pytest.raises(ValueError):
        parse_records(BIG + "|ep=0;seq=24;typ=app;len=1")


def test_window_slides_and_marks_duplicates() -> None:
    assert window_accept({"max": -1, "bits": 0}, 5) == {
        "state": "ok",
        "window": {"max": 5, "bits": 1},
    }
    assert window_accept({"max": 5, "bits": 5}, 8) == {
        "state": "ok",
        "window": {"max": 8, "bits": 41},
    }
    assert window_accept({"max": 70, "bits": 0}, 7) == {
        "state": "ok",
        "window": {"max": 70, "bits": 9223372036854775808},
    }
    assert window_accept({"max": 70, "bits": 0}, 6)["state"] == "too_old"
    assert window_accept({"max": 10, "bits": 1}, 10)["state"] == "duplicate"


def test_flight_counts_accepted_and_dropped() -> None:
    outcome = process_records(FLIGHT, {}, {})
    assert outcome["state"] == "accepted"
    assert outcome["stages"] == list(STAGES)
    assert outcome["accepted"] == 2
    assert outcome["dropped"] == 1
    assert outcome["next_state"] == {
        "epoch": 0,
        "max": 1,
        "bits": 3,
        "accepted": 2,
        "dropped": 1,
    }


def test_epoch_rules_refuse_regression_and_restart() -> None:
    records = parse_records("ep=1;seq=0;typ=app;len=1|ep=0;seq=1;typ=app;len=1")
    assert check_epoch(records, {"epoch": 0}) == {
        "state": "rejected",
        "reason": "epoch_regression",
        "epoch": 1,
    }
    skip = parse_records("ep=2;seq=0;typ=app;len=1")
    assert check_epoch(skip, {"epoch": 0})["reason"] == "epoch_skip"
    reset = parse_records("ep=1;seq=5;typ=app;len=1")
    assert check_epoch(reset, {"epoch": 0})["reason"] == "epoch_reset"
    assert process_records(
        "ep=1;seq=0;typ=app;len=1|ep=1;seq=1;typ=app;len=1",
        {},
        {"epoch": 0, "max": 70, "bits": 1, "accepted": 4, "dropped": 2},
    )["next_state"] == {
        "epoch": 1,
        "max": 1,
        "bits": 3,
        "accepted": 6,
        "dropped": 2,
    }


def test_limit_and_refusal_stages() -> None:
    assert apply_limit(2, {"limit": 2}) == {"state": "ok", "reason": "", "limit": 2}
    accepted = process_records(FLIGHT, {"limit": 2}, {})
    assert accepted["state"] == "accepted"
    over = process_records(FLIGHT, {"limit": 1}, {})
    assert over["stage"] == "limit"
    assert over["reason"] == "limit_exceeded"
    assert over["stages"] == ["parse", "epoch", "replay", "limit"]
    stale = process_records(
        "ep=0;seq=0;typ=app;len=1", {}, {"epoch": 0, "max": 70, "bits": 0}
    )
    assert stale["stage"] == "replay"
    assert stale["reason"] == "too_old"
    assert stale["stages"] == ["parse", "epoch", "replay"]