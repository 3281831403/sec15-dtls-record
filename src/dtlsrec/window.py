"""DTLS record layer replay window over a recorded flight.

Each record names its epoch, its sequence number, its content type and its
length.  The walk is parse, epoch, replay, limit and emit: parsing closes the
record shape, the epoch stage refuses a regression, a skip and a new epoch
that does not restart at zero, replay slides a sixty four bit window and marks
duplicates without accepting them, the limit stage closes the flight against
the accepted budget, and emit publishes the window and the counters.  A
refusal stops at its own stage, keeps the stages already walked and hands the
caller's counters back untouched.
"""

from __future__ import annotations

import re

ERROR = "invalid record flight"
STAGES = ("parse", "epoch", "replay", "limit", "emit")
RECORD_FIELDS = ("ep", "seq", "typ", "len")
TYPES = ("handshake", "app", "alert")
MAX_RECORDS = 24
MAX_EPOCH = 3
MAX_SEQ = 65535
MAX_LEN = 2048
WINDOW = 64
MASK = (1 << WINDOW) - 1
DIGITS = re.compile(r"[0-9]+")


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _int(value, low, high):
    text = _text(value, 12)
    if not DIGITS.fullmatch(text):
        raise ValueError(ERROR)
    if len(text) > 1 and text.startswith("0"):
        raise ValueError(ERROR)
    number = int(text)
    if not low <= number <= high:
        raise ValueError(ERROR)
    return number


def _summary(value):
    return dict(value) if isinstance(value, dict) else {}


def parse_records(text):
    """Decode the recorded flight, keeping its arrival order."""
    body = _text(text, 4096)
    records = []
    for chunk in body.split("|"):
        fields = {}
        for part in chunk.split(";"):
            name, sep, value = part.partition("=")
            if not sep or name not in RECORD_FIELDS or name in fields or not value:
                raise ValueError(ERROR)
            fields[name] = value
        if len(fields) != len(RECORD_FIELDS):
            raise ValueError(ERROR)
        if fields["typ"] not in TYPES:
            raise ValueError(ERROR)
        records.append(
            {
                "ep": _int(fields["ep"], 0, MAX_EPOCH),
                "seq": _int(fields["seq"], 0, MAX_SEQ),
                "typ": fields["typ"],
                "len": _int(fields["len"], 1, MAX_LEN),
            }
        )
    if not 1 <= len(records) <= MAX_RECORDS:
        raise ValueError(ERROR)
    return tuple(records)


def window_accept(window, seq):
    """Slide the replay window over one sequence number."""
    maximum = int(window.get("max", -1))
    bits = int(window.get("bits", 0))
    if maximum < 0:
        return {"state": "ok", "window": {"max": seq, "bits": 1}}
    if seq > maximum:
        shift = seq - maximum
        if shift >= WINDOW:
            return {"state": "ok", "window": {"max": seq, "bits": 1}}
        return {
            "state": "ok",
            "window": {"max": seq, "bits": ((bits << shift) | 1) & MASK},
        }
    offset = maximum - seq
    if offset >= WINDOW:
        return {"state": "too_old", "window": {"max": maximum, "bits": bits}}
    if bits & (1 << offset):
        return {"state": "duplicate", "window": {"max": maximum, "bits": bits}}
    return {
        "state": "ok",
        "window": {"max": maximum, "bits": bits | (1 << offset)},
    }


def check_epoch(records, state):
    """Refuse a regressing, skipping or non restarting epoch."""
    current = int(_summary(state).get("epoch", 0))
    for record in records:
        if record["ep"] < current:
            return {"state": "rejected", "reason": "epoch_regression", "epoch": current}
        if record["ep"] > current + 1:
            return {"state": "rejected", "reason": "epoch_skip", "epoch": current}
        if record["ep"] == current + 1:
            if record["seq"] != 0:
                return {
                    "state": "rejected",
                    "reason": "epoch_reset",
                    "epoch": current,
                }
            current = record["ep"]
    return {"state": "ok", "reason": "", "epoch": current}


def replay_window(records, window, epoch):
    """Slide the window across the flight and classify its records."""
    accepted = 0
    dropped = 0
    for record in records:
        if record["ep"] != epoch:
            epoch = record["ep"]
            window = {"max": -1, "bits": 0}
        verdict = window_accept(window, record["seq"])
        if verdict["state"] == "too_old":
            return {
                "state": "rejected",
                "reason": "too_old",
                "window": dict(window),
                "accepted": 0,
                "dropped": 0,
                "epoch": epoch,
            }
        if verdict["state"] == "duplicate":
            dropped += 1
            continue
        window = verdict["window"]
        accepted += 1
    return {
        "state": "ok",
        "reason": "",
        "window": dict(window),
        "accepted": accepted,
        "dropped": dropped,
        "epoch": epoch,
    }


def apply_limit(accepted, policy):
    """Close the flight against the accepted budget."""
    limit = int(policy.get("limit", MAX_RECORDS))
    if accepted > limit:
        return {"state": "rejected", "reason": "limit_exceeded", "limit": limit}
    return {"state": "ok", "reason": "", "limit": limit}


def _reject(result, stage, reason, state):
    result.update(
        state="rejected",
        stage=stage,
        reason=reason,
        stages=list(STAGES[: STAGES.index(stage) + 1]),
        accepted=0,
        dropped=0,
        next_state=_summary(state),
    )
    return result


def process_records(text, policy=None, state=None):
    """Walk parse, epoch, replay, limit and emit for one recorded flight."""
    policy = dict(policy or {})
    state = _summary(state)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "accepted": 0,
        "dropped": 0,
        "next_state": _summary(state),
    }
    try:
        records = parse_records(text)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_flight", state)
    epoch = check_epoch(records, state)
    if epoch["state"] != "ok":
        return _reject(result, "epoch", epoch["reason"], state)
    replay = replay_window(
        records,
        {"max": int(state.get("max", -1)), "bits": int(state.get("bits", 0))},
        int(state.get("epoch", 0)),
    )
    if replay["state"] != "ok":
        return _reject(result, "replay", replay["reason"], state)
    limited = apply_limit(replay["accepted"], policy)
    if limited["state"] != "ok":
        return _reject(result, "limit", limited["reason"], state)
    next_state = {
        "epoch": replay["epoch"],
        "max": replay["window"]["max"],
        "bits": replay["window"]["bits"],
        "accepted": int(state.get("accepted", 0)) + replay["accepted"],
        "dropped": int(state.get("dropped", 0)) + replay["dropped"],
    }
    result.update(
        state="accepted",
        stage="emit",
        reason="",
        stages=list(STAGES),
        accepted=replay["accepted"],
        dropped=replay["dropped"],
        next_state=next_state,
    )
    return result