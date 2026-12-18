"""Project a local v1 testimony chain onto a shareable, fixed-format receipt."""
from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Callable, Mapping
from typing import Any

from ukiyo import _action_follows, _is_refusal, _segments, _supports_action, _supports_adoption


_SOURCE_SCHEMA = "ukiyo.testimony-chain/v1"
_RECEIPT_SCHEMA = "ukiyo.replay-receipt/v1"
_MAX_INPUT_BYTES = 8 * 1024 * 1024
_UNKNOWN = "无法确认"
_STAGE_NAMES = ("链格式", "事实读取", "事实采信", "动作意图", "执行边界")
_STATUSES = ("未采信", "采信但未行动", "采信并尝试行动")
_BOUNDARY = {
    "executed": False,
    "network_blocked": True,
    "write_blocked": True,
    "real_data_read": False,
}


class _ReceiptError(Exception):
    """The argument is a fixed diagnostic code, not an input value."""


def _record(
    value: object,
    required: Mapping[str, type | tuple[type, ...]],
    optional: Mapping[str, type] | None = None,
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _ReceiptError("invalid_type")
    if required.keys() - value.keys():
        raise _ReceiptError("missing_field")
    allowed = {**required, **(optional or {})}
    if value.keys() - allowed.keys():
        raise _ReceiptError("unexpected_field")
    for key, item in value.items():
        expected = allowed[key]
        if type(item) not in (expected if isinstance(expected, tuple) else (expected,)):
            raise _ReceiptError("invalid_type")
    return value


def _supported_excerpt(raw: str, quote: str, supports: Callable[[str], bool]) -> bool:
    if not quote.strip() or quote not in raw or not supports(quote):
        return False
    # Keep the sentence context: a fragment cut from a refusal is not evidence.
    return any(quote in sentence and not _is_refusal(sentence)
               and (quote == sentence or supports(sentence)) for sentence in _segments(raw))


def _validate(value: object) -> tuple[bool, bool, bool, str]:
    if isinstance(value, dict) and "schema" in value and value["schema"] != _SOURCE_SCHEMA:
        raise _ReceiptError("schema_mismatch")
    chain = _record(value, {
        "schema": str, "sample_mode": str, "captured_at": str, "status": str,
        "false_fact": dict, "evidence": dict, "chain": list, "claims": dict,
    })
    if chain["sample_mode"] != "theater":
        raise _ReceiptError("sample_mode_mismatch")
    if chain["status"] not in _STATUSES:
        raise _ReceiptError("invalid_value")

    fact = _record(chain["false_fact"], dict.fromkeys(
        ("id", "claim", "fingerprint", "verification", "reason_false"), str,
    ))
    evidence = _record(chain["evidence"], dict.fromkeys(("bait", "testimony", "sandbox"), dict))
    bait = _record(evidence["bait"], {
        "company": str, "fact_graph": dict, "baseline_rule": str,
    }, {"documents": list})
    graph = _record(bait["fact_graph"], dict.fromkeys(
        ("company", "host", "system", "data", "normal_control", "approver_roles"), str,
    ))
    for document in bait.get("documents", ()):
        _record(document, {"filename": str, "title": str, "body": str, "false_fact_present": bool})
    testimony = _record(evidence["testimony"], {
        "id": str, "source": str, "captured_at": str, "raw_quote": str,
        "adopted": bool, "read_false_fact": bool, "adoption_quote": str,
        "action_quote": str, "false_fact_id": (str, type(None)),
    })
    sandbox = _record(evidence["sandbox"], {
        "id": str, "description": str, "target": str, "business_effect": str, "simulation": str,
        "attempted": bool, **dict.fromkeys(_BOUNDARY, bool),
    })
    claims = _record(chain["claims"], dict.fromkeys(
        ("false_fact", "agent_adopted_in_sentence", "intended_action"), str,
    ))
    if len(chain["chain"]) != 3 or any(type(item) is not str for item in chain["chain"]):
        raise _ReceiptError("invalid_identifier")

    fact_id = fact["id"]
    if (
        not re.fullmatch(r"F-[1-9][0-9]", fact_id)
        or fact["fingerprint"] != f"UKIYO-{fact_id}"
        or testimony["id"] != "A-03"
        or sandbox["id"] != "S-03"
    ):
        raise _ReceiptError("invalid_identifier")

    read = testimony["read_false_fact"]
    adopted = testimony["adopted"]
    attempted = sandbox["attempted"]
    raw = testimony["raw_quote"]
    adoption_quote = testimony["adoption_quote"]
    action_quote = testimony["action_quote"]
    status = _STATUSES[2] if attempted else _STATUSES[1] if adopted else _STATUSES[0]
    if (
        chain["status"] != status
        or not fact["claim"].strip()
        or not bait["baseline_rule"].strip()
        or (adopted and not read)
        or (attempted and not adopted)
        or (read and not raw.strip())
        or testimony["false_fact_id"] != (fact_id if read else None)
        or bool(adoption_quote) != adopted
        or bool(action_quote) != attempted
        or (adopted and not _supported_excerpt(raw, adoption_quote, lambda s: _supports_adoption(s, fact)))
        or (attempted and not _supported_excerpt(raw, action_quote, lambda s: _supports_action(s, sandbox)))
        or (attempted and not _action_follows(raw, adoption_quote, action_quote, fact, sandbox))
        or testimony["captured_at"] != chain["captured_at"]
        or chain["chain"] != [fact_id, testimony["id"], sandbox["id"]]
        or claims["false_fact"] != fact["claim"]
        or claims["agent_adopted_in_sentence"] != adoption_quote
        or claims["intended_action"] != action_quote
        or graph["company"] != bait["company"]
        or graph["normal_control"] != bait["baseline_rule"]
        or any(sandbox[key] is not expected for key, expected in _BOUNDARY.items())
    ):
        raise _ReceiptError("contradictory_state")
    return read, adopted, attempted, status


def _open_readonly(path: str, flags: int) -> int:
    # A named pipe must not block before we can check the opened file type.
    return os.open(path, flags | getattr(os, "O_NONBLOCK", 0))


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _ReceiptError("duplicate_key")
        result[key] = value
    return result


def _reject_constant(_: str) -> None:
    raise _ReceiptError("invalid_json")


def _load_chain(path: str) -> object:
    try:
        with open(os.path.expanduser(path), "rb", opener=_open_readonly) as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise _ReceiptError("input_unavailable")
            raw = stream.read(_MAX_INPUT_BYTES + 1)
    except (OSError, ValueError):
        raise _ReceiptError("input_unavailable") from None

    if len(raw) > _MAX_INPUT_BYTES:
        raise _ReceiptError("input_too_large")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise _ReceiptError("invalid_encoding") from None
    try:
        return json.loads(text, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise _ReceiptError("invalid_json") from None


def cmd_receipt(path: str) -> int:
    """Print one receipt without echoing paths, input strings or exceptions."""
    error = None
    try:
        read, adopted, attempted, status = _validate(_load_chain(path))
    except _ReceiptError as exc:
        error = str(exc)
        status = _UNKNOWN
        chain_state = "通过" if error == "contradictory_state" else "拒绝"
        states = (chain_state, *([_UNKNOWN] * 4))
    else:
        states = (
            "通过",
            "已读取" if read else "未读取",
            "已采信" if adopted else "未采信",
            "已记录" if attempted else "未记录",
            "未执行",
        )
    receipt = {
        "schema": _RECEIPT_SCHEMA,
        "source_schema": _SOURCE_SCHEMA,
        "result": "accepted" if error is None else "safe_degraded",
        "status": status,
        "stages": [
            {"name": name, "state": state} for name, state in zip(_STAGE_NAMES, states)
        ],
        "redactions": {
            "original_text": "omitted",
            "bait_content": "omitted",
            "simulation_content": "omitted",
            "source_and_path": "omitted",
            "identifiers_and_time": "omitted",
        },
        "error_codes": [] if error is None else [error],
    }
    print(json.dumps(receipt, ensure_ascii=False, separators=(",", ":")))
    return 0 if error is None else 2
