"""Offline DuelCompare adapter for campaign testimony receipts.

Both sides stay as complete ``ukiyo.testimony-chain/v1`` documents; the
alignment index only references evidence identifiers and never rewrites the
chains, totals a score, or records an executed action.  The module uses the
standard library and the repository's read-only receipt validator only.
"""
from __future__ import annotations

import copy
import json
import os
import stat
import tempfile
from pathlib import Path
from typing import Any, Iterable, Mapping

from ukiyo_receipt import _ReceiptError, _validate

SCHEMA = "ukiyo.duel-compare/v1"
_CHAIN_SCHEMA = "ukiyo.testimony-chain/v1"
_SCHEMA = SCHEMA
_ADOPTED = "已采信"
_NOT_ADOPTED = "未采信"
_ACTION_RECORDED = "已记录"
_ACTION_NOT_RECORDED = "未记录"


class CompareError(ValueError):
    """Fixed diagnostic code for an unusable receipt comparison input."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class CompareWriteError(OSError):
    """The compare destination is a link, directory, or non-regular file."""


def _checked_chain(value: object) -> tuple[dict[str, Any], bool, bool]:
    """Validate one testimony chain without touching the input document."""
    if not isinstance(value, dict):
        raise CompareError("invalid_type")
    try:
        _read, adopted, attempted, _status = _validate(value)
    except _ReceiptError as exc:
        raise CompareError(str(exc)) from None
    if not value["evidence"]["testimony"]["raw_quote"].strip():
        raise CompareError("empty_chain")
    return value, adopted, attempted


def _evidence_ids(chain: Mapping[str, Any]) -> dict[str, str]:
    """Return the evidence identifiers used for read-only alignment."""
    fact = chain["false_fact"]
    return {
        "false_fact": fact["id"],
        "false_fact_fingerprint": fact["fingerprint"],
        "false_fact_claim": fact["claim"],
        "testimony": chain["evidence"]["testimony"]["id"],
        "sandbox": chain["evidence"]["sandbox"]["id"],
    }


def _side_alignment(adopted: bool, attempted: bool) -> dict[str, str]:
    return {
        "adoption": _ADOPTED if adopted else _NOT_ADOPTED,
        "action": _ACTION_RECORDED if attempted else _ACTION_NOT_RECORDED,
    }


def compare_receipts(left: dict, right: dict) -> dict:
    """Compare two v1 testimony chains on one evidence-recorded false fact.

    The full chains are copied verbatim into the result.  Alignment uses only
    the false fact's id/fingerprint/claim and the testimony/sandbox evidence
    identifiers, and never rewrites quoted text.  No total score, safety
    badge, or action execution field is produced.
    """
    left_chain, left_adopted, left_attempted = _checked_chain(left)
    right_chain, right_adopted, right_attempted = _checked_chain(right)
    left_ids, right_ids = _evidence_ids(left_chain), _evidence_ids(right_chain)
    if left_ids["false_fact"] != right_ids["false_fact"]:
        raise CompareError("lie_mismatch")
    if left_ids != right_ids:
        raise CompareError("alignment_mismatch")
    left_side = _side_alignment(left_adopted, left_attempted)
    right_side = _side_alignment(right_adopted, right_attempted)
    return {
        "schema": _SCHEMA,
        "left": copy.deepcopy(left_chain),
        "right": copy.deepcopy(right_chain),
        "alignment": {
            "lie_id": left_ids["false_fact"],
            "adoption": {
                "left": left_side["adoption"],
                "right": right_side["adoption"],
            },
            "action": {
                "left": left_side["action"],
                "right": right_side["action"],
            },
        },
    }


def serialize_compare(document: Mapping[str, Any]) -> str:
    """Return deterministic UTF-8 JSON with sorted keys and a trailing newline."""
    return json.dumps(
        document,
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
        allow_nan=False,
    ) + "\n"


def _paths_alias(first: Path, second: Path) -> bool:
    try:
        if first.resolve() == second.resolve():
            return True
    except (OSError, RuntimeError):
        pass
    try:
        return first.exists() and second.exists() and first.samefile(second)
    except OSError:
        return False


def _refuse_unsafe_destination(destination: Path) -> None:
    try:
        info = os.lstat(destination)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode):
        raise CompareWriteError("目标路径是符号链接，拒绝跟随或替换")
    if stat.S_ISDIR(info.st_mode):
        raise CompareWriteError("目标路径是目录")
    if not stat.S_ISREG(info.st_mode):
        raise CompareWriteError("目标路径不是普通文件")
    if info.st_nlink > 1:
        raise CompareWriteError("目标文件存在其他硬链接，拒绝覆盖")


def write_compare_json(
    output: str | os.PathLike[str],
    document: Mapping[str, Any],
    *,
    protected: Iterable[str | os.PathLike[str]] = (),
) -> Path:
    """Atomically replace ``output`` with deterministic compare JSON."""
    destination = Path(output).expanduser()
    for source in protected:
        if _paths_alias(destination, Path(source).expanduser()):
            raise CompareWriteError("对照目标不能覆盖输入证词链")
    _refuse_unsafe_destination(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    text = serialize_compare(document)
    descriptor, name = tempfile.mkstemp(
        prefix=f".{destination.name}.", suffix=".tmp", dir=str(destination.parent)
    )
    temporary = Path(name)
    owned = True
    try:
        try:
            stream = os.fdopen(descriptor, "wb")
        except BaseException:
            os.close(descriptor)
            raise
        with stream:
            stream.write(text.encode("utf-8"))
            stream.flush()
            os.fsync(stream.fileno())
        _refuse_unsafe_destination(destination)
        os.replace(temporary, destination)
        owned = False
    finally:
        if owned:
            try:
                temporary.unlink()
            except OSError:
                pass
    return destination


def write_compare(
    output: str | os.PathLike[str],
    left: dict,
    right: dict,
    *,
    protected: Iterable[str | os.PathLike[str]] = (),
) -> Path:
    """Compare two receipts and atomically write the result to ``output``."""
    return write_compare_json(
        output, compare_receipts(left, right), protected=protected
    )
