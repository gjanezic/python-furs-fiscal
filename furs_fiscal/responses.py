"""Validation of signed FURS identifiers and invoice batch results."""

from __future__ import annotations

import re
from typing import Any

from .exceptions import (
    FURSBatchError,
    FURSConnectionError,
    FURSResponseError,
    FURSServerError,
    from_error_block,
)

_UUID = re.compile(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}")
_RECORD_FIELDS = {"RecordNumber", "ProtectedID", "UniqueInvoiceID"}


def is_uuid(value: object) -> bool:
    """Require the hyphenated ASCII form used by MessageID and UniqueInvoiceID."""
    return isinstance(value, str) and _UUID.fullmatch(value) is not None


def _record_error(reply: dict[str, Any], protected_id: str) -> FURSResponseError | None:
    # The published batch schema defines only a batch-wide Error. Treat even
    # an empty Error on an individual reply as a failure, never as an EOR.
    if "Error" in reply:
        try:
            return from_error_block(reply["Error"])
        except FURSConnectionError as exc:
            return FURSServerError("UNKNOWN", str(exc))
    if reply.get("ProtectedID") != protected_id:
        return FURSServerError("UNKNOWN", "ProtectedID does not match the submitted ZOI")
    if not is_uuid(reply.get("UniqueInvoiceID")):
        return FURSServerError("UNKNOWN", "missing or invalid UniqueInvoiceID")
    if reply.keys() != _RECORD_FIELDS:
        return FURSServerError("UNKNOWN", "unexpected field in RecordReply")
    return None


def collect_record_replies(
    invoice_list_reply: object, sent: list[dict[str, Any]]
) -> dict[int, dict[str, Any]]:
    """Correlate replies with the 1-based RecordInfo entries actually sent."""
    if (
        not isinstance(invoice_list_reply, dict)
        or invoice_list_reply.keys() != {"RecordReply"}
        or not isinstance(invoice_list_reply["RecordReply"], list)
    ):
        raise FURSConnectionError(
            "Expected InvoiceListReply with a RecordReply array", code="INVALID_RESPONSE"
        )

    successes: dict[int, dict[str, Any]] = {}
    failures: dict[int, FURSResponseError] = {}
    unmatched = 0
    for reply in invoice_list_reply["RecordReply"]:
        number = reply.get("RecordNumber") if isinstance(reply, dict) else None
        # JSON true and 1.0 would otherwise alias record 1 in a Python dict.
        if type(number) is not int or not 1 <= number <= len(sent):
            unmatched += 1
            continue
        if number in successes or number in failures:
            successes.pop(number, None)
            failures[number] = FURSServerError("UNKNOWN", "duplicate RecordNumber")
            continue
        protected_id = sent[number - 1]["Invoice"]["ProtectedID"]
        error = _record_error(reply, protected_id)
        if error is not None:
            failures[number] = error
        else:
            successes[number] = {
                "ProtectedID": protected_id,
                "UniqueInvoiceID": reply["UniqueInvoiceID"],
            }

    for number in range(1, len(sent) + 1):
        if number not in successes and number not in failures:
            failures[number] = FURSServerError("UNKNOWN", "missing RecordReply")
    if failures or unmatched:
        raise FURSBatchError(
            record_errors=failures, successes=successes, unmatched_replies=unmatched
        )
    return successes
