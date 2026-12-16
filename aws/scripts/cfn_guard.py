"""Change set guard of the root stack and its nested stacks (requirement 9.4, design section 7.1).

The root change set is created with nested stacks included. Rules, in this order, the first match decides:

1. Closed enums: an unknown `Action`, an unknown `Replacement`, or a `Modify` without `Replacement` refuses.
2. A nested stack change is judged through its `ChangeSetId` with the child's scope, never by its own action. No
   `ChangeSetId`, `Replacement` True or Conditional, `Remove`, `Import` or `SyncWithActual` refuses. A nested stack
   inside a nested stack is not supported and refuses.
3. Any other resource: `Dynamic`, `Import` and `SyncWithActual` refuse; `Remove` refuses unless the allow-list pairs it
   with an `Add` of the same type and id prefix.
4. `Modify` passes only with `Replacement` False; True and Conditional are replacements and pass only when the
   allow-list names the resource.
5. `Details` (static or dynamic evaluation) never decide: only the resource-level fields are read.

The allow-list is `guard_allowlist.json`; each entry applies to one nested stack. A refused root change set is deleted.
Messages carry logical ids and types only, never parameter values or addresses.
"""

from __future__ import annotations

import json
import re
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from iac_common import aws_error_code

STACK_TYPE = "AWS::CloudFormation::Stack"
ACTIONS = frozenset({"Add", "Modify", "Remove", "Import", "Dynamic", "SyncWithActual"})
REPLACEMENTS = frozenset({"True", "False", "Conditional"})
REPLACED = frozenset({"True", "Conditional"})
POLL_SECONDS = 5
TIMEOUT_SECONDS = 10 * 60
SETTLED = "CREATE_COMPLETE"
PENDING = ("CREATE_PENDING", "CREATE_IN_PROGRESS")
MAX_PAGES = 200
ALLOWLIST_FILE = Path(__file__).resolve().parent / "guard_allowlist.json"
_HEX_SUFFIX = re.compile(r"[0-9a-f]{10}$")


class GuardRefusedError(Exception):
    """The change set was refused; `violations` lists what is wrong, one entry per change."""

    def __init__(self, violations: list[str]) -> None:
        super().__init__("; ".join(violations))
        self.violations = violations


@dataclass(frozen=True)
class _Entry:
    scope: str
    type: str
    pattern: re.Pattern[str]
    notice: str = ""

    def matches(self, scope: str, detail: dict[str, Any]) -> bool:
        return (
            scope == self.scope
            and detail.get("ResourceType") == self.type
            and bool(self.pattern.match(str(detail.get("LogicalResourceId"))))
        )


@dataclass(frozen=True)
class AllowList:
    """The closed allow-list: paired removals and replacements, each tied to one nested stack."""

    paired_removals: tuple[_Entry, ...] = ()
    replacements: tuple[_Entry, ...] = ()


@dataclass(frozen=True)
class GuardResult:
    """The root changes that passed and the notices of the allow-list entries that matched."""

    changes: list[dict[str, Any]]
    notices: list[str]


def load_allowlist(path: Path = ALLOWLIST_FILE) -> AllowList:
    """Read the allow-list data file; a malformed file raises GuardRefusedError (nothing is allowed)."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        entries = [
            (
                str(item["kind"]),
                _Entry(
                    str(item["scope"]), str(item["type"]), re.compile(item["idPattern"]), str(item.get("notice", ""))
                ),
            )
            for item in data["entries"]
        ]
        if any(kind not in ("pairedRemoval", "replacement") or not entry.scope for kind, entry in entries):
            raise ValueError("unknown kind or empty scope")
    except (OSError, ValueError, KeyError, TypeError, re.error) as exc:
        raise GuardRefusedError([f"the guard allow-list cannot be read ({type(exc).__name__})"]) from exc
    return AllowList(
        tuple(entry for kind, entry in entries if kind == "pairedRemoval"),
        tuple(entry for kind, entry in entries if kind == "replacement"),
    )


def _label(detail: dict[str, Any], scope: str) -> str:
    prefix = f"{scope}/" if scope else ""
    return f"{prefix}{detail.get('LogicalResourceId')} ({detail.get('ResourceType')})"


def _entry(change: dict[str, Any]) -> dict[str, Any] | None:
    detail = change.get("ResourceChange")
    return detail if change.get("Type") == "Resource" and isinstance(detail, dict) else None


def _pair_key(detail: dict[str, Any]) -> tuple[str, str]:
    """Type and id without the 10 hex suffix: the identity that a Remove and its Add must share."""
    return str(detail.get("ResourceType")), _HEX_SUFFIX.sub("", str(detail.get("LogicalResourceId")))


def _any(entries: tuple[_Entry, ...], scope: str, detail: dict[str, Any]) -> _Entry | None:
    return next((entry for entry in entries if entry.matches(scope, detail)), None)


def _enum_violation(detail: dict[str, Any], label: str) -> str | None:
    action, replacement = detail.get("Action"), detail.get("Replacement")
    if action not in ACTIONS:
        return f"unknown Action {action!r}: {label}"
    if replacement is not None and replacement not in REPLACEMENTS:
        return f"unknown Replacement {replacement!r}: {label}"
    if action == "Modify" and replacement is None:
        return f"Modify without Replacement: {label}"
    return None


def _resource_violation(
    detail: dict[str, Any], scope: str, allowlist: AllowList, added: Counter[tuple[str, str]], notices: list[str]
) -> str | None:
    """Rules 3 and 4 for one resource that is not a nested stack."""
    action, replacement, label = detail["Action"], detail.get("Replacement"), _label(detail, scope)
    if action == "Add":
        return None
    if action == "Remove":
        if _any(allowlist.paired_removals, scope, detail) is None:
            return f"Remove is not allowed: {label}"
        key = _pair_key(detail)
        if added[key] <= 0:
            return f"Remove without a paired Add of the same type and id prefix: {label}"
        added[key] -= 1
        return None
    if action != "Modify":
        return f"{action} is not allowed: {label}"
    if replacement not in REPLACED:
        return None
    entry = _any(allowlist.replacements, scope, detail)
    if entry is None:
        return f"Modify with Replacement={replacement} is not allowed: {label}"
    if entry.notice and entry.notice not in notices:
        notices.append(entry.notice)
    return None


def resource_violations(
    changes: list[dict[str, Any]], scope: str = "", allowlist: AllowList | None = None, notices: list[str] | None = None
) -> list[str]:
    """Rules 1, 3, 4 on one list of changes; nested stack changes are left to `nested_violations`."""
    rules = allowlist or AllowList()
    found = notices if notices is not None else []
    details = [detail for detail in map(_entry, changes) if detail is not None]
    added = Counter(
        _pair_key(d) for d in details if d.get("Action") == "Add" and _any(rules.paired_removals, scope, d) is not None
    )
    violations: list[str] = []
    for change in changes:
        detail = _entry(change)
        if detail is None:
            violations.append(f"unexpected change entry in {scope or 'the change set'}")
            continue
        label = _label(detail, scope)
        problem = _enum_violation(detail, label)
        if problem is None and detail.get("ResourceType") != STACK_TYPE:
            problem = _resource_violation(detail, scope, rules, added, found)
        if problem:
            violations.append(problem)
    return violations


def describe_all(
    cfn: Any, change_set: str, stack: str | None = None, sleep: Callable[[float], None] | None = None
) -> list[dict[str, Any]]:
    """Every change of a change set (all pages), once its status is CREATE_COMPLETE."""
    pause = sleep or time.sleep
    waited = 0
    while True:
        first = _describe(cfn, change_set, stack, None)
        status = first.get("Status")
        if status == SETTLED:
            break
        if status not in PENDING or waited >= TIMEOUT_SECONDS:
            raise GuardRefusedError([f"change set status is {status}, expected {SETTLED}"])
        pause(POLL_SECONDS)
        waited += POLL_SECONDS
    changes = list(first.get("Changes", []))
    token = first.get("NextToken")
    pages = 1
    while token:
        pages += 1
        if pages > MAX_PAGES:
            raise GuardRefusedError(["change set has too many pages"])
        page = _describe(cfn, change_set, stack, token)
        changes.extend(page.get("Changes", []))
        token = page.get("NextToken")
    return changes


def _describe(cfn: Any, change_set: str, stack: str | None, token: str | None) -> dict[str, Any]:
    arguments: dict[str, Any] = {"ChangeSetName": change_set}
    if stack:
        arguments["StackName"] = stack
    if token:
        arguments["NextToken"] = token
    try:
        return dict(cfn.describe_change_set(**arguments))
    except (ClientError, BotoCoreError) as exc:
        raise GuardRefusedError([f"cannot describe the change set ({aws_error_code(exc)})"]) from exc


def _is_stack(change: dict[str, Any]) -> bool:
    detail = _entry(change)
    return detail is not None and detail.get("ResourceType") == STACK_TYPE


def _nested_problem(detail: dict[str, Any]) -> str | None:
    """Rule 2 for the nested stack change itself: what makes it refused before its child is read."""
    logical = detail.get("LogicalResourceId")
    action = detail.get("Action")
    if action in ("Remove", "Import", "SyncWithActual"):
        return f"nested stack {action} is not allowed: {logical}"
    if detail.get("Replacement") in REPLACED:
        return f"nested stack with Replacement={detail.get('Replacement')}: {logical}"
    if not detail.get("ChangeSetId"):
        return f"nested stack change without ChangeSetId: {logical}"
    return None


def nested_violations(
    cfn: Any,
    root_changes: list[dict[str, Any]],
    sleep: Callable[[float], None] | None = None,
    allowlist: AllowList | None = None,
    notices: list[str] | None = None,
) -> list[str]:
    """The rules on the root changes and on every nested change set they point to."""
    rules = allowlist or AllowList()
    found = notices if notices is not None else []
    violations = resource_violations(root_changes, allowlist=rules, notices=found)
    for change in root_changes:
        detail = _entry(change)
        if detail is None or not _is_stack(change) or _enum_violation(detail, "") is not None:
            continue
        problem = _nested_problem(detail)
        if problem:
            violations.append(problem)
            continue
        logical = str(detail.get("LogicalResourceId"))
        try:
            child = describe_all(cfn, str(detail["ChangeSetId"]), None, sleep)
        except GuardRefusedError as exc:
            violations += [f"{logical}: {v}" for v in exc.violations]
            continue
        violations += resource_violations(child, scope=logical, allowlist=rules, notices=found)
        violations += [
            f"a nested stack inside a nested stack is not supported: {_label(d, logical)}"
            for d in map(_entry, child)
            if d is not None and d.get("ResourceType") == STACK_TYPE
        ]
    return violations


def delete_change_set(cfn: Any, stack: str, change_set: str) -> str | None:
    """Delete a refused change set; returns a note when the deletion itself failed."""
    try:
        cfn.delete_change_set(ChangeSetName=change_set, StackName=stack)
    except (ClientError, BotoCoreError) as exc:
        return f"the change set could not be deleted ({aws_error_code(exc)}); delete it by hand"
    return None


def _refuse(cfn: Any, stack: str, change_set: str, violations: list[str]) -> GuardRefusedError:
    note = delete_change_set(cfn, stack, change_set)
    return GuardRefusedError([*violations, note] if note else violations)


def check_root_change_set(
    cfn: Any,
    stack: str,
    change_set: str,
    sleep: Callable[[float], None] | None = None,
    allowlist: AllowList | None = None,
) -> GuardResult:
    """Returns the root changes and notices, or deletes the root change set and raises GuardRefusedError."""
    notices: list[str] = []
    try:
        rules = load_allowlist() if allowlist is None else allowlist
        changes = describe_all(cfn, change_set, stack, sleep)
        violations = nested_violations(cfn, changes, sleep, rules, notices)
    except GuardRefusedError as exc:
        raise _refuse(cfn, stack, change_set, exc.violations) from exc
    if violations:
        raise _refuse(cfn, stack, change_set, violations)
    return GuardResult(changes, notices)
