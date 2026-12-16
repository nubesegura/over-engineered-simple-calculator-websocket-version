"""The Events handlers are copied inline into the ops template; both copies must be identical."""

import re
import textwrap
from pathlib import Path

import pytest

SOURCE = Path(__file__).parents[2] / "appsync" / "events" / "ops_handlers.js"
TEMPLATE = Path(__file__).parents[3] / "cloudformation" / "templates" / "nested" / "ops.yaml"
_KEY = re.compile(r"^(?P<indent> *)CodeHandlers:\s*(?:![A-Za-z:]+\s*)?[|>][-+]?\s*$")


def inline_copy(template_text: str) -> str:
    """Return the block scalar under `CodeHandlers`, dedented."""
    lines = template_text.splitlines()
    for number, line in enumerate(lines):
        match = _KEY.match(line)
        if match is None:
            continue
        outer = len(match["indent"])
        block: list[str] = []
        for following in lines[number + 1 :]:
            if following.strip() and len(following) - len(following.lstrip()) <= outer:
                break
            block.append(following)
        return textwrap.dedent("\n".join(block)).strip("\n")
    raise AssertionError("the template has no CodeHandlers block scalar")


def indented_template(source: str) -> str:
    body = textwrap.indent(source, " " * 10)
    head = "Resources:\n  Namespace:\n    Properties:\n      Handlers:\n        CodeHandlers: |\n"
    return head + body


def normalized(text: str) -> str:
    return text.strip("\n")


def test_the_check_accepts_an_identical_copy() -> None:
    source = SOURCE.read_text(encoding="utf-8")

    copy = inline_copy(indented_template(source) + "\n      Other: value\n")

    assert normalized(copy) == normalized(source)


@pytest.mark.parametrize(
    "edit",
    [
        lambda text: text.replace("'ops'", "'admins'"),
        lambda text: text + "// extra\n",
        lambda text: text.replace("id", "ID", 1),
    ],
    ids=["group", "appended", "first_occurrence"],
)
def test_the_check_detects_an_edited_copy(edit) -> None:  # type: ignore[no-untyped-def]
    source = SOURCE.read_text(encoding="utf-8")

    copy = inline_copy(indented_template(edit(source)))

    assert normalized(copy) != normalized(source)


def test_a_template_without_the_block_is_reported() -> None:
    with pytest.raises(AssertionError, match="CodeHandlers"):
        inline_copy("Resources: {}\n")


def test_the_template_holds_an_identical_inline_copy() -> None:
    assert TEMPLATE.exists(), f"{TEMPLATE.relative_to(TEMPLATE.parents[3])} is missing"

    copy = inline_copy(TEMPLATE.read_text(encoding="utf-8"))

    assert normalized(copy) == normalized(SOURCE.read_text(encoding="utf-8"))
