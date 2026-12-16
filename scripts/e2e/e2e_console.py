"""Console helpers shared by the e2e drivers: window placement and a live, time-stamped output stream.

`LiveTee` is the file given to the Rich consoles of the real apps. Every complete line is written through to the real
console at once (so the screen recording shows events arriving), kept for the transcript and stamped with its arrival
time in UTC milliseconds. `window_rect` computes where a console goes when two or three of them share the screen.
"""

from __future__ import annotations

import re
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import TextIO

ANSI = re.compile(r"\x1b\[[0-9;]*m")
WINDOW_SLOTS = {
    "left": (0, 3),
    "center": (1, 3),
    "right": (2, 3),
}  # slot index and number of columns for 3 consoles
BOTTOM_MARGIN = 48  # pixels left for the task bar


def utc_ms() -> int:
    """Current time as epoch milliseconds."""
    return time.time_ns() // 1_000_000


def window_rect(
    position: str, width: int, height: int, columns: int = 3
) -> tuple[int, int, int, int] | None:
    """(x, y, w, h) of a console for `position` on a screen of `width` x `height`, None for "none".

    With `columns` 3 the screen is split in thirds (left, center, right); with 2 in halves (left, right).
    """
    if position == "none":
        return None
    if columns == 2:
        half = width // 2
        return (0 if position == "left" else half, 0, half, height - BOTTOM_MARGIN)
    slot, count = WINDOW_SLOTS[position]
    third = width // count
    last = width - third * (count - 1)
    return (third * slot, 0, last if slot == count - 1 else third, height - BOTTOM_MARGIN)


def place_console(position: str, columns: int = 3) -> None:
    """Enable ANSI colours and move this console window to its slot of the main screen (Windows only)."""
    if sys.platform != "win32":
        return
    import ctypes  # Windows only

    kernel32, user32 = ctypes.windll.kernel32, ctypes.windll.user32
    handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
    mode = ctypes.c_ulong()
    if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
        kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    window = kernel32.GetConsoleWindow()
    width, height = user32.GetSystemMetrics(0), user32.GetSystemMetrics(1)
    rect = window_rect(position, width, height, columns)
    if rect and window and width and height:
        user32.MoveWindow(window, *rect, True)


def utf8_stdout() -> None:
    """Make the console accept every character the apps print (the monitor shows an ellipsis after the user)."""
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure:
        reconfigure(encoding="utf-8", errors="replace")


@dataclass
class OutputLine:
    """One complete line of output with the time it arrived."""

    at_ms: int
    text: str


class LiveTee:
    """Text stream that writes through to the real console and records each complete line with its time."""

    def __init__(self, target: TextIO, on_line: Callable[[OutputLine], None] | None = None) -> None:
        self._target = target
        self._on_line = on_line
        self._pending = ""
        self._lock = threading.Lock()
        self.lines: list[OutputLine] = []

    @property
    def encoding(self) -> str:
        return getattr(self._target, "encoding", None) or "utf-8"

    def isatty(self) -> bool:
        return True

    def fileno(self) -> int:
        return self._target.fileno()

    def write(self, text: str) -> int:
        with self._lock:
            self._target.write(text)
            self._target.flush()
            self._pending += text
            while "\n" in self._pending:
                raw, self._pending = self._pending.split("\n", 1)
                self._record(ANSI.sub("", raw).rstrip("\r"))
        return len(text)

    def flush(self) -> None:
        self._target.flush()

    def mark(self) -> int:
        """Position to pass later to `text_since`."""
        return len(self.lines)

    def text_since(self, mark: int) -> list[str]:
        """Plain lines recorded after `mark`."""
        return [line.text for line in self.lines[mark:]]

    def _record(self, text: str) -> None:
        line = OutputLine(utc_ms(), text)
        self.lines.append(line)
        if self._on_line:
            self._on_line(line)
