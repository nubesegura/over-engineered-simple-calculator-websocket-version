"""Choose the commits gitleaks scans for each GitHub event."""

ZERO_SHA = "0" * 40


def build_log_opts(event: str, *, base: str = "", head: str = "", before: str = "", after: str = "") -> str | None:
    """Return the ``git log`` options of the range to scan, or None for the full history.

    Pull requests scan ``base..head``; pushes scan ``before..after``, or the full history when ``before`` is
    all zeros (new branch, so earlier commits are not missed); the schedule and manual runs scan the full history.
    """
    if event == "pull_request":
        if not base or not head:
            raise ValueError("pull_request needs base and head commits")
        return f"{base}..{head}"
    if event == "push":
        if not after:
            raise ValueError("push needs the after commit")
        if not before or set(before) == {"0"}:
            return None
        return f"{before}..{after}"
    return None
