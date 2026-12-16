"""Shared canvas of the architecture page: zones and the slots where a scene may place its nodes.

Every scene draws its own nodes (ids carry a scene prefix), but all scenes share these zones, so a node is always
drawn inside the boundary it really lives in. A zone is shown only while one of its nodes is visible.
There is no VPC: every service of the template is serverless and reached on its public AWS endpoint.
"""

from typing import Any

SIZE = [1400, 780]
NODE = [190, 56]

ZONES: list[dict[str, Any]] = [
    {
        "id": "out",
        "x": 10,
        "y": 10,
        "w": 196,
        "h": 760,
        "label": "Workstations, GitHub",
    },
    {
        "id": "aws",
        "x": 216,
        "y": 10,
        "w": 1174,
        "h": 760,
        "label": "AWS account of the environment (dev or prod), Region us-east-2, no VPC",
        "icon": "region",
    },
    {
        "id": "ext",
        "x": 226,
        "y": 668,
        "w": 682,
        "h": 96,
        "label": "Not in this repository",
        "inner": True,
    },
]

ROW0, ROW_STEP = 52, 90
COLS = {"out": 18, "e": 236, "c": 472, "d": 708, "m": 944, "p": 1180}


def _slot(col: str, row: float, w: int | None = None) -> dict[str, int]:
    return {
        "x": COLS[col],
        "y": int(ROW0 + ROW_STEP * row),
        "w": w or (180 if col == "out" else NODE[0]),
    }


def OUT(row: float) -> dict[str, int]:
    """Left zone: the CLIs on a workstation, GitHub Actions."""
    return _slot("out", row)


def E(row: float) -> dict[str, int]:
    """Entry points: Cognito, the WebSocket API, AppSync GraphQL, AppSync Events."""
    return _slot("e", row)


def C(row: float) -> dict[str, int]:
    """Compute: the four Lambda functions."""
    return _slot("c", row)


def D(row: float) -> dict[str, int]:
    """Data: DynamoDB tables, the stream, the SQS queue."""
    return _slot("d", row)


def M(row: float) -> dict[str, int]:
    """Monitoring and deployment: logs, alarm, traces, CloudFormation."""
    return _slot("m", row)


def P(row: float) -> dict[str, int]:
    """Rightmost column."""
    return _slot("p", row)


def EXT(col: str) -> dict[str, int]:
    """Inside the zone "Not in this repository" (bottom left of the AWS zone): col "e", "c" or "d"."""
    return {"x": COLS[col], "y": 700, "w": NODE[0]}
