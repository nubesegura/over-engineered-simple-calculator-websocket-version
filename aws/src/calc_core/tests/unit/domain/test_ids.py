import pytest

from calc_core.domain import ids

VALID_UUID = "3f2b8c1e-5d4a-4b7e-9c10-0a1b2c3d4e5f"


@pytest.mark.parametrize(
    "value",
    [
        VALID_UUID,
        "00000000-0000-4000-8000-000000000000",
    ],
)
def test_uuid_v4_accepts_lowercase_v4(value: str) -> None:
    assert ids.is_valid_tx_id(value)
    assert ids.is_valid_correlation_id(value)


@pytest.mark.parametrize(
    "value",
    [
        "",
        VALID_UUID.upper(),
        "3f2b8c1e-5d4a-1b7e-9c10-0a1b2c3d4e5f",  # version 1
        "3f2b8c1e-5d4a-4b7e-7c10-0a1b2c3d4e5f",  # bad variant
        "3f2b8c1e5d4a4b7e9c100a1b2c3d4e5f",  # no dashes
        VALID_UUID + "\n",
        " " + VALID_UUID,
    ],
)
def test_uuid_v4_rejects_other_forms(value: str) -> None:
    assert not ids.is_valid_tx_id(value)
    assert not ids.is_valid_correlation_id(value)


def test_generated_uuids_are_valid_and_unique() -> None:
    first, second = ids.generate_tx_id(), ids.generate_tx_id()
    assert ids.is_valid_tx_id(first)
    assert first != second
    assert ids.is_valid_correlation_id(ids.generate_correlation_id())


def test_batch_id_format() -> None:
    assert ids.is_valid_batch_id(ids.generate_batch_id())
    assert ids.is_valid_batch_id("b-0123456789ab")
    for bad in ["b-0123456789AB", "b-0123456789a", "b-0123456789abc", "x-0123456789ab", ""]:
        assert not ids.is_valid_batch_id(bad)


def test_chunk_id_format() -> None:
    assert ids.generate_chunk_id(1) == "c-0001"
    assert ids.is_valid_chunk_id("c-9999")
    for bad in ["c-001", "c-00001", "c-00a1", "k-0001"]:
        assert not ids.is_valid_chunk_id(bad)


@pytest.mark.parametrize("index", [-1, 100000])
def test_chunk_id_rejects_out_of_range_index(index: int) -> None:
    with pytest.raises(ValueError, match="index"):
        ids.generate_chunk_id(index)


def test_batch_tx_id_format() -> None:
    batch_id = "b-0123456789ab"
    tx_id = ids.generate_batch_tx_id(batch_id, 42)
    assert tx_id == "b-0123456789ab-00042"
    assert ids.is_valid_batch_tx_id(tx_id)
    for bad in [
        "b-0123456789ab-0042",
        "b-0123456789ab-000042",
        "b-0123456789ab",
        "0123456789ab-00042",
    ]:
        assert not ids.is_valid_batch_tx_id(bad)


def test_batch_tx_id_rejects_invalid_batch_id_or_index() -> None:
    with pytest.raises(ValueError, match="batch id"):
        ids.generate_batch_tx_id("nope", 1)
    with pytest.raises(ValueError, match="index"):
        ids.generate_batch_tx_id("b-0123456789ab", 100000)


@pytest.mark.parametrize("value", ["abc", "worker-1", "a" * 32])
def test_worker_id_valid(value: str) -> None:
    assert ids.is_valid_worker_id(value)


@pytest.mark.parametrize("value", ["ab", "a" * 33, "Worker", "work_er", "wor ker", "wörker", "abc\n"])
def test_worker_id_invalid(value: str) -> None:
    assert not ids.is_valid_worker_id(value)
