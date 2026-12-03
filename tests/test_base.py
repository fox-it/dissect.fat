from __future__ import annotations

import io

import pytest

from dissect.fat.base import FAT
from dissect.fat.c_fat import c_fat


@pytest.mark.parametrize(
    ("reserved", "expected"),
    [
        (2, [(0, 3), (5, 1)]),
        (1, [(1, 3), (6, 1)]),
    ],
)
def test_fat_runlist(reserved: int, expected: list[tuple[int, int]]) -> None:
    """Test that consecutive clusters in a cluster chain are combined into one run."""
    # The chain 2 -> 3 -> 4 -> 7
    buf = c_fat.uint16[8].dumps([0xFFF8, 0xFFFF, 3, 4, 7, 0, 0, 0xFFFF])
    fat = FAT(io.BytesIO(buf), len(buf), 16)

    assert list(fat.runlist(2, reserved=reserved)) == expected
