from __future__ import annotations

import io

import pytest

from dissect.fat.base import FAT
from dissect.fat.c_fat import c_fat
from dissect.fat.exception import ClusterChainLoopError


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


@pytest.mark.parametrize("bits", [16, 28, 32])
@pytest.mark.parametrize(
    "entries",
    [
        pytest.param({2: 2}, id="to-itself"),
        pytest.param({2: 3, 3: 4, 4: 5, 5: 3}, id="to-an-earlier-cluster"),
        pytest.param({**{cluster: cluster + 1 for cluster in range(2, 3000)}, 3000: 1000}, id="long"),
    ],
)
def test_fat_chain_loop(entries: dict[int, int], bits: int) -> None:
    """Test that a cluster chain that loops is an error, and is not followed forever."""
    values = [entries.get(cluster, 0) for cluster in range(4096)]
    buf = (c_fat.uint16 if bits == 16 else c_fat.uint32)[4096].dumps(values)
    fat = FAT(io.BytesIO(buf), len(buf), bits)

    with pytest.raises(ClusterChainLoopError, match="Cluster chain from cluster 2 loops"):
        list(fat.chain(2))
