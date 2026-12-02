from __future__ import annotations

import datetime
import gzip
import io

import pytest

from dissect.fat.base import FatType
from dissect.fat.c_exfat import c_exfat
from dissect.fat.exception import InvalidBootSector
from dissect.fat.exfat import ExFAT, validate_boot_sector
from tests._util import absolute_path


def test_exfat_4m() -> None:
    with absolute_path("_data/exfat4m.bin").open("rb") as fh:
        fs = ExFAT(fh)

        assert fs.type == FatType.EXFAT
        assert fs.checksum == 0x89266CBE

        assert fs.volume_label == ""
        assert fs.cluster_size == 4096
        assert fs.volume_id == "e79529bb"
        assert fs.root.name == ""

        root = fs.get("/")
        dir_list = sorted(root.listdir())
        assert dir_list == [
            "$ALLOC_BITMAP",
            "$UPCASE_TABLE",
            "file.txt",
            "subdir",
        ]
        assert dir_list == sorted(fs.root.listdir())
        assert root.is_directory()

        dir = fs.get("subdir")
        assert dir.is_directory()
        assert sorted(dir.listdir()) == ["sub.txt"]

        file = fs.get("subdir/sub.txt")
        assert not file.is_directory()
        assert file.size == 0
        assert file.cluster == 0
        assert len(file.open().read()) == file.size


def test_exfat() -> None:
    with absolute_path("_data/exfat.bin").open("rb") as fh:
        fs = ExFAT(fh)

        assert fs.type == FatType.EXFAT
        assert fs.checksum == 0xF3AFC687

        assert fs.volume_label == "THESIS"
        assert fs.cluster_size == 512
        assert fs.volume_id == "6859a296"
        assert fs.root.name == ""

        root = fs.get("/")
        dir_list = sorted(root.listdir())
        assert dir_list == [
            "$ALLOC_BITMAP",
            "$UPCASE_TABLE",
            "System Volume Information",
            "cat.jpg",
            "directory",
            "find_me.txt",
        ]
        assert dir_list == sorted(fs.root.listdir())
        assert root.is_directory()
        assert root.mtime == datetime.datetime(1980, 1, 1, 0, 0)  # noqa: DTZ001
        assert root.atime == datetime.datetime(1980, 1, 1, 0, 0)  # noqa: DTZ001
        assert root.ctime == datetime.datetime(1980, 1, 1, 0, 0)  # noqa: DTZ001

        dir = fs.get("directory")
        assert dir.is_directory()
        assert sorted(dir.listdir()) == ["putty.exe"]
        assert dir.mtime == datetime.datetime(
            2019, 4, 17, 10, 32, 42, tzinfo=datetime.timezone(datetime.timedelta(seconds=7200))
        )
        assert dir.atime == datetime.datetime(
            2019, 4, 17, 10, 56, 22, tzinfo=datetime.timezone(datetime.timedelta(seconds=7200))
        )
        assert dir.ctime == datetime.datetime(
            2019, 4, 17, 10, 56, 23, 310000, tzinfo=datetime.timezone(datetime.timedelta(seconds=7200))
        )

        file = fs.get("directory/putty.exe")
        assert not file.is_directory()
        assert file.size == 454657
        assert file.cluster == 195
        assert file.mtime == datetime.datetime(
            2019, 3, 21, 14, 52, tzinfo=datetime.timezone(datetime.timedelta(seconds=7200))
        )
        assert file.atime == datetime.datetime(
            2019, 4, 17, 10, 56, 28, tzinfo=datetime.timezone(datetime.timedelta(seconds=7200))
        )
        assert file.ctime == datetime.datetime(
            2019, 4, 17, 10, 56, 28, 130000, tzinfo=datetime.timezone(datetime.timedelta(seconds=7200))
        )
        assert len(file.open().read()) == file.size


@pytest.mark.parametrize(
    ("path", "checksum", "volume_label", "volume_id", "sector_size", "cluster_size"),
    [
        ("_data/exfat_4k_sector.bin.gz", 0xC23FB9BC, "SECT4K", "6f7ee4ee", 4096, 4096),
        ("_data/exfat_32m_cluster.bin.gz", 0x832881AD, "CLUS32M", "6feee534", 512, 32 * 1024 * 1024),
    ],
    ids=["4k_sector", "32m_cluster"],
)
def test_exfat_geometry(
    path: str,
    checksum: int,
    volume_label: str,
    volume_id: str,
    sector_size: int,
    cluster_size: int,
) -> None:
    """Test volumes made by mkfs.exfat with the largest sector size and the largest cluster size."""
    with gzip.open(absolute_path(path), "rb") as fh:
        fs = ExFAT(fh)

        assert fs.checksum == checksum
        assert fs.volume_label == volume_label
        assert fs.volume_id == volume_id
        assert fs.sector_size == sector_size
        assert fs.cluster_size == cluster_size
        assert sorted(fs.root.listdir()) == ["$ALLOC_BITMAP", "$UPCASE_TABLE"]


def test_exfat_volume_label_not_first() -> None:
    """Test that the volume label is found when it is not the first entry in the root directory."""
    fh = io.BytesIO(gzip.decompress(absolute_path("_data/exfat_4k_sector.bin.gz").read_bytes()))
    fs = ExFAT(fh)
    root_offset = fs.boot_sector.ClusterHeapOffset * fs.sector_size + (fs.root.cluster - 2) * fs.cluster_size

    # mkfs.exfat writes the volume label, an unused entry and the allocation bitmap, swap the first and the last
    fh.seek(root_offset)
    label, unused, bitmap = c_exfat.DIRENT[3](fh)
    assert label.EntryType == c_exfat.EXFAT_DIRENT_TYPE_VOLUME_LABEL
    assert bitmap.EntryType == c_exfat.EXFAT_DIRENT_TYPE_ALLOC_BITMAP

    fh.seek(root_offset)
    fh.write(bytes(bitmap) + bytes(unused) + bytes(label))

    assert ExFAT(fh).volume_label == "SECT4K"


def test_exfat_max_cluster_count() -> None:
    """Test that the largest ClusterCount allowed by the specification is valid."""
    with gzip.open(absolute_path("_data/exfat_4k_sector.bin.gz"), "rb") as fh:
        boot_sector = c_exfat.BOOT_SECTOR(fh)

    boot_sector.ClusterCount = 0xFFFFFFF5
    validate_boot_sector(boot_sector)


@pytest.mark.parametrize(
    ("field", "value", "error"),
    [
        ("FatOffset", 0, "Invalid exFAT FatOffset, must be between 24 and 511: 0"),
        ("FatOffset", 512, "Invalid exFAT FatOffset, must be between 24 and 511: 512"),
        ("ClusterCount", 0xFFFFFFF6, "Invalid exFAT ClusterCount, must be at most 0xFFFFFFF5: 0xfffffff6"),
    ],
)
def test_exfat_invalid_boot_sector(field: str, value: int, error: str) -> None:
    """Test that boot sector fields outside the range of the specification are rejected."""
    with gzip.open(absolute_path("_data/exfat_4k_sector.bin.gz"), "rb") as fh:
        boot_sector = c_exfat.BOOT_SECTOR(fh)

    setattr(boot_sector, field, value)
    with pytest.raises(InvalidBootSector) as exc_info:
        validate_boot_sector(boot_sector)

    assert str(exc_info.value) == error
