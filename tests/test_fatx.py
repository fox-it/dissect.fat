from __future__ import annotations

import datetime
import gzip
import hashlib
import io

from dissect.fat.base import FAT, FatType
from dissect.fat.c_fat import c_fat
from dissect.fat.c_fatx import c_fatx
from dissect.fat.fatx import FATX
from tests._util import absolute_path


def test_fatx() -> None:
    with gzip.open(absolute_path("_data/fatx_c.bin.gz"), "rb") as fh:
        fs = FATX(fh)

        assert fs.type == FatType.FATX
        assert fs.volume_label == ""
        assert fs.volume_id == "d032e"
        assert fs.cluster_size == 16384

        assert fs.root.is_directory()
        assert fs.root.name == ""
        assert fs.root.ctime == datetime.datetime(2000, 1, 1, 0, 0, tzinfo=datetime.timezone.utc)
        assert fs.root.atime == datetime.datetime(2000, 1, 1, 0, 0, tzinfo=datetime.timezone.utc)
        assert fs.root.mtime == datetime.datetime(2000, 1, 1, 0, 0, tzinfo=datetime.timezone.utc)

        entries_map = {e.name: e for e in fs.root.iterdir()}

        assert set(entries_map.keys()) == {"xboxdash.xbe"}

        file1 = entries_map["xboxdash.xbe"]
        assert not file1.is_directory()
        assert file1.size == 1916928
        assert file1.ctime == datetime.datetime(2026, 5, 16, 9, 25, 8, tzinfo=datetime.timezone.utc)
        assert file1.atime == datetime.datetime(2026, 5, 16, 9, 25, 8, tzinfo=datetime.timezone.utc)
        assert file1.mtime == datetime.datetime(2026, 5, 16, 9, 25, 8, tzinfo=datetime.timezone.utc)

        assert (
            hashlib.sha256(file1.open().read()).hexdigest()
            == "d004c3867a890dd0190e3fede692f0b4f85a3e8e8f44a67a3add62a8e253c5e2"
        )


def test_fatx_subdirectory() -> None:
    """Test that the entries of a subdirectory are found, although FATX stores a size of 0 for directories."""
    fh = io.BytesIO(gzip.decompress(absolute_path("_data/fatx_c.bin.gz").read_bytes()))
    fs = FATX(fh)
    root_offset = fs.data.offset + (fs.root.cluster - 1) * fs.cluster_size

    # Add the directory "subdir" in the first free cluster, with a copy of the root's xboxdash.xbe entry in it
    subdir_cluster = 119
    assert fs.fat.get(subdir_cluster) == FAT.FREE_CLUSTER

    fh.seek(root_offset)
    dirent = c_fatx.DIRENT(fh)
    fh.seek(fs.data.offset + (subdir_cluster - 1) * fs.cluster_size)
    fh.write(bytes(dirent))

    dirent.FileNameLength = 6
    dirent.FileAttributes = c_fat.FAT_DIRENT_ATTR_DIRECTORY
    dirent.FileName = list(b"subdir".ljust(42, b"\x00"))
    dirent.FirstCluster = subdir_cluster
    dirent.FileSize = 0
    fh.seek(root_offset + len(c_fatx.DIRENT))
    fh.write(bytes(dirent))

    fh.seek(c_fatx.FAT_METADATA_BLOCK_SIZE + subdir_cluster * 2)
    fh.write(c_fatx.uint16.dumps(0xFFFF))

    fs = FATX(fh)
    assert fs.get("subdir").listdir() == ["xboxdash.xbe"]
    assert fs.get("subdir/xboxdash.xbe").size == 1916928
