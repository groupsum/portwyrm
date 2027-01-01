"""Compare packaged UI files byte-for-byte with the clean Vite output."""

import argparse
import tarfile
import zipfile
from importlib.resources import files
from pathlib import Path


def check(dist: Path, installed: bool = False) -> None:
    prefix = "portwyrm/uix/static/"
    root = Path("src") / prefix
    expected = {
        p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()
    }
    if not expected.get("index.html"):
        raise ValueError("Missing compiled UI")
    (wheel,) = dist.glob("portwyrm-*.whl")
    (source,) = dist.glob("portwyrm-*.tar.gz")
    with zipfile.ZipFile(wheel) as archive:
        bundled = {
            name.removeprefix(prefix): archive.read(name)
            for name in archive.namelist()
            if name.startswith(prefix) and not name.endswith("/")
        }
        if bundled != expected:
            raise ValueError("Wheel UI differs from Vite output")
    with tarfile.open(source) as archive:
        base = source.name.removesuffix(".tar.gz") + "/src/" + prefix
        bundled = {
            m.name.removeprefix(base): archive.extractfile(m).read()
            for m in archive
            if m.isfile() and m.name.startswith(base)
        }
        if bundled != expected:
            raise ValueError("Source distribution UI differs from Vite output")
    if installed:
        static = files("portwyrm.uix").joinpath("static")
        for name, content in expected.items():
            if static.joinpath(name).read_bytes() != content:
                raise ValueError(f"Installed UI differs at {name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path)
    parser.add_argument("--installed", action="store_true")
    args = parser.parse_args()
    check(args.dist, args.installed)
