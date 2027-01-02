"""Exercise release checks without network access or a nested build."""

import io
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("missing", ["wheel", "sdist", None])
def test_ui_distribution_rejects_missing_assets(tmp_path: Path, missing: str | None) -> None:
    prefix = "portwyrm/uix/static/"
    output = tmp_path / "src" / prefix
    (output / "assets").mkdir(parents=True)
    with (
        zipfile.ZipFile(tmp_path / "portwyrm-1.whl", "w") as wheel,
        tarfile.open(tmp_path / "portwyrm-1.tar.gz", "w:gz") as source,
    ):
        for name in ("index.html", "assets/main.js", "assets/main.css"):
            data = name.encode()
            (output / name).write_bytes(data)
            if missing != "wheel" or name != "assets/main.js":
                wheel.writestr(prefix + name, data)
            if missing != "sdist" or name != "assets/main.css":
                entry = tarfile.TarInfo("portwyrm-1/src/" + prefix + name)
                entry.size = len(data)
                source.addfile(entry, io.BytesIO(data))
    result = subprocess.run(
        [sys.executable, "-I", str(ROOT / "scripts/check_ui_distribution.py"), "."],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    if missing:
        assert result.returncode != 0
        assert "UI differs from Vite output" in result.stderr
    else:
        assert result.returncode == 0, result.stderr
