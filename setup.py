"""Reject incomplete distributions while allowing editable development installs."""

from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py
from setuptools.command.sdist import sdist


def require_ui() -> None:
    root = Path("src/portwyrm/uix/static")
    if not (root / "index.html").is_file() or not all(
        any(root.glob(f"assets/*.{suffix}")) for suffix in ("js", "css")
    ):
        raise RuntimeError("Build the UI first: cd frontend && npm ci && npm run build")


class BuildPy(build_py):
    def run(self):
        if not self.editable_mode:
            require_ui()
        super().run()


class SourceDistribution(sdist):
    def run(self):
        require_ui()
        super().run()


setup(cmdclass={"build_py": BuildPy, "sdist": SourceDistribution})
