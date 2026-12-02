"""Service-local test and wheel targets used by Make and PyBuilder."""
import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TESTS = {
    "assets": [
        "test_identity_assets.py",
        "test_validation.py",
        "test_api_postgres.py"
    ],
    "threats": [
        "test_validation.py",
        "test_api_postgres.py"
    ],
    "reports": [
        "test_reports.py",
        "test_report_sources.py",
        "test_auth.py"
    ]
}


def dependencies(project):
    for line in (ROOT / "requirements-chris.txt").read_text().splitlines():
        if line and not line.startswith("#"):
            name, version = line.split("==")
            project.depends_on(name, "==" + version)
    project.build_depends_on("pytest")
    project.build_depends_on("pytest-cov")


def test(service):
    out = ROOT / "services" / service / "build"
    out.mkdir(exist_ok=True)
    files = [ROOT / "tests/chris" / name for name in TESTS[service]]
    files.append(ROOT / "tests/chris" / f"test_sprint2_{service}.py")
    subprocess.run([sys.executable, "-m", "pytest", "-q", "--confcutdir=tests/chris", *files,
                    f"--cov=services.{service}", "--cov-report=term-missing",
                    f"--cov-report=xml:{out / 'coverage.xml'}",
                    f"--junitxml={out / 'pytest.xml'}"], cwd=ROOT, check=True)


def package(service):
    out = ROOT / "services" / service / "build"
    stage = out / "package"
    if stage.exists():
        shutil.rmtree(stage)
    for module in (service, "chris_support"):
        origin = ROOT / "services" / module
        target = stage / "services" / module
        target.mkdir(parents=True)
        for path in origin.glob("*.py"):
            if path.name != "build.py":
                shutil.copy2(path, target / path.name)
    if service == "reports":
        for module in ("assets", "threats"):
            target = stage / "services" / module
            target.mkdir()
            shutil.copy2(ROOT / "services" / module / "schemas.py", target)
    pins = [s for s in (ROOT / "requirements-chris.txt").read_text().splitlines() if s and not s.startswith("#")]
    (stage / "pyproject.toml").write_text(
        '[build-system]\nrequires=["setuptools","wheel"]\nbuild-backend="setuptools.build_meta"\n'
        f'[project]\nname="chris-{service}"\nversion="2.0.0"\nauthors=[{{name="Chris Gharfine"}}]\n'
        f'requires-python=">=3.12"\ndependencies={json.dumps(pins)}\n'
        '[tool.setuptools.packages.find]\ninclude=["services*"]\n', encoding="utf-8")
    subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-index",
                    "--no-build-isolation", "-w", str(out / "dist"), str(stage)], check=True)


def clean(service):
    path = ROOT / "services" / service / "build"
    if path.exists():
        shutil.rmtree(path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["test", "package", "clean"])
    parser.add_argument("service", choices=TESTS)
    args = parser.parse_args()
    {"test": test, "package": package, "clean": clean}[args.action](args.service)
