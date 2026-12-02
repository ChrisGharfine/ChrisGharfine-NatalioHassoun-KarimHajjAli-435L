from pathlib import Path
import subprocess
import sys
from pybuilder.core import init, task, use_plugin

use_plugin("core")
name = "natalio-logs"
version = "2.0.0"
default_task = ["package"]
ROOT = Path(__file__).resolve().parents[2]

@init
def configure(project):
    project.set_property("dir_target", "target")
    for dep in ("Flask", "SQLAlchemy", "psycopg", "Flask-JWT-Extended", "cryptography", "pyotp", "sentry-sdk"):
        project.depends_on(dep)

@task
def package(project):
    """Run this service's tests and create its container build-context archive."""
    from zipfile import ZipFile, ZIP_DEFLATED
    subprocess.run([sys.executable, "-m", "pytest", "-ra", "natalio/tests/test_logs.py"], cwd=ROOT, check=True)
    dest = Path(__file__).resolve().parent / "target"
    dest.mkdir(exist_ok=True)
    with ZipFile(dest / "logs-2.0.0.zip", "w", ZIP_DEFLATED) as archive:
        paths = [*ROOT.glob("security_backend/**/*.py"), *ROOT.glob("database/*.sql"),
                 ROOT / "requirements.txt", ROOT / "natalio/requirements.txt",
                 ROOT / "natalio/collector.py", ROOT / "natalio/logs/Dockerfile"]
        for path in paths:
            archive.write(path, path.relative_to(ROOT))
