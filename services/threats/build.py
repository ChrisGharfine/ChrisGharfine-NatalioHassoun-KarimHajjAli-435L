"""Sprint II build for Chris Gharfine's threats service."""
import sys
from pathlib import Path

from pybuilder.core import Author, init, task, use_plugin

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools.chris import sprint_build

use_plugin("core")
name = "chris-threats"
version = "2.0.0"
authors = [Author("Chris Gharfine", "")]
default_task = ["test_service", "package_service"]


@init
def configure(project):
    sprint_build.dependencies(project)


@task
def test_service():
    sprint_build.test("threats")


@task
def package_service():
    sprint_build.package("threats")
