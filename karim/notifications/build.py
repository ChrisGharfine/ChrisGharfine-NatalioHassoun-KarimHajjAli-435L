"""PyBuilder build for Service 8 (Notification and Alert Management).

Sprint II, requirement 1. Owner: Karim Hajj Ali.

Run from this folder::

    pyb                 clean, test, package (the default)
    pyb pytest          only the tests, with coverage
    pyb publish         build the source and wheel distributions

The tasks, in order:

* clean: delete the previous ``target`` folder.
* prepare: before this runs, the service's modules are staged into
  ``staging/src`` (see ``karim/buildkit.py`` for why).
* pytest: run this service's pytest suite with coverage. A failing test
  fails the whole build, so a broken service can never be packaged.
* package / publish: produce ``target/dist`` with a source
  distribution and a wheel.

:author: Karim Hajj Ali
"""

import sys
from pathlib import Path

from pybuilder.core import Author, before, depends, init, task, use_plugin

SERVICE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SERVICE_DIR.parent))

import buildkit  # noqa: E402

use_plugin("python.core")
use_plugin("python.distutils")

name = "karim-notifications-service"
version = "2.0.0"
summary = "SIRMS Service 8: Notification and Alert Management"
description = ("Notification and Alert Management for the Security Incident Detection and "
               "Response Management System, Sprint II build.")
authors = [Author("Karim Hajj Ali", "")]
license = "Coursework, EECE 435L"
url = "https://github.com/ChrisGharfine/ChrisGharfine-NatalioHassoun-KarimHajjAli-435L"

default_task = ["clean", "pytest", "publish"]

#: Exactly what this service imports, from its entry point down.
MODULES = buildkit.COMMON_MODULES + [
    "apps.notifications_app",
    "services.notifications_api",
    "services.notifications_db",
    "security.service_auth",
    "outbox.provider_outbox",
]

#: What the coverage figure in the build output is measured over.
COVERAGE = [
    "services.notifications_api",
    "services.notifications_db",
    "models",
    "outbox.provider_outbox",
    "app_factory",
]


@init
def set_properties(project):
    """Point PyBuilder at the staged sources and declare dependencies.

    :param project: The PyBuilder project.
    :type project: pybuilder.core.Project
    :return: ``None``
    :rtype: NoneType
    """
    project.set_property("dir_source_main_python", "staging/src")
    project.set_property("distutils_commands", ["sdist", "bdist_wheel"])
    project.set_property("distutils_readme_description", False)
    for package, version_spec in buildkit.RUNTIME_DEPENDENCIES.items():
        project.depends_on(package, version_spec)
    project.build_depends_on("pytest")
    project.build_depends_on("pytest-cov")


@before("prepare")
def stage(project, logger):
    """Copy this service's modules into the staging folder.

    :param project: The PyBuilder project.
    :type project: pybuilder.core.Project
    :param logger: PyBuilder logger.
    :type logger: pybuilder.core.Logger
    :return: ``None``
    :rtype: NoneType
    """
    buildkit.stage_sources(SERVICE_DIR, MODULES, logger)


@task("pytest", description="Run this service's pytest suite with coverage")
@depends("prepare")
def run_tests(project, logger):
    """Run the tests; a failure stops the build before packaging.

    :param project: The PyBuilder project.
    :type project: pybuilder.core.Project
    :param logger: PyBuilder logger.
    :type logger: pybuilder.core.Logger
    :return: ``None``
    :rtype: NoneType
    """
    buildkit.run_pytest(SERVICE_DIR, COVERAGE, logger)
