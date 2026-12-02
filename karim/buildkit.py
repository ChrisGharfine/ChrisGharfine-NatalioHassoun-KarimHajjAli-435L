"""Shared helpers for my three PyBuilder builds (Sprint II, requirement 1).

PyBuilder expects a project's source in one folder. My three services share
code (security, outbox, models, and so on) and live in one repository with
Natalio's and Chris's services, so pointing PyBuilder at the repository root
would package everyone's code into my wheel.

Instead, each build *stages* exactly the modules its service imports into
``staging/src`` inside the service folder, and PyBuilder builds from there.
The module lists in each ``build.py`` were taken from the real import graph
of the service's entry point, so the package contains everything the service
needs and nothing it does not.

The staging folder is a build artifact: it is rebuilt on every run and is
ignored by git, so no source is duplicated in the repository.

:author: Karim Hajj Ali
"""

import shutil
import subprocess
import sys
from pathlib import Path

#: Repository root, two levels above each ``karim/<service>`` folder.
REPO_ROOT = Path(__file__).resolve().parents[1]

#: Runtime dependencies shared by all three services, with the exact pins
#: from ``requirements-karim.txt``.
RUNTIME_DEPENDENCIES = {
    "Flask": "==3.1.3",
    "flask-cors": "==4.0.1",
    "PyJWT": "==2.15.1",
    "psycopg[binary]": "==3.3.6",
    "requests": "==2.34.2",
    "python-dotenv": "==1.2.4",
}

#: Modules every one of my services needs.
COMMON_MODULES = [
    "app_factory", "config", "constants", "db", "models", "serialization",
    "outbox.audit_outbox", "outbox.receipts",
    "resilience.circuit_breaker", "resilience.rate_limit",
    "security.guard", "security.identity", "security.jwt_auth",
]


def stage_sources(service_dir, modules, logger=None):
    """Copy a service's modules into ``staging/src`` for PyBuilder.

    Package ``__init__.py`` files are copied along the way so the packages
    import correctly, but only the listed modules inside them are copied.

    :param service_dir: The ``karim/<service>`` folder.
    :type service_dir: pathlib.Path
    :param modules: Dotted module names to include.
    :type modules: list
    :param logger: PyBuilder logger, defaults to None.
    :type logger: pybuilder.core.Logger, optional
    :return: The staging source folder.
    :rtype: pathlib.Path
    """
    staging = Path(service_dir) / "staging" / "src"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)

    for module in modules:
        parts = module.split(".")
        source = REPO_ROOT.joinpath(*parts).with_suffix(".py")
        if not source.is_file():
            raise FileNotFoundError("module %s not found at %s"
                                    % (module, source))
        target = staging.joinpath(*parts).with_suffix(".py")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        # Bring the package's __init__.py with it.
        for depth in range(1, len(parts)):
            init = REPO_ROOT.joinpath(*parts[:depth], "__init__.py")
            init_target = staging.joinpath(*parts[:depth], "__init__.py")
            if init.is_file() and not init_target.exists():
                shutil.copy2(init, init_target)

    if logger:
        logger.info("Staged %d modules into %s", len(modules), staging)
    return staging


def run_pytest(service_dir, coverage_modules, logger):
    """Run the service's pytest suite with coverage, failing the build on error.

    :param service_dir: The ``karim/<service>`` folder.
    :type service_dir: pathlib.Path
    :param coverage_modules: Modules whose coverage is measured.
    :type coverage_modules: list
    :param logger: PyBuilder logger.
    :type logger: pybuilder.core.Logger
    :raises pybuilder.errors.BuildFailedException: If any test fails.
    :return: ``None``
    :rtype: NoneType
    """
    from pybuilder.errors import BuildFailedException

    reports = Path(service_dir) / "target" / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    command = [sys.executable, "-m", "pytest", "-q",
               "--junitxml=%s" % (reports / "pytest.xml"),
               "--cov-report=term-missing",
               "--cov-report=html:%s" % (reports / "coverage_html")]
    command += ["--cov=%s" % m for m in coverage_modules]

    logger.info("Running: %s", " ".join(command[3:]))
    result = subprocess.run(command, cwd=str(service_dir), text=True,
                            capture_output=True)
    for line in result.stdout.splitlines():
        logger.info(line)
    if result.returncode != 0:
        raise BuildFailedException("pytest failed with exit code %d"
                                   % result.returncode)
