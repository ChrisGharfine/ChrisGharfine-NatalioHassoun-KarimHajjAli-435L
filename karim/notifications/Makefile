# Makefile for Service 8 (Notification and Alert Management). Owner: Karim Hajj Ali.
# Sprint II, requirement 1. Run every target from this folder, for example:
#
#   make help        list the targets
#   make test        run the pytest suite
#   make build       full PyBuilder build: clean, test, package
#
# Works on Windows (Git Bash's sh, which make uses here) and on Linux.

SERVICE   := notifications
PORT      := 8008
ROOT      := ../..
PYTHON    ?= $(firstword $(wildcard $(ROOT)/venv/Scripts/python.exe $(ROOT)/venv/bin/python) python3)
PYB       ?= $(firstword $(wildcard $(ROOT)/venv/Scripts/pyb.exe $(ROOT)/venv/bin/pyb) pyb)
ENV_FILE  ?= .env.team
COMPOSE   := docker compose -f ../docker-compose.yml
COVERAGE  := services.notifications_api services.notifications_db models outbox.provider_outbox app_factory

# Stop Git Bash from rewriting values like /api/karim-hajj-ali into
# Windows paths when they are passed to Python.
export MSYS_NO_PATHCONV := 1

.PHONY: help install build test coverage package clean run docker-build docker-run docker-logs docker-stop docker-restart profile

help:  ## List the available targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | sed 's/:.*## /	/' | sort

install:  ## Install runtime, test and build dependencies
	$(PYTHON) -m pip install -r $(ROOT)/requirements-karim.txt pytest pytest-cov pybuilder

build:  ## Full PyBuilder build: clean, stage, test with coverage, package
	$(PYB)

test:  ## Run this service's pytest suite
	$(PYTHON) -m pytest -v

coverage:  ## Run the tests and report line coverage
	$(PYTHON) -m pytest -q $(addprefix --cov=,$(COVERAGE)) --cov-report=term-missing --cov-report=html:target/reports/coverage_html

package:  ## Build the source and wheel distributions into target/dist
	$(PYB) publish

clean:  ## Remove build output, staged sources and caches
	rm -rf target staging .pytest_cache tests/__pycache__ __pycache__ .coverage

run:  ## Start the service locally on its port, using the team env file
	cd $(ROOT) && $(PYTHON) tools/team/run.py --env-file $(ENV_FILE) karim apps/$(SERVICE)_app.py

docker-build:  ## Build this service's Docker image
	$(COMPOSE) build $(SERVICE)

docker-run:  ## Start this service's container in the background
	$(COMPOSE) up -d $(SERVICE)

docker-logs:  ## Show this service's container logs
	$(COMPOSE) logs --tail=50 $(SERVICE)

docker-stop:  ## Stop this service's container
	$(COMPOSE) stop $(SERVICE)

docker-restart:  ## Restart this service's container
	$(COMPOSE) restart $(SERVICE)

profile:  ## Run the CPU, line and memory profiling workload for this service
	cd .. && $(PYTHON) profiling/profile_service.py $(SERVICE)
