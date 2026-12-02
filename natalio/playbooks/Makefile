PYTHON ?= python
export PYTHONPATH := ../..
.PHONY: install build test clean package profile
install:
	$(PYTHON) -m pip install -r ../requirements.txt
build:
	pyb
test:
	$(PYTHON) -m pytest -ra ../tests/test_playbooks.py --cov=security_backend --cov-report=term-missing
package: build
clean:
	$(PYTHON) -c "import shutil; shutil.rmtree('target', ignore_errors=True)"
profile:
	$(PYTHON) ../profile_service.py playbooks
