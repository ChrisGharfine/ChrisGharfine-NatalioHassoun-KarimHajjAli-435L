ROOT := ../..
ifeq ($(OS),Windows_NT)
PYTHON ?= $(abspath $(ROOT)/.venv-chris/Scripts/python.exe)
else
PYTHON ?= python3
endif

.PHONY: install build test package clean profile
install:
	"$(PYTHON)" -m pip install -r $(ROOT)/tools/chris/sprint-requirements.txt
build:
	"$(PYTHON)" -c "from pybuilder.cli import main; raise SystemExit(main())"
test:
	"$(PYTHON)" $(ROOT)/tools/chris/sprint_build.py test $(SERVICE)
package:
	"$(PYTHON)" $(ROOT)/tools/chris/sprint_build.py package $(SERVICE)
clean:
	"$(PYTHON)" $(ROOT)/tools/chris/sprint_build.py clean $(SERVICE)
profile:
	"$(PYTHON)" $(ROOT)/tools/chris/profile_sprint2.py $(SERVICE) build/profile
