PY ?= python

.PHONY: install validate convert coverage test test-datasets report all

install:
	$(PY) -m pip install -r requirements.txt

validate:
	sigma check --fail-on-issues rules/
	$(PY) scripts/validate.py

convert:
	$(PY) scripts/convert.py

coverage:
	$(PY) scripts/coverage.py

test:
	$(PY) -m pytest -m "not dataset"

test-datasets:
	$(PY) -m pytest -m dataset

report:
	$(PY) scripts/replay_report.py

all: validate convert coverage test test-datasets
