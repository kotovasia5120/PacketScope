.DEFAULT_GOAL := test
# Use the interpreter available on the machine/user PATH.
PYTHON ?= python

.PHONY: test serve wheel benchmark check-runtime

check-runtime:
	@$(PYTHON) -c "import sys; sys.exit('PacketScope requires Python 3.11 or newer' if sys.version_info < (3, 11) else 0)"

test: check-runtime
	$(PYTHON) -m unittest discover -s tests -p 'test_*.py' -v

wheel: check-runtime
	SOURCE_DATE_EPOCH=$${SOURCE_DATE_EPOCH:-315532800} $(PYTHON) -m pip wheel --no-deps --no-build-isolation . --wheel-dir dist

benchmark: check-runtime
	$(PYTHON) scripts/benchmark_schema_v2.py --output benchmarks/schema-v2-results.json

serve:
	$(PYTHON) -m packetscope.cli serve --host "$${PACKETSCOPE_HOST:-127.0.0.1}" --port "$${PACKETSCOPE_PORT:-8765}"
