.PHONY: install test lint types check build clean

install:
	pip install -e ".[dev]"

test:
	pytest -q

lint:
	ruff check hdw tests examples
	ruff format --check hdw tests examples

types:
	mypy hdw

check: lint types test
	hdw selftest

build:
	python -m build
	python -m twine check dist/*

clean:
	rm -rf dist build .pytest_cache .ruff_cache .mypy_cache
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
