.PHONY: install lint typecheck test validate

install:
	uv sync --dev --python 3.11

lint:
	uv run ruff check .

typecheck:
	uv run mypy src tests

test:
	uv run pytest

validate: lint typecheck test
