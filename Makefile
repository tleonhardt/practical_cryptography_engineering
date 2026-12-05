.PHONY: install check build test docs-test docs

install:
	uv sync --locked
	uv run --locked prek install

check:
	uv lock --check
	uv run --locked prek run --all-files --show-diff-on-failure

build:
	cmake -S . -B build
	cmake --build build --parallel

test: build
	uv run --locked pytest

docs-test:
	uv run --locked zensical build --clean --strict

docs:
	uv run --locked zensical serve --open
