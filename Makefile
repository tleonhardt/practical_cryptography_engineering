.DEFAULT_GOAL := help
.PHONY: help install check build test docs-test docs

help: ## List available make targets
	@awk -F ':.*## ' '/^[a-zA-Z0-9_-]+:.*## / { printf "  %-12s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

install: ## Install the locked Python dependencies and the prek Git hook
	uv sync --locked
	uv run --locked prek install

check: ## Check the lockfile and run all quality hooks
	uv lock --check
	uv run --locked prek run --all-files --show-diff-on-failure

build: ## Configure and compile the C examples
	cmake -S . -B build
	cmake --build build --parallel

test: build ## Build the C examples and run the interoperability tests
	uv run --locked pytest

docs-test: ## Build the documentation in strict mode
	uv run --locked zensical build --clean --strict

docs: ## Serve the documentation locally and open it in a browser
	uv run --locked zensical serve --open
