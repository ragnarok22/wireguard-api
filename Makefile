UV ?= uv
IMAGE ?= wireguard-api:smoke
PREVIOUS_IMAGE ?= wireguard-api:baseline-0.4.2

.PHONY: install format format-check lint typecheck run test coverage check deployment-check bootstrap-check lifecycle-check

install:
	$(UV) sync --locked

format:
	$(UV) run --locked ruff format .
	$(UV) run --locked ruff check . --fix

format-check:
	$(UV) run --locked ruff format --check .

lint:
	$(UV) run --locked ruff check .

typecheck:
	$(UV) run --locked ruff check --select ANN *.py scripts/release_metadata.py
	$(UV) run --locked ty check

run:
	$(UV) run --locked uvicorn api:create_app --factory --host 127.0.0.1 --port 8008 --reload --no-access-log

test:
	$(UV) run --locked pytest

coverage:
	$(UV) run --locked pytest --cov --cov-report=term-missing --cov-report=xml

check: lint format-check typecheck test

deployment-check:
	sh -n service_run
	API_TOKEN=deployment-check-token SERVER_ENDPOINT=node.example.org:51820 docker compose --env-file /dev/null config --quiet
	docker build --check .

bootstrap-check:
	python3 -m scripts.smoke_bootstrap "$(IMAGE)"

lifecycle-check:
	python3 -m scripts.smoke_lifecycle "$(IMAGE)" "$(PREVIOUS_IMAGE)"
