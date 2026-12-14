.PHONY: install dev test test-unit test-e2e lint evaluate frontend up down seed-demo deploy-files

PY ?= python3

install:            ## Python deps (incl. analysers) + frontend deps
	$(PY) -m pip install -r requirements/dev.txt && $(PY) -m pip install --no-deps -e .
	cd frontend && npm ci

dev:                ## run all 18 backend services as local processes (no Docker)
	ALLOW_LOCAL_REPOS=true codeguardian dev-up

frontend:           ## Vite dev server on :5173 (proxies /api to :8000)
	cd frontend && npm run dev

seed-demo:          ## create the demo repo + mock PR and fire a signed webhook
	ALLOW_LOCAL_REPOS=true codeguardian seed-demo --webhook

test: lint test-unit test-e2e

test-unit:
	$(PY) -m pytest -q tests/unit tests/integration

test-e2e:
	$(PY) -m pytest -q tests/e2e

lint:
	ruff check src tests
	cd frontend && npx tsc -b

evaluate:
	codeguardian evaluate --out evaluation-results.json

up:                 ## Docker Compose stack (frontend :5173, API gateway :8000, RabbitMQ)
	test -f .env || cp .env.example .env
	docker compose build base
	docker compose up --build -d

deploy-files:       ## regenerate per-service Dockerfiles and docker-compose.yml from the service registry
	$(PY) scripts/generate_deploy.py

down:
	docker compose down
