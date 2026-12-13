.PHONY: help install test lint audit security run-admin run-public hash

help:
	@echo "install    install dev dependencies (hash-locked)"
	@echo "test       run the test suite"
	@echo "lint       run ruff"
	@echo "audit      audit runtime dependencies"
	@echo "security   run ruff security rules and bandit"
	@echo "run-public run the public app on 127.0.0.1:8000"
	@echo "run-admin  run the admin app on 127.0.0.1:8001 (requires ADMIN_* env)"
	@echo "hash       generate an ADMIN_PASSWORD_HASH"

install:
	python -m pip install --require-hashes -r requirements-dev.txt

test:
	pytest -q

lint:
	ruff check app tests

audit:
	pip-audit -r requirements.txt

security:
	ruff check app --select S
	bandit -q -r app -ll

run-public:
	DATA_DIR=./data uvicorn app.serve_public:app --host 127.0.0.1 --port 8000 --reload

run-admin:
	DATA_DIR=./data uvicorn app.serve_admin:app --host 127.0.0.1 --port 8001 --reload

hash:
	python -m app.passwords
