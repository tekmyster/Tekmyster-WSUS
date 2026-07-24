PYTHON ?= python3

.PHONY: setup dev test test-unit test-contract test-integration test-postgresql test-protocol test-replay test-differential test-property test-golden test-powershell lint format-check typecheck security migrate database-copy capture-import capture-export replay differential protocol-report experiment docs clean

setup:
	$(PYTHON) -m pip install --requirement requirements-dev.txt

dev:
	@test -n "$$WSUS_RESEARCH_ADMIN_TOKEN" || (echo "WSUS_RESEARCH_ADMIN_TOKEN is required" && exit 2)
	$(PYTHON) -m wsus_research_server --host 127.0.0.1 --port 8080 --admin-host 127.0.0.1 --admin-port 8081 --allowed-client 127.0.0.1

test: lint typecheck test-unit

test-unit:
	$(PYTHON) -m unittest discover -s tests

test-contract:
	$(PYTHON) -m unittest tests.test_server.WSUSResearchServerTests

test-integration:
	$(PYTHON) -m unittest discover -s tests

test-postgresql:
	@test -n "$$WSUS_RESEARCH_TEST_POSTGRES_URL" || (echo "WSUS_RESEARCH_TEST_POSTGRES_URL is required" && exit 2)
	$(PYTHON) -m pytest -q tests/test_postgresql.py

test-powershell:
	pwsh -NoLogo -NoProfile -Command "Invoke-Pester -Path './powershell/tests' -CI"

test-protocol:
	$(PYTHON) -m unittest tests.test_server.OfflineCatalogProtocolTests

test-replay:
	$(PYTHON) -m unittest tests.test_server.WSUSResearchServerTests.test_capture_bundle_validation_import_and_strict_replay

test-differential:
	$(PYTHON) -m unittest tests.test_server.WSUSResearchServerTests.test_capture_bundle_validation_import_and_strict_replay

test-property:
	$(PYTHON) -m unittest tests.test_properties

test-golden:
	$(PYTHON) -m unittest tests.test_server.OfflineCatalogProtocolTests.test_catalog_inspection_and_audited_approval_ledger

lint:
	$(PYTHON) -m ruff check wsus_research_server tests scripts/validate_repository.py scripts/import_experiment_management_evidence.py tools/admin_cli.py tools/differential_compare.py tools/update_kb_screenshots.py
	$(PYTHON) -m ruff format --check wsus_research_server tests scripts/validate_repository.py scripts/import_experiment_management_evidence.py tools/admin_cli.py tools/differential_compare.py tools/update_kb_screenshots.py
	$(PYTHON) scripts/validate_repository.py

format-check:
	$(PYTHON) -m ruff format --check wsus_research_server tests scripts/validate_repository.py scripts/import_experiment_management_evidence.py tools/admin_cli.py tools/differential_compare.py tools/update_kb_screenshots.py

typecheck:
	$(PYTHON) -m mypy wsus_research_server

security:
	$(PYTHON) -m pip check
	$(PYTHON) -m pip_audit --requirement requirements.txt

migrate:
	@test -n "$$WSUS_RESEARCH_DATABASE_URL" || (echo "WSUS_RESEARCH_DATABASE_URL is required" && exit 2)
	$(PYTHON) -m alembic -c alembic.ini upgrade head

database-copy:
	@test -n "$(SOURCE_DB)" || (echo "SOURCE_DB is required" && exit 2)
	@test -n "$$WSUS_RESEARCH_DATABASE_URL" || (echo "WSUS_RESEARCH_DATABASE_URL is required" && exit 2)
	$(PYTHON) tools/migrate_database.py --source "$(SOURCE_DB)" $(if $(REPLACE),--replace)

capture-import:
	@test -n "$(BUNDLE_FILE)" || (echo "BUNDLE_FILE is required" && exit 2)
	$(PYTHON) tools/admin_cli.py post /api/v1/capture-bundles/import --file "$(BUNDLE_FILE)"

capture-export:
	@test -n "$(CAPTURE_ID)" || test -n "$(SESSION_ID)" || (echo "CAPTURE_ID or SESSION_ID is required" && exit 2)
	@if test -n "$(CAPTURE_ID)"; then $(PYTHON) tools/admin_cli.py get "/api/v1/capture-bundles/export?capture_id=$(CAPTURE_ID)"; else $(PYTHON) tools/admin_cli.py get "/api/v1/capture-bundles/export?session_id=$(SESSION_ID)"; fi

replay:
	@test -n "$(REPLAY_FILE)" || (echo "REPLAY_FILE is required" && exit 2)
	$(PYTHON) tools/admin_cli.py post /api/v1/replay/strict-session --file "$(REPLAY_FILE)"

differential:
	@test -n "$(LEFT_BUNDLE)" || (echo "LEFT_BUNDLE is required" && exit 2)
	@test -n "$(RIGHT_BUNDLE)" || (echo "RIGHT_BUNDLE is required" && exit 2)
	$(PYTHON) tools/differential_compare.py "$(LEFT_BUNDLE)" "$(RIGHT_BUNDLE)" $(if $(JSON_OUTPUT),--json-output "$(JSON_OUTPUT)") $(if $(REPORT_OUTPUT),--report-output "$(REPORT_OUTPUT)")

protocol-report:
	$(PYTHON) scripts/validate_repository.py
	@echo "docs/PROTOCOL_STATUS.md"

experiment:
	@test -n "$(EXPERIMENT_FILE)" || (echo "EXPERIMENT_FILE is required" && exit 2)
	$(PYTHON) tools/admin_cli.py post /api/v1/experiments --file "$(EXPERIMENT_FILE)"

docs:
	$(PYTHON) scripts/validate_repository.py

clean:
	$(PYTHON) -c "from pathlib import Path; import shutil; [shutil.rmtree(p) for p in Path('.').rglob('__pycache__') if p.is_dir()]"
