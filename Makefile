# CyberOps Nexus command runner. Exit codes: 0 ok, 1 failure, 2 BLOCKED (missing container runtime etc.).
PY ?= python3
.PHONY: doctor bootstrap sim-up seed demo local-up soc-up ingest detect correlate hunt run-scenarios investigate \
        response-demo test test-detections test-correlation test-security test-integration test-e2e lint security-check \
        evaluate benchmark evidence report backup restore-demo down teardown package serve

doctor:            ## environment + dependency check
	$(PY) cli/nexus.py doctor
bootstrap:         ## install Python dependencies (pinned)
	$(PY) -m pip install -r requirements.lock
sim-up: serve      ## simulation profile = API + dashboard on 127.0.0.1:8080
serve:
	$(PY) cli/nexus.py serve --port 8080
seed:              ## generate dev + held-out datasets (labels stored separately)
	$(PY) cli/nexus.py seed
demo:              ## mandatory end-to-end demonstration incl. failure/rollback path
	$(PY) cli/nexus.py demo
local-up:          ## Local Core profile (requires Podman/Docker; exits 2 = BLOCKED otherwise)
	$(PY) cli/nexus.py containers up --profile local_core
soc-up:            ## Local SOC profile (Wazuh/OpenSearch/Kafka...; NOT_RUN in this build)
	$(PY) cli/nexus.py containers up --profile local_soc
ingest:
	$(PY) cli/nexus.py pipeline ingest
detect:
	$(PY) cli/nexus.py pipeline detect
correlate:
	$(PY) cli/nexus.py pipeline correlate
hunt:
	$(PY) cli/nexus.py hunt
run-scenarios investigate response-demo evaluate:  ## full evaluation: scenarios, responses, DFIR cases, hunts, charts, evidence run
	$(PY) evaluation/run_evaluation.py
benchmark: evaluate
test:
	$(PY) -m pytest -q -p no:warnings --junitxml=reports/test_results.xml --cov=backend --cov-report=json:reports/coverage_report.json --cov-report=term
test-detections:
	$(PY) -m pytest -q tests/detection
test-correlation:
	$(PY) -m pytest -q tests/correlation
test-security:
	$(PY) -m pytest -q tests/security
test-integration:
	$(PY) -m pytest -q tests/integration tests/response tests/forensics
test-e2e:
	$(PY) -m pytest -q tests/e2e
lint:
	ruff check .
security-check:    ## SAST + dependency/secret checks that are available locally; unavailable tools FAIL, never pass silently
	bandit -q -r backend -f json -o reports/bandit_report.json && echo "bandit: ok"
	@command -v gitleaks >/dev/null || { echo "gitleaks: NOT AVAILABLE (BLOCKED)"; exit 2; }
	gitleaks detect --no-git -s . -v
evidence: test evaluate report
report:
	$(PY) scripts/export_sigma.py && $(PY) scripts/gen_docs.py
backup:
	$(PY) cli/nexus.py backup
restore-demo:
	$(PY) cli/nexus.py backup --restore
down teardown:     ## affects only the project-scoped compose project 'cyberops-nexus'
	-$(PY) cli/nexus.py containers down
	rm -rf evaluation/work reports/backup
package:
	$(PY) cli/nexus.py package
