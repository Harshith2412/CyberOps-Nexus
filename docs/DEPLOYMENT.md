# Deployment

## Profiles and their actual status in this build
| Profile | Status | How to run |
|---|---|---|
| Simulation | **Executed** (all results in RESULTS.md) | `make bootstrap && make demo` / `make serve` |
| Local Core | BLOCKED (no container runtime on build host) | `make local-up` — exits 2 if Podman/Docker missing |
| Local SOC | BLOCKED / NOT_RUN | `make soc-up` |
| Enterprise Lab | NOT_RUN | requires isolated Windows/Linux VMs (see CLOUD_MIGRATION.md) |
| Cloud/Kubernetes | BLOCKED (no authorized cloud account) | see CLOUD_MIGRATION.md |
| Extended DFIR | BLOCKED (Volatility/TSK/CAPE/Ghidra not installed; no images) | — |

## Simulation profile
Prerequisites: Python ≥3.11 (built and tested on 3.12.3), ~1 GB RAM, no network access needed after `pip install`.
```bash
make bootstrap        # pip install -r requirements.lock
make doctor           # dependency + environment check (JSON)
make seed             # writes evaluation/datasets/{dev,heldout}
make demo             # end-to-end demonstration incl. failure/rollback (≈5 s)
make serve            # API + dashboard on http://127.0.0.1:8080 (token selector in the header)
make test             # 452 tests + coverage
make evaluate         # metrics, responses, DFIR cases, hunts, charts, evidence run (≈15 s)
make report           # Sigma export + data-driven docs
make package          # ZIP + SHA-256 + clean-extraction test
```
Configuration: `NEXUS_PROFILE` (default `simulation`). The simulation tokens in `backend/auth/rbac.py` are fictional,
non-secret and rejected in every other profile.

## Container profiles (NOT_RUN)
1. `cp .env.example .env`; pin every `*_TAG` to a release you have verified upstream (tags were intentionally not
   guessed in this build); create `infrastructure/compose/pg_password.txt`.
2. `make local-up` (API, PostgreSQL, Keycloak) or `make soc-up` (adds Kafka, OpenSearch, Fluent Bit, Prometheus, Grafana).
3. Implement OIDC validation (see SECURITY_DESIGN.md "Known gaps") before setting `NEXUS_PROFILE=local_core`; until then
   the API fails closed with 503 by design.
4. Port `backend/storage/db.py` to PostgreSQL (schema is plain SQL; `ON CONFLICT`, `AUTOINCREMENT`→`GENERATED` need review).

## Teardown
`make teardown` removes only the compose project `cyberops-nexus` (with its volumes) and local work directories.
