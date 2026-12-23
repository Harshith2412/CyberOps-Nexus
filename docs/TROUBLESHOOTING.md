# Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `make local-up` exits 2 "BLOCKED" | no Podman/Docker | install a runtime or use the simulation profile |
| API returns 503 `auth_unavailable` | non-simulation profile without OIDC | `NEXUS_PROFILE=simulation` or implement OIDC |
| 401 `unauthenticated` | missing/invalid bearer | use a token from the dashboard selector (simulation) |
| 429 `rate_limited` | >600 req/min per user | back off; adjust `create_app(rate_per_minute=...)` |
| Events missing from alerts | dead-lettered | inspect `dead_letter.jsonl` reasons (`schema_violation`, `parse_error`, ...) |
| Stateful rule ignores an event | older than watermark − 600 s | check `late_rejected`; increase `allowed_lateness` |
| Rule not firing | lifecycle status not executable | `GET /api/v1/detections/{id}`; status must be enabled/monitored/tuned |
| Response request 400 | scope, parameters or justification invalid | read `error.message`; indicator needs confidence ≥80 and active |
| Execute 403 | no/expired/self approval | request a fresh independent approval |
| `import yara` fails | missing libyara wheel | `pip install yara-python` (binary wheels for x86_64/arm64 Linux) |
| Evidence verify MISMATCH | file changed or deleted | treat as incident (NX-I-085); compare custody log |
