# Portfolio engineering review

Baseline main commit a8e5759f64fcb3d7aef2ea2461d52c0594efa412: independently reran
452 passing tests. The original GitHub Actions run failed at runner setup because the specified
OSV action version could not be resolved. Replaced that reference with a direct pip-audit
command; the revised hosted workflow is not yet verified.

## Correlation remediation

Prevented multi-user alerts from bridging unrelated identities, made the fallback grouping key
rule-specific, linked explicit shared source evidence, and bounded the complete correlated
episode rather than permitting unbounded transitive chains. Selected 30 minutes from the
development dataset (15, 30, 60, 120, and 240 minutes compared; 30 minutes tied 60 minutes at
40/42 pure complete scenarios before full replay).

Replayed the existing dev and previously published held-out synthetic datasets. This is
a regression comparison, not a fresh blind adversary benchmark.

| Metric | Baseline | Revised |
|---|---:|---:|
| Development grouping accuracy | 61.9% | 95.2% |
| Historical held-out grouping accuracy | 31.7% | 70.7% |
| Held-out groups mixing scenarios | 11 | 6 |
| Held-out sequence recall | 97.6% | 97.6% |
| Held-out sequence precision | 68.3% | 68.3% |
| Held-out F1 | 80.4% | 80.4% |
| Hard-benign sequence FPR | 38.0% | 38.0% |
| Automated tests | 452 | 455 |
| Code coverage (backend lines) | 87.12% | 87.19% |

The alert-level precision target and hard-benign false-positive target remain unmet. The change
improves incident grouping, not base detection accuracy. Rule tuning should use separately
sourced legitimate authentication and network context, not labels from the evaluation set.

Evidence: [evaluation summary](../evidence/portfolio-audit/evaluation_summary.json),
[correlation results](../evidence/portfolio-audit/correlation_results.json),
[JUnit](../evidence/portfolio-audit/test_results.xml).
Ruff passed. Local tests used the installed review environment rather than an exact recreation
of every original dependency pin. No live Wazuh/OpenSearch/Kafka, cloud, or forensic image
integration was validated. Use the historical baseline report for the original evaluation and
the linked audit files for the revision.

## Resume-ready wording

Implemented a simulation-validated SOC detection and response platform with 101 executable
rules, 30 threat hunts, 22 response workflows and 455 passing tests; improved incident grouping
accuracy from 31.7% to 70.7% on the same synthetic regression dataset while preserving 97.6%
scenario recall. Do not describe these as production metrics.
