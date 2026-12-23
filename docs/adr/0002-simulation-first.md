# ADR 0002: Deterministic simulation as the primary verified profile

Status: accepted

## Context
No container runtime, VMs or cloud account were available; results must not be fabricated.

## Decision
Seeded simulator emitting native-format raw records through the same ingestion and detection code; labels stored separately; dev/held-out split.

## Consequences
Every number is reproducible; integration status honestly SIMULATED/CONTRACT_TESTED. Cost: synthetic data limits external validity.
