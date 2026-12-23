# ADR 0001: Original detection engine instead of SIEM-native rules

Status: accepted

## Context
The project must demonstrate original engineering and run without heavyweight infrastructure.

## Decision
Implement a stateful Python engine with a small condition DSL; export the portable subset to Sigma.

## Consequences
Full control over windows, lateness, dedup and correlation; testable in-process. Cost: no SIEM-scale performance; 82 rules are not Sigma-portable.
