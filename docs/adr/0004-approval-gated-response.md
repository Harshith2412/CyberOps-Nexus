# ADR 0004: Human-approved, allowlisted response operations

Status: accepted

## Context
Automated containment based on untrusted telemetry is a high-impact risk.

## Decision
Automation may only create requests with dry runs; independent approval with TTL; independent postcondition verification; rollback or escalation by operation policy.

## Consequences
Malicious alerts cannot cause actions; slower response than fully automatic SOAR.
