# ADR 0005: Correlation rules over re-injected detection events

Status: accepted

## Context
Multi-source correlation should reuse the same rule machinery and tests.

## Decision
Each new non-duplicate alert becomes an NCSE detection event that category J rules consume.

## Consequences
One engine, one DSL, testable J rules; duplicates cannot inflate correlation. Cost: J rules depend on entity attribution quality.
