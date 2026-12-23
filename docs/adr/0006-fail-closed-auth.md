# ADR 0006: Fail-closed authentication outside simulation

Status: accepted

## Context
Keycloak could not be run, so OIDC validation could not be tested.

## Decision
Simulation tokens only in the simulation profile; every other profile returns 503.

## Consequences
No untested auth path ships as 'working'. Cost: live profiles unusable until OIDC is implemented.
