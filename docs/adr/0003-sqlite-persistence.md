# ADR 0003: SQLite with PostgreSQL-compatible SQL

Status: accepted

## Context
Persistent state is required; PostgreSQL server unavailable.

## Decision
SQLite (WAL) with versioned migrations, parameterised SQL and optimistic locking.

## Consequences
Restart persistence and backup/restore verified. Cost: PostgreSQL port untested; single-writer limits.
