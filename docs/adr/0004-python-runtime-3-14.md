# ADR 0004: Python 3.14 runtime

Status: accepted, to be verified on deployment

## Context
The team control accepts the latest Python family; the code is pure Python (standard library `decimal`) plus Powertools.

## Decision
`Runtime: python3.14` on arm64 for all functions and the layer. Local tests and CI run Python 3.13.

## Consequences
A runtime-only difference cannot be excluded until the first deployment. The CLI requires Python 3.11 or later.
