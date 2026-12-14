---
title: CWE-20 Improper Input Validation
cwe: [CWE-20, CWE-1284]
owasp: [A04]
url: https://cwe.mitre.org/data/definitions/20.html
---
# CWE-20: Improper Input Validation
## What it is
Input is accepted without checking type, range, length or format, so unexpected values (negative quantities, huge limits, malformed identifiers) reach business logic.
## Impact
Business-logic abuse (negative prices or quantities), resource exhaustion, and secondary injection bugs.
## How to fix
Validate at the boundary with explicit rules (ranges, lengths, allow-listed formats) or a schema library such as Pydantic. Reject rather than repair invalid input.
## How to verify a finding
Look for an explicit bounds or format check between reading the value and using it.
