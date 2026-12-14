---
title: CWE-89 SQL Injection
cwe: [CWE-89]
owasp: [A03]
url: https://cwe.mitre.org/data/definitions/89.html
---
# CWE-89: SQL Injection
## What it is
The application builds an SQL statement by inserting untrusted data into the query text (string formatting, f-strings, concatenation or `%`). An attacker can close the intended literal and append their own SQL.
## Impact
Reading or modifying any data the database account can reach, bypassing authentication checks, and in some engines executing operating-system commands.
## How to fix
Use parameterised queries (placeholders such as `?` or `%s` with a separate parameter tuple) or a query builder/ORM that binds values. Never build identifiers from user input; if a dynamic column or table is required, map the input through an allow-list. Least-privilege database accounts limit damage.
## How to verify a finding
Confirm that a value reaching `execute()` is derived from request data, function parameters or other external input and is concatenated or formatted into the SQL text. Constant strings and values passed through the parameters argument are not vulnerable.
