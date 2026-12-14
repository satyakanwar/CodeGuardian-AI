---
title: CWE-95 Eval Injection (code injection)
cwe: [CWE-95, CWE-94]
owasp: [A03]
url: https://cwe.mitre.org/data/definitions/95.html
---
# CWE-95: Eval Injection
## What it is
Untrusted input is passed to `eval()`, `exec()` or `compile()`, so it is executed as program code.
## Impact
Arbitrary code execution inside the application process.
## How to fix
Remove dynamic evaluation. For literals use `ast.literal_eval`; for expressions use a dedicated, sandboxed parser that supports only the needed operations.
## How to verify a finding
Confirm the evaluated value is not a constant and can be influenced by a user, file or network input.
