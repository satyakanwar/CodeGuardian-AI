---
title: CWE-22 Path Traversal
cwe: [CWE-22]
owasp: [A01]
url: https://cwe.mitre.org/data/definitions/22.html
---
# CWE-22: Path Traversal
## What it is
A file path is built from external input without ensuring the result stays inside an intended directory. Sequences such as `../` or absolute paths escape the base directory.
## Impact
Reading secrets such as configuration files or keys, overwriting application files, or (with uploads) planting executable content.
## How to fix
Resolve the final path (`Path(base, name).resolve()`) and verify it is inside the resolved base (`is_relative_to`). Prefer generated identifiers over user-supplied file names and keep an allow-list of permitted files.
## How to verify a finding
Confirm the path component is user controlled and that no normalisation and containment check exists before the file operation.
