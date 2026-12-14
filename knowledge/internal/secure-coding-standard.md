---
title: CodeGuardian Secure Coding Standard v1 (internal)
cwe: [CWE-89, CWE-78, CWE-798, CWE-22, CWE-502, CWE-327, CWE-20]
owasp: [A01, A02, A03, A07, A08]
---
# Secure Coding Standard (internal, approved)
## Secrets
No credentials in source control. Load secrets from Azure Key Vault through managed identity; rotate any secret that was ever committed.
## Database access
All SQL uses bound parameters. Dynamic identifiers must be mapped through an allow-list.
## Processes
Never invoke a shell with user-influenced data. Use argument lists and validate inputs.
## Files
User input never forms a filesystem path directly. Resolve and check containment, or use generated IDs.
## Serialisation
JSON only for data crossing a trust boundary. `pickle` and full YAML loaders are prohibited for external data.
## Cryptography
Passwords use scrypt/Argon2/bcrypt; tokens use the `secrets` module; TLS verification always on.
## Input validation
Validate every external input at the boundary (type, range, length, format) with a schema.
## Dependencies
Pin versions, audit in CI, and upgrade advisories rated high or critical within 14 days.
