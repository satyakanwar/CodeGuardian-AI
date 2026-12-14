---
title: CWE-78 OS Command Injection
cwe: [CWE-78]
owasp: [A03]
url: https://cwe.mitre.org/data/definitions/78.html
---
# CWE-78: OS Command Injection
## What it is
External input becomes part of a command that is interpreted by a shell (`shell=True`, `os.system`, `os.popen`). Shell metacharacters such as `;`, `&&` or backticks let an attacker run additional commands.
## Impact
Full command execution with the privileges of the application process: data theft, lateral movement, persistence.
## How to fix
Call programs with an argument list and `shell=False` (the default for `subprocess.run`). Validate inputs against strict formats (for example parse an IP address with `ipaddress.ip_address`). Avoid invoking shells entirely where a library function exists.
## How to verify a finding
Check whether any part of the command string is non-constant and whether a shell interprets it. A list of arguments without a shell is not command injection, although argument injection can still matter if options are attacker controlled.
