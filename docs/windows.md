# Running natively on Windows

`.\cg.cmd setup` creates `.venv`, installs the pinned Windows lock file (`requirements\dev-windows.txt`) and downloads
`gitleaks.exe` 8.30.0 into `.tools\bin`, checking its SHA-256. It then runs `npm ci` and creates `.env`. The other commands put
`.venv\Scripts` and `.tools\bin` on `PATH` for their own process only.

What is different on Windows:
- **Git** runs with Windows' null device (`nul`) instead of `/dev/null`.
- **Child processes** get a scrubbed environment that keeps only what Windows needs (`SYSTEMROOT`, `TEMP` and similar).
- **Analysers** are started from worker threads, which works with every asyncio event loop on Windows.
- **Read-only git object files** are removed correctly when workspaces are cleaned up.
- **Local services** bind to `127.0.0.1`, so Windows Firewall does not prompt.

These paths are covered by the automated tests on Linux. **They have not been run on a Windows machine by the authors.** Please report anything that fails.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `running scripts is disabled on this system` | Use `.\cg.cmd ...` (not `.\scripts\cg.ps1`), or run `Set-ExecutionPolicy -Scope Process Bypass` first |
| Which Python is used | Setup prefers 3.12, then 3.13, then the newest installed (`py -3`). It prints the version it chose; 3.14+ works (every dependency has a Windows wheel) but is less tested. To switch: install 3.12, then `.\cg.cmd reset-venv` and `.\cg.cmd setup` |
| A service fails with "address already in use" / WinError 10013 | Windows (Hyper-V) may reserve ports. Run `netsh interface ipv4 show excludedportrange protocol=tcp`. If 8000-8017, 8100-8105 or 8201-8203 are reserved, set other ports with env vars such as `A2A_SCANNER_URL=http://127.0.0.1:9101` and start that service with `--port 9101` |
| High memory use | `.\cg.cmd start` runs 18 Python services (about 2-3 GB of RAM). Close other heavy apps, or use option D (Docker). |
| A scan fails with `semgrep ... failed` | Semgrep's native Windows support is newer than its Linux support. Check `.venv\Scripts\semgrep --version`. If it cannot run, use option C (WSL2) or D (Docker). The gate fails closed, so a broken analyser never lets a PR pass |
| `git` errors about `safe.directory` | Keep the project and `.data` under your user profile (not a network drive) |
| Long path errors during `npm ci` | Enable long paths: `git config --system core.longpaths true` and the *Enable Win32 long paths* policy |
| Antivirus quarantines files in `samples\vulnerable-repo` | They contain deliberately fake credentials and insecure code for testing; add an exclusion for the project folder |
