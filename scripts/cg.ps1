<#
  CodeGuardian AI - native Windows helper (Windows PowerShell 5.1 or PowerShell 7).
  Replaces `make` on Windows. Run through the wrapper in the repository root:

      .\cg.cmd setup        one-time: Python venv, dependencies, gitleaks, frontend packages, .env
      .\cg.cmd start        opens the backend and the frontend in two new windows, then the browser
      .\cg.cmd seed-demo    builds the demo repository and sends a signed PR webhook (PR gets BLOCKED)
      .\cg.cmd pr-test <branch> [--repo my-test] [--base main]   PR scan of any branch of a local repo
      .\cg.cmd dev          backend only (18 microservices) in this window
      .\cg.cmd docker-up    Docker Compose alternative (builds the base image, then all services + RabbitMQ)
      .\cg.cmd frontend     frontend only (http://localhost:5173) in this window
      .\cg.cmd test         lint + all tests
      .\cg.cmd evaluate     precision / recall / PR decision accuracy
      .\cg.cmd stop         stops all CodeGuardian processes
      .\cg.cmd reset-data   deletes local scan data (.data)
      .\cg.cmd reset-venv   deletes .venv (to recreate it with a different Python)
#>
param(
  [Parameter(Position = 0)][string]$Command = "help",
  [Parameter(ValueFromRemainingArguments = $true)][string[]]$Rest
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
$Venv = Join-Path $Root ".venv"
$Py = Join-Path $Venv "Scripts\python.exe"
$Tools = Join-Path $Root ".tools\bin"
$GitleaksVersion = "8.30.0"
$GitleaksSha256 = "54fe94f644b832dd08e8c3a5915efb3bfa862386d59fb27ca0792cb687a83573"

function Invoke-Checked {
  param([string]$Exe, [string[]]$Arguments)
  & $Exe @Arguments
  if ($LASTEXITCODE -ne 0) { throw "Command failed ($LASTEXITCODE): $Exe $($Arguments -join ' ')" }
}

function Assert-Command {
  param([string]$Name, [string]$Hint)
  if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) { throw "$Name was not found on PATH. $Hint" }
}

function Use-ProjectEnv {
  if (-not (Test-Path $Py)) { throw "Run '.\cg.cmd setup' first." }
  $env:PATH = (Join-Path $Venv "Scripts") + ";" + $Tools + ";" + $env:PATH
  $env:PYTHONUTF8 = "1"
  if (-not $env:ALLOW_LOCAL_REPOS) { $env:ALLOW_LOCAL_REPOS = "true" }
}

function Install-Gitleaks {
  $exe = Join-Path $Tools "gitleaks.exe"
  if (Test-Path $exe) { Write-Host "gitleaks already installed"; return }
  New-Item -ItemType Directory -Force -Path $Tools | Out-Null
  $zip = Join-Path $env:TEMP "gitleaks_$GitleaksVersion.zip"
  $url = "https://github.com/gitleaks/gitleaks/releases/download/v$GitleaksVersion/gitleaks_${GitleaksVersion}_windows_x64.zip"
  Write-Host "Downloading gitleaks $GitleaksVersion"
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
  $hash = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLower()
  if ($hash -ne $GitleaksSha256) { Remove-Item $zip; throw "gitleaks checksum mismatch ($hash)" }
  Expand-Archive -Path $zip -DestinationPath $Tools -Force
  Remove-Item $zip
}

function Join-Args {
  param([string[]]$Base, [string[]]$Extra)
  $all = @($Base)
  if ($Extra) { $all += @($Extra | Where-Object { $_ }) }
  return ,$all
}

function Wait-ForUrl {
  param([string]$Url, [int]$Seconds = 90)
  $deadline = (Get-Date).AddSeconds($Seconds)
  while ((Get-Date) -lt $deadline) {
    try { $r = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 2; if ($r.StatusCode -eq 200) { return $true } } catch { }
    Start-Sleep -Seconds 1
  }
  return $false
}

switch ($Command) {
  "setup" {
    Assert-Command "git" "Install Git for Windows: https://git-scm.com/download/win"
    Assert-Command "node" "Install Node.js 22 LTS: https://nodejs.org"
    if (-not (Test-Path $Py)) {
      if (Get-Command py -ErrorAction SilentlyContinue) {
        # prefer the version the project is tested with; any 3.12+ works
        $created = $false
        $previous = $ErrorActionPreference
        $ErrorActionPreference = "Continue"   # a missing version is expected; don't treat py's message as fatal
        foreach ($v in @("-3.12", "-3.13", "-3")) {
          & py $v -m venv .venv *> $null
          if ($LASTEXITCODE -eq 0 -and (Test-Path $Py)) { $created = $true; break }
        }
        $ErrorActionPreference = $previous
        if (-not $created) { throw "Could not create a virtual environment with the py launcher." }
      } else {
        Assert-Command "python" "Install Python 3.12 from https://www.python.org/downloads/ (tick 'Add python.exe to PATH')"
        Invoke-Checked "python" @("-m", "venv", ".venv")
      }
    }
    $ver = (& $Py -c "import sys; print('%d.%d' % sys.version_info[:2])").Trim()
    Write-Host "Using Python $ver in .venv"
    if ([version]$ver -lt [version]"3.12") { throw "Python 3.12 or newer is required (found $ver)." }
    if ([version]$ver -gt [version]"3.13") { Write-Warning "Python $ver is newer than the tested versions (3.12/3.13). If anything fails, install Python 3.12 and run: .\cg.cmd reset-venv; .\cg.cmd setup" }
    Invoke-Checked $Py @("-m", "pip", "install", "--upgrade", "pip")
    Invoke-Checked $Py @("-m", "pip", "install", "--only-binary=:all:", "-r", "requirements\dev-windows.txt")
    Invoke-Checked $Py @("-m", "pip", "install", "--no-deps", "-e", ".")
    Install-Gitleaks
    Push-Location frontend
    try { Invoke-Checked "npm.cmd" @("ci") } finally { Pop-Location }
    if (-not (Test-Path ".env")) { Copy-Item ".env.example" ".env"; Write-Host "Created .env from .env.example" }
    Use-ProjectEnv
    foreach ($t in @("semgrep", "bandit", "pylint", "ruff", "pip-audit", "gitleaks")) {
      if (Get-Command $t -ErrorAction SilentlyContinue) { Write-Host "  [ok] $t" } else { Write-Warning "  $t missing" }
    }
    Write-Host "`nSetup complete. Next: .\cg.cmd start   then   .\cg.cmd seed-demo" -ForegroundColor Green
  }
  "dev" {
    Use-ProjectEnv
    & $Py -m codeguardian.cli dev-up
  }
  "frontend" {
    Push-Location frontend
    try { & npm.cmd run dev } finally { Pop-Location }
  }
  "start" {
    Use-ProjectEnv
    $shell = (Get-Process -Id $PID).Path
    Start-Process -FilePath $shell -ArgumentList @("-NoExit", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"", "dev")
    Start-Process -FilePath $shell -ArgumentList @("-NoExit", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"", "frontend")
    Write-Host "Waiting for the API on http://127.0.0.1:8000 ..."
    if (Wait-ForUrl "http://127.0.0.1:8000/health" 120) {
      Wait-ForUrl "http://127.0.0.1:5173/" 60 | Out-Null
      Start-Process "http://localhost:5173"
      Write-Host "Running. Sign in with any user name and the security_admin role. Then: .\cg.cmd seed-demo" -ForegroundColor Green
    } else {
      Write-Warning "The API did not start within 2 minutes. Check the backend window for errors."
    }
  }
  "pr-test" {
    Use-ProjectEnv
    if (-not $Rest -or $Rest.Count -lt 1) { throw "Usage: .\cg.cmd pr-test <branch> [--repo <folder in .data\demo-repos>] [--base main]" }
    Invoke-Checked $Py (Join-Args @("-m", "codeguardian.cli", "pr-test") $Rest)
  }
  "seed-demo" {
    Use-ProjectEnv
    Invoke-Checked $Py (Join-Args @("-m", "codeguardian.cli", "seed-demo", "--webhook") $Rest)
  }
  "test" {
    Use-ProjectEnv
    Invoke-Checked $Py @("-m", "ruff", "check", "src", "tests")
    Invoke-Checked $Py (Join-Args @("-m", "pytest", "-q") $Rest)
  }
  "evaluate" {
    Use-ProjectEnv
    Invoke-Checked $Py @("-m", "codeguardian.cli", "evaluate", "--out", "evaluation-results.json")
  }
  "stop" {
    # Only this project's processes: backend services and the Vite server started from this folder.
    $procs = @(Get-CimInstance Win32_Process | Where-Object {
        $_.CommandLine -and ($_.CommandLine.Contains("codeguardian.cli") -or
          ($_.CommandLine.Contains($Root) -and $_.CommandLine.Contains("vite"))) })
    foreach ($p in $procs) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
    Write-Host "Stopped $($procs.Count) process(es)."
  }
  "docker-up" {
    Assert-Command "docker" "Install Docker Desktop: https://www.docker.com/products/docker-desktop/"
    if (-not (Test-Path ".env")) { Copy-Item ".env.example" ".env" }
    Invoke-Checked "docker" @("compose", "build", "base")
    Invoke-Checked "docker" @("compose", "up", "--build", "-d")
    Write-Host "Running: http://localhost:5173 (seed the demo: docker compose exec mcp-github codeguardian seed-demo --webhook --api-url http://gateway:8000)" -ForegroundColor Green
  }
  "reset-venv" {
    if (Test-Path ".venv") { Remove-Item -Recurse -Force ".venv" }
    Write-Host "Removed .venv. Run .\cg.cmd setup again."
  }
  "reset-data" {
    if (Test-Path ".data") { Remove-Item -Recurse -Force ".data" }
    Write-Host "Local data removed."
  }
  default {
    Get-Content $PSCommandPath | Select-Object -Skip 1 -First 17
  }
}
