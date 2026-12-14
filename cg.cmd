@echo off
rem CodeGuardian AI - Windows entry point (runs scripts\cg.ps1 without changing the execution policy)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\cg.ps1" %*
