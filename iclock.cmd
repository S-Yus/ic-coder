@echo off
set "PYTHONPATH=%~dp0"
"%USERPROFILE%\.venvs\iclock\Scripts\python.exe" -m iclock %*
