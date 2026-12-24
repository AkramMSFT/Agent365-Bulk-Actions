@echo off
setlocal
rem Commands run from the system path only. Without this, cmd.exe would first run a program of the same name placed in this folder.
set "NoDefaultCurrentDirectoryInExePath=1"
rem Windows blocks scripts downloaded from the internet, and a script cannot unblock itself.
rem This unblocks the tool's script, and nothing else in the folder, then opens the console. The execution policy stays as it is.
if not exist "%~dp0Agent365-Bulk-Actions.ps1" (
    echo Agent365-Bulk-Actions.ps1 is not next to this file. Extract the whole ZIP, then start this file from the extracted folder.
    pause
    exit /b 1
)
where /q pwsh
if errorlevel 1 (
    echo This tool needs PowerShell 7. To install it, run: winget install Microsoft.PowerShell
    echo Then start this file again.
    pause
    exit /b 1
)
set "A365_SCRIPT=%~dp0Agent365-Bulk-Actions.ps1"
pwsh -NoProfile -NonInteractive -Command "Unblock-File -LiteralPath $env:A365_SCRIPT"
pwsh -NoProfile -STA -File "%A365_SCRIPT%" -Gui
if errorlevel 1 pause
