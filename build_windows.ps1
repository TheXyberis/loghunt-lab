$ErrorActionPreference = "Stop"

Set-Location $PSScriptRoot

$venvPython = Join-Path $PSScriptRoot ".venv-build\Scripts\python.exe"
if (-not (Test-Path $venvPython)) {
    python -m venv .venv-build
    if ($LASTEXITCODE -ne 0) {
        throw "Could not create the build virtual environment."
    }
}

& $venvPython -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) {
    throw "Could not upgrade pip."
}

& $venvPython -m pip install -r requirements-build.txt
if ($LASTEXITCODE -ne 0) {
    throw "Could not install application and build dependencies."
}

& $venvPython -m PyInstaller `
    --noconfirm `
    --clean `
    --onefile `
    --windowed `
    --name LogHuntLab `
    --collect-all customtkinter `
    --collect-all matplotlib `
    main.py
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller failed to build LogHuntLab.exe."
}

Write-Host "Windows executable created: $PSScriptRoot\dist\LogHuntLab.exe"