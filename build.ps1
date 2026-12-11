$ErrorActionPreference = 'Stop'

Push-Location -LiteralPath $PSScriptRoot
try {
    $buildPython = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $buildPython -PathType Leaf)) {
        python -m venv .venv
        if ($LASTEXITCODE -ne 0) { throw 'Could not create the build environment.' }
    }

    & $buildPython -m pip install --disable-pip-version-check --no-cache-dir -r requirements-build.txt
    if ($LASTEXITCODE -ne 0) { throw 'Could not install the build requirements.' }

    $basePython = & $buildPython -c 'import sys; print(sys.base_prefix)'
    if ($LASTEXITCODE -ne 0) { throw 'Could not find the base Python installation.' }
    $pythonLicense = Join-Path $basePython 'LICENSE.txt'
    $packagerInfo = Get-ChildItem -LiteralPath '.venv\Lib\site-packages' -Directory -Filter 'pyinstaller-*.dist-info'
    $packagerLicense = Join-Path $packagerInfo.FullName 'licenses\COPYING.txt'

    & $buildPython -m PyInstaller --noconfirm --onefile --windowed --noupx `
        --add-data 'LICENSE:licenses' --add-data 'licenses:licenses' `
        --add-data "${pythonLicense}:licenses/Python" --add-data "${packagerLicense}:licenses/PyInstaller" `
        --name TournamentOverlayCheck tournament_overlay_check.py
    if ($LASTEXITCODE -ne 0) { throw 'Could not build TournamentOverlayCheck.exe.' }

    $executable = Get-Item -LiteralPath 'dist\TournamentOverlayCheck.exe'
    $digest = Get-FileHash -Algorithm SHA256 -LiteralPath $executable.FullName
    Write-Output $executable.FullName
    Write-Output "SHA-256 $($digest.Hash)"
} finally {
    Pop-Location
}
