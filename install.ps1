# cloudpath installer for Windows (PowerShell).
#   irm https://raw.githubusercontent.com/kenguvagandhi/cloudpath/main/install.ps1 | iex
# It installs uv (a fast Python tool installer) if you don't have it, then cloudpath.
# You don't need Python installed: uv downloads a private copy if needed.
$ErrorActionPreference = "Stop"

$Repo = if ($env:CLOUDPATH_REPO) { $env:CLOUDPATH_REPO } else { "https://github.com/kenguvagandhi/cloudpath" }
$Source = if ($env:CLOUDPATH_SOURCE) { $env:CLOUDPATH_SOURCE } else { "git+$Repo" }

if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    Write-Host "Installing uv (used to install cloudpath)..." -ForegroundColor Cyan
    powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
    $env:Path = "$env:USERPROFILE\.local\bin;$env:Path"
}

Write-Host "Installing cloudpath..." -ForegroundColor Cyan
if ($Source -match '^(git\+|https?://)') { $Full = "cloudpath[full] @ $Source"; $Core = "cloudpath @ $Source" }
else { $Full = "$Source[full]"; $Core = $Source }
uv tool install --force $Full
if ($LASTEXITCODE -ne 0) {
    Write-Host "The optional AI extras couldn't be installed; installing the core tool (still fully works)..." -ForegroundColor Yellow
    uv tool install --force $Core
    if ($LASTEXITCODE -ne 0) { throw "Installing cloudpath failed. Please open an issue at $Repo/issues" }
}
# Checkov adds hundreds of extra checks. It lives in its own environment so it can't clash with cloudpath.
# This step is optional: nothing in it may stop the installer.
Write-Host "Adding the extra Checkov scanner (optional)..." -ForegroundColor Cyan
$ErrorActionPreference = "Continue"
$checkovOk = $false
try {
    uv tool install --force checkov *> $null
    $checkovOk = ($LASTEXITCODE -eq 0)
} catch { $checkovOk = $false }
if ($checkovOk) { Write-Host "  Checkov added." } else { Write-Host "  Skipped Checkov. cloudpath still works fully without it." }
try { uv tool update-shell *> $null } catch { }
$env:Path = "$env:USERPROFILE\.local\bin;$env:Path"

Write-Host ""
Write-Host "cloudpath is installed!" -ForegroundColor Green
Write-Host "Try it now:"
Write-Host ""
Write-Host "    cloudpath demo"
Write-Host ""
Write-Host "(If PowerShell says the command isn't found, open a new window and try again.)"
# Report success without `exit` (which would close the window when run through `irm | iex`).
$global:LASTEXITCODE = 0
