$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

Write-Host "=== Running Unit & Guardrail Tests ==="
go test -v ./...
if ($LASTEXITCODE -ne 0) { throw "Tests failed!" }

$DistDir = Join-Path $Root "dist"
if (Test-Path $DistDir) { Remove-Item $DistDir -Recurse -Force }

$Targets = @(
  @{ Name = "win-x64";   Arch = "amd64" },
  @{ Name = "win-arm64"; Arch = "arm64" }
)

foreach ($t in $Targets) {
  $OutDir = Join-Path $DistDir $t.Name
  New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
  Write-Host "=== Building $($t.Name) (CGO_ENABLED=0 GOOS=windows GOARCH=$($t.Arch)) ==="

  $env:CGO_ENABLED = "0"
  $env:GOOS = "windows"
  $env:GOARCH = $t.Arch

  go build -ldflags="-s -w" -o (Join-Path $OutDir "SafeDiskCleaner-cli.exe") ./cmd/cli
  if ($LASTEXITCODE -ne 0) { throw "CLI build failed for $($t.Name)" }

  go build -ldflags="-s -w" -o (Join-Path $OutDir "SafeDiskCleaner-helper.exe") ./cmd/helper
  if ($LASTEXITCODE -ne 0) { throw "Helper build failed for $($t.Name)" }

  go build -ldflags="-s -w -H=windowsgui" -o (Join-Path $OutDir "SafeDiskCleaner.exe") ./cmd/gui
  if ($LASTEXITCODE -ne 0) { throw "GUI build failed for $($t.Name)" }

  Copy-Item (Join-Path $Root "LICENSE") -Destination $OutDir
  Copy-Item (Join-Path $Root "README.md") -Destination $OutDir

  $ZipPath = Join-Path $DistDir ("SafeDiskCleaner-" + $t.Name + ".zip")
  Compress-Archive -Path (Join-Path $OutDir "*") -DestinationPath $ZipPath -Force
}

Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
Remove-Item Env:GOOS -ErrorAction SilentlyContinue
Remove-Item Env:GOARCH -ErrorAction SilentlyContinue

Write-Host "=== Build Complete ==="
Get-ChildItem $DistDir -Recurse -File | Select-Object FullName, @{N="MB";E={[math]::Round($_.Length/1MB,2)}} | Format-Table -AutoSize
