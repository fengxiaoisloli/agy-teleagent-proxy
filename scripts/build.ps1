[CmdletBinding()]
param(
    [ValidateSet('local', 'all')]
    [string]$Target = 'local',

    [string]$Version = '0.1.0',

    [string]$OutDir = 'dist'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if ([System.IO.Path]::IsPathRooted($OutDir)) {
    $OutRoot = $OutDir
} else {
    $OutRoot = Join-Path $RepoRoot $OutDir
}

$TmpRoot = Join-Path $RepoRoot '.tmp'
$GoTmpDir = Join-Path $TmpRoot 'go'
$GoCacheDir = Join-Path $TmpRoot 'gocache'

New-Item -ItemType Directory -Force -Path $GoTmpDir | Out-Null
New-Item -ItemType Directory -Force -Path $GoCacheDir | Out-Null
New-Item -ItemType Directory -Force -Path $OutRoot | Out-Null

$prevEnv = @{
    GOTMPDIR    = $env:GOTMPDIR
    GOCACHE     = $env:GOCACHE
    TEMP        = $env:TEMP
    TMP         = $env:TMP
    CGO_ENABLED = $env:CGO_ENABLED
    GOOS        = $env:GOOS
    GOARCH      = $env:GOARCH
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Restore-EnvVar {
    param([string]$Name, $Value)
    if ($null -eq $Value) {
        Remove-Item -Path ("Env:" + $Name) -ErrorAction SilentlyContinue
    } else {
        Set-Item -Path ("Env:" + $Name) -Value $Value
    }
}

function Write-Utf8Lf {
    param([string]$Path, [string]$Text)
    $normalized = $Text -replace "`r`n", "`n"
    [System.IO.File]::WriteAllText($Path, $normalized, $utf8NoBom)
}

function Copy-TreeNormalized {
    param([string]$SourceDir, [string]$DestDir)
    if (-not (Test-Path -LiteralPath $SourceDir)) {
        throw "Required plugin directory missing: $SourceDir"
    }
    New-Item -ItemType Directory -Force -Path $DestDir | Out-Null
    $items = Get-ChildItem -LiteralPath $SourceDir -Recurse
    foreach ($item in $items) {
        $rel = $item.FullName.Substring($SourceDir.Length).TrimStart('\', '/')
        $targetPath = Join-Path $DestDir $rel
        if ($item.PSIsContainer) {
            New-Item -ItemType Directory -Force -Path $targetPath | Out-Null
        } else {
            $parent = Split-Path -Parent $targetPath
            if (-not (Test-Path -LiteralPath $parent)) {
                New-Item -ItemType Directory -Force -Path $parent | Out-Null
            }
            Copy-Item -LiteralPath $item.FullName -Destination $targetPath -Force
        }
    }
}

try {
    $env:GOTMPDIR = $GoTmpDir
    $env:GOCACHE = $GoCacheDir
    $env:TEMP = $TmpRoot
    $env:TMP = $TmpRoot
    $env:CGO_ENABLED = '0'

    $targets = @()
    if ($Target -eq 'all') {
        $targets = @(
            @{ GOOS = 'windows'; GOARCH = 'amd64' },
            @{ GOOS = 'linux';   GOARCH = 'amd64' },
            @{ GOOS = 'linux';   GOARCH = 'arm64' },
            @{ GOOS = 'darwin';  GOARCH = 'arm64' }
        )
    } else {
        $hostOs = (& go env GOHOSTOS).Trim()
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to detect GOHOSTOS via 'go env GOHOSTOS'."
        }
        $hostArch = (& go env GOHOSTARCH).Trim()
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to detect GOHOSTARCH via 'go env GOHOSTARCH'."
        }
        $targets = @(
            @{ GOOS = $hostOs; GOARCH = $hostArch }
        )
    }

    $builtBundles = @()

    Push-Location $RepoRoot
    try {
        foreach ($t in $targets) {
            $goos = $t.GOOS
            $goarch = $t.GOARCH
            $bundleName = "teleagent-subagent-$goos-$goarch"
            $bundleDir = Join-Path $OutRoot $bundleName

            if (Test-Path -LiteralPath $bundleDir) {
                Remove-Item -LiteralPath $bundleDir -Recurse -Force
            }
            New-Item -ItemType Directory -Force -Path $bundleDir | Out-Null
            New-Item -ItemType Directory -Force -Path (Join-Path $bundleDir 'scripts') | Out-Null

            Copy-Item -LiteralPath (Join-Path $RepoRoot 'plugin.json') -Destination (Join-Path $bundleDir 'plugin.json') -Force
            Copy-Item -LiteralPath (Join-Path $RepoRoot 'README.md') -Destination (Join-Path $bundleDir 'README.md') -Force
            Copy-TreeNormalized -SourceDir (Join-Path $RepoRoot 'assets') -DestDir (Join-Path $bundleDir 'assets')
            Copy-TreeNormalized -SourceDir (Join-Path $RepoRoot 'skills') -DestDir (Join-Path $bundleDir 'skills')
            Copy-TreeNormalized -SourceDir (Join-Path $RepoRoot 'rules') -DestDir (Join-Path $bundleDir 'rules')

            $binName = 'agy-teleagent-mcp'
            if ($goos -eq 'windows') {
                $binName = 'agy-teleagent-mcp.exe'
            }
            $binPath = Join-Path (Join-Path $bundleDir 'scripts') $binName

            $env:GOOS = $goos
            $env:GOARCH = $goarch

            Write-Host "[build] Compiling $bundleName ($goos/$goarch, version=$Version)..."
            $ldflags = "-s -w -X main.version=$Version"
            & go build -trimpath -ldflags $ldflags -o $binPath ./cmd/agy-teleagent-mcp
            if ($LASTEXITCODE -ne 0) {
                throw "go build failed for $goos/$goarch (exit code $LASTEXITCODE)."
            }

            $mcpJson = @"
{
  "mcpServers": {
    "teleagent": {
      "command": "./scripts/$binName",
      "args": [
        "serve"
      ],
      "timeoutSeconds": 600
    }
  }
}
"@
            Write-Utf8Lf -Path (Join-Path $bundleDir 'mcp_config.json') -Text ($mcpJson + "`n")
            $builtBundles += $bundleDir
        }
    } finally {
        Pop-Location
    }

    Write-Host ""
    Write-Host "[build] Done. Assembled plugin bundle(s):"
    foreach ($b in $builtBundles) {
        Write-Host "  - $b"
    }
} finally {
    foreach ($k in $prevEnv.Keys) {
        Restore-EnvVar -Name $k -Value $prevEnv[$k]
    }
    if (Test-Path -LiteralPath $GoTmpDir) {
        Remove-Item -LiteralPath $GoTmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $GoCacheDir) {
        Remove-Item -LiteralPath $GoCacheDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
