param(
    [string]$RepoPath = ".",
    [string]$Name = "",
    [switch]$ClonePopular,
    [string]$Binary = ".\target\release\lore.exe"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $Binary)) {
    Write-Host "Release binary not found at '$Binary'. Building with cargo build --release..."
    cargo build --release
}

$tmp = Join-Path $env:TEMP ("lore_bench_" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null

function Run-RepoBench([string]$repoName, [string]$path) {
    Write-Host "`n=== $repoName ($path) ==="
    Write-Host ("{0,-10} | {1,5} | {2,9} | {3,9} | {4,6} | {5,6} | {6,8} | {7,8} | {8}" -f "Depth", "Files", "Raw (KB)", "Pack (KB)", "Ratio", "Cards", "Pack(ms)", "Audit(ms)", "Audit")
    Write-Host ("-" * 88)

    foreach ($tier in @("docs", "surface", "contracts", "source", "deep")) {
        $out = Join-Path $tmp "$repoName-$tier.lore"
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $packInfo = & $Binary pack $path --name $repoName --depth $tier -o $out | ConvertFrom-Json
        $sw.Stop()

        $auditSw = [System.Diagnostics.Stopwatch]::StartNew()
        $auditInfo = & $Binary audit $out | ConvertFrom-Json
        $auditSw.Stop()

        Write-Host ("{0,-10} | {1,5} | {2,9:N1} | {3,9:N1} | {4,5:N2}x | {5,6} | {6,8} | {7,9} | {8}" -f `
            $tier, $packInfo.files, ($packInfo.raw_source_bytes / 1024.0), $packInfo.pack_kb, `
            $packInfo.compression_ratio, ($packInfo.fact_cards + $packInfo.faqs), `
            $sw.ElapsedMilliseconds, $auditSw.ElapsedMilliseconds, $auditInfo.passed)
    }

    # Measure hybrid PQC encryption overhead on 'surface' pack
    $keyPath = Join-Path $tmp "$repoName.key"
    if (-not (Test-Path $keyPath)) {
        & $Binary keygen -o $keyPath | Out-Null
    }
    $plainFile = Join-Path $tmp "$repoName-surface.lore"
    $encFile = Join-Path $tmp "$repoName-surface-pqc.lore"
    & $Binary pack $path --name $repoName --depth surface --encrypt-to "$keyPath.pub" -o $encFile | Out-Null
    $overhead = (Get-Item $encFile).Length - (Get-Item $plainFile).Length
    Write-Host "Hybrid ML-KEM-768 + X25519 + XChaCha20-Poly1305 overhead: +$overhead bytes"
}

try {
    $resolved = (Resolve-Path $RepoPath).Path
    $slug = if ($Name) { $Name } else { Split-Path $resolved -Leaf }
    Run-RepoBench $slug $resolved

    if ($ClonePopular) {
        foreach ($repo in @(
            @{ name = "flask"; url = "https://github.com/pallets/flask.git" },
            @{ name = "ripgrep"; url = "https://github.com/BurntSushi/ripgrep.git" }
        )) {
            $dest = Join-Path $tmp $repo.name
            Write-Host "`nCloning $($repo.url)..."
            git clone --depth 1 $repo.url $dest 2>$null
            if (Test-Path $dest) {
                Run-RepoBench $repo.name $dest
            }
        }
    }
}
finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
