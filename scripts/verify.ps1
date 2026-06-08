param(
    [string]$BenchTime = "100ms"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $Root

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)]
        [scriptblock]$Command
    )

    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed with exit code $LASTEXITCODE"
    }
}

Write-Host "== go test ./... =="
Invoke-Checked { go test ./... }

Write-Host ""
Write-Host "== go benchmarks =="
Invoke-Checked { go test ./pkg/core ./pkg/decode ./pkg/plugins/dns ./pkg/plugins/http -run '^$' -bench . -benchmem -benchtime $BenchTime -count 1 }

Write-Host ""
Write-Host "== go line statistics =="
$files = Get-ChildItem -Recurse -File -Filter '*.go'
$total = 0
$nonBlankNonComment = 0
$testLines = 0

foreach ($file in $files) {
    $inBlockComment = $false
    foreach ($line in Get-Content -LiteralPath $file.FullName) {
        $total++
        $trimmed = $line.Trim()
        if ($trimmed -eq "") {
            continue
        }
        if ($inBlockComment) {
            if ($trimmed.Contains("*/")) {
                $inBlockComment = $false
            }
            continue
        }
        if ($trimmed.StartsWith("/*")) {
            if (-not $trimmed.Contains("*/")) {
                $inBlockComment = $true
            }
            continue
        }
        if ($trimmed.StartsWith("//")) {
            continue
        }

        $nonBlankNonComment++
        if ($file.Name.EndsWith("_test.go")) {
            $testLines++
        }
    }
}

[PSCustomObject]@{
    GoFiles = $files.Count
    TotalLines = $total
    NonBlankNonComment = $nonBlankNonComment
    TestCodeLines = $testLines
    ProductionNonBlankNonComment = $nonBlankNonComment - $testLines
} | Format-List
