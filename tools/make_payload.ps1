param(
  [string]$Repo = (Split-Path -Parent $PSScriptRoot),
  [string]$OutDir = ""
)

$ErrorActionPreference = "Stop"
if (-not $OutDir) { $OutDir = Join-Path $Repo "build\payload" }

function Get-Crc32([string]$path) {
  $table = [uint64[]]::new(256)
  for ($i = 0; $i -lt 256; $i++) {
    $c = [uint64]$i
    for ($k = 0; $k -lt 8; $k++) {
      if ($c -band 1) { $c = (3988292384 -bxor ($c -shr 1)) -band 4294967295 } else { $c = $c -shr 1 }
    }
    $table[$i] = $c
  }
  $crc = [uint64]4294967295
  $fs = [System.IO.File]::OpenRead($path)
  try {
    $buf = New-Object byte[] 65536
    while ($true) {
      $n = $fs.Read($buf, 0, $buf.Length)
      if ($n -le 0) { break }
      for ($i = 0; $i -lt $n; $i++) {
        $idx = [int](($crc -bxor $buf[$i]) -band 0xFF)
        $crc = (($crc -shr 8) -bxor $table[$idx]) -band 4294967295
      }
    }
  } finally { $fs.Dispose() }
  return [uint32](($crc -bxor 4294967295) -band 4294967295)
}

$runtime = @(
  @{ src = "third_party\aria2\bin\aria2c.exe"; rel = "aria2c.exe" },
  @{ src = "build\bin\got.exe";                 rel = "got.exe" },
  @{ src = "build\bin\gdl.exe";                 rel = "gdl.exe" },
  @{ src = "build\bin\bt-agent.exe";            rel = "bt-agent.exe" },
  @{ src = "third_party\hydra\prebuilt\libhydra-1.0.0-x86_64-pc-windows-msvc\lib\hydra.dll"; rel = "hydra.dll" },
  @{ src = "third_party\webview2\lib\x64\WebView2Loader.dll"; rel = "WebView2Loader.dll" }
)

$stage = Join-Path $OutDir "staging"
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Force $stage | Out-Null

$files = @()
foreach ($item in $runtime) {
  $src = Join-Path $Repo $item.src
  if (-not (Test-Path $src)) { throw "缺少运行时文件：$($item.src)（先编出引擎二进制）" }
  $dst = Join-Path $stage $item.rel
  Copy-Item -LiteralPath $src -Destination $dst -Force
}
foreach ($name in "app.js", "index.html", "styles.css") {
  $src = Join-Path $Repo "src\frontend\$name"
  $dstDir = Join-Path $stage "frontend"
  New-Item -ItemType Directory -Force $dstDir | Out-Null
  Copy-Item -LiteralPath $src -Destination (Join-Path $dstDir $name) -Force
}

Get-ChildItem $stage -Recurse -File | ForEach-Object {
  $rel = $_.FullName.Substring($stage.Length + 1).Replace('\', '/')
  $files += [ordered]@{
    path  = $rel
    size  = $_.Length
    crc32 = ("{0:X8}" -f (Get-Crc32 $_.FullName))
  }
}

$version = "pkg-" + (Get-Date -Format "yyyyMMddHHmmss")
$manifest = [ordered]@{ version = $version; files = $files }
$manifestJson = $manifest | ConvertTo-Json -Depth 6
Set-Content -Path (Join-Path $stage "manifest.json") -Value $manifestJson -Encoding utf8
Set-Content -Path (Join-Path $OutDir "manifest.json") -Value $manifestJson -Encoding utf8

$zip = Join-Path $OutDir "payload.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zip -CompressionLevel Optimal
$zipSize = [math]::Round((Get-Item $zip).Length / 1MB, 1)
Write-Output "payload: $zip ($zipSize MB, $($files.Count) files, $version)"

