# Windows: runs the five policies (about 7 minutes) and prints the summary table.
Set-Location $PSScriptRoot
New-Item -ItemType Directory -Force data | Out-Null
foreach ($m in "none","naive","ipban","reputation","raise") {
  $env:MODE=$m; $env:LABEL="nat_$m"
  Write-Host "`n=== $m ===" -ForegroundColor Cyan
  docker compose up --build --quiet-pull --exit-code-from edge --attach edge 2>&1 | Select-String "RESULT|attacker\]"
  docker compose down -t 1 2>&1 | Out-Null
}
python summarize.py
