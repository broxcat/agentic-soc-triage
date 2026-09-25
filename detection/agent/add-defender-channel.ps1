# À exécuter EN ADMINISTRATEUR sur la VM Windows (agent Wazuh 4.14.7).
# Ajoute le canal Microsoft-Windows-Windows Defender/Operational à la configuration de l'agent (méthode agent-side, comme Sysmon et PowerShell, cf. docs/upstream-notes.md §23).
# Idempotent, sauvegarde ossec.conf, valide le XML avant d'écrire, puis redémarre l'agent.
$ErrorActionPreference = 'Stop'
$svc = Get-CimInstance Win32_Service -Filter "Name='WazuhSvc'"
if (-not $svc) { throw "Service WazuhSvc introuvable" }
$p = $svc.PathName
if ($p -match '^"([^"]+)"') { $exe = $Matches[1] } else { $exe = ($p -split '\s+-')[0] }
$dir  = Split-Path $exe -Parent
$conf = Join-Path $dir 'ossec.conf'
"Configuration de l'agent : $conf"

$xml = [IO.File]::ReadAllText($conf)
if ($xml -match 'Windows Defender/Operational') { 'Canal Defender déjà présent : rien à faire.'; return }

$bak = "$conf.bak-$(Get-Date -Format yyyyMMdd-HHmmss)"
Copy-Item $conf $bak
"Sauvegarde : $bak"

$block = @"
  <localfile>
    <location>Microsoft-Windows-Windows Defender/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

"@
$i = $xml.LastIndexOf('</ossec_config>')
if ($i -lt 0) { throw '</ossec_config> introuvable : rien modifié' }
$new = $xml.Insert($i, $block)
[xml]$check = "<racine>$new</racine>"   # ossec.conf d'agent = PLUSIEURS <ossec_config> : on valide sous une racine commune (l'ancienne validation directe échouait), AVANT toute écriture
[IO.File]::WriteAllText($conf, $new, (New-Object Text.UTF8Encoding($false)))

Restart-Service WazuhSvc
Start-Sleep -Seconds 8
Get-Service WazuhSvc | Format-Table Name, Status -AutoSize
Select-String -Path (Join-Path $dir 'ossec.log') -Pattern 'Defender' | Select-Object -Last 3 | ForEach-Object { $_.Line }
