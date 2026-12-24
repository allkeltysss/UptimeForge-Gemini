# UptimeForge agent installer for Windows, served by your hub at /install.ps1.
# In PowerShell opened as administrator:
#   $env:UF_TOKEN='xxxx'; irm https://hub.example.com/install.ps1 | iex
# With an invite code instead of a token: $env:UF_JOIN='code'.
# The agent comes from the hub itself (/download), must match the published
# sha256, and runs as the service UptimeForgeAgent under an account of its own
# without administrator rights. Run again it updates the agent.
# To remove it:
#   & "$env:ProgramFiles\UptimeForge\Agent\uptimeforge-agent.exe" service uninstall
#
# It runs inside the caller's session (iex): it throws and never exits, which
# would close their window, and it keeps its variables in a scope of its own.
& {
  $ErrorActionPreference = 'Stop'
  $ProgressPreference = 'SilentlyContinue' # the progress bar slows downloads down many times

  $tmp = $null
  try {
    if (-not $env:UF_HUB) { $env:UF_HUB = __HUB_URL__ }
    $hub = $env:UF_HUB.TrimEnd('/')
    if (-not $env:UF_TOKEN -and -not $env:UF_JOIN) {
      throw 'set $env:UF_TOKEN (shown in the hub when you add a server) or $env:UF_JOIN (an invite code)'
    }
    if ($env:UF_JOIN -and $env:UF_JOIN -notmatch '^[A-Za-z0-9_-]+$') { throw 'UF_JOIN is not an invite code' }
    if ([Environment]::OSVersion.Platform -ne 'Win32NT') { throw 'this script is for Windows; on Linux use install.sh' }
    if ([Environment]::OSVersion.Version.Major -lt 10 -or -not [Environment]::Is64BitOperatingSystem) {
      throw 'the agent needs 64-bit Windows 10, Windows Server 2016 or newer'
    }
    $me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
      throw 'open PowerShell as administrator and run the command again'
    }
    if ($hub -like 'http://*') {
      Write-Warning "$hub is plain http: the agent token, everything the agent reports and this download can be read or swapped on the way. Put the hub behind https and set UF_PUBLIC_URL."
    }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    # Under Program Files only administrators can touch the file between the
    # check of its sha256 and its start.
    $name = 'uptimeforge-agent_windows_amd64.exe'
    $dir = Join-Path $env:ProgramFiles 'UptimeForge'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $tmp = Join-Path $dir 'uptimeforge-agent-setup.exe'
    Write-Host "downloading the agent from $hub"
    try {
      Invoke-WebRequest -UseBasicParsing -Uri "$hub/download/$name" -OutFile $tmp
      $sums = (Invoke-RestMethod -UseBasicParsing -Uri "$hub/download/checksums.txt") -split "`n"
    } catch {
      throw "cannot download the agent for Windows from $hub (a hub older than Windows support has none: update the hub): $_"
    }
    $want = $null
    foreach ($line in $sums) {
      $f = $line.Trim() -split '\s+'
      if ($f.Count -eq 2 -and $f[1].TrimStart('*') -eq $name) { $want = $f[0]; break }
    }
    if (-not $want) { throw "checksums.txt has no entry for ${name}: refusing to install" }
    # Not Get-FileHash: Windows PowerShell started from PowerShell 7 cannot find it.
    $sha = [Security.Cryptography.SHA256]::Create()
    $file = [IO.File]::OpenRead($tmp)
    try { $got = [BitConverter]::ToString($sha.ComputeHash($file)).Replace('-', '').ToLower() } finally { $file.Close() }
    if ($got -ne $want) { throw "checksum mismatch for ${name}: got $got, want $want. Refusing to install." }
    Write-Host "sha256 OK: $got"

    # The agent reads UF_HUB, UF_TOKEN, UF_JOIN and UF_INSECURE itself.
    & $tmp service install
    if ($LASTEXITCODE -ne 0) { throw 'the agent is not connected, see above' }
  } finally {
    if ($tmp) { Remove-Item -Force -LiteralPath $tmp -ErrorAction SilentlyContinue }
    Remove-Item Env:UF_TOKEN, Env:UF_JOIN, Env:UF_HUB -ErrorAction SilentlyContinue
  }
}
