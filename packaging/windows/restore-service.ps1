# The previous release's service, back after a failed update (rc.10).
#
# A major upgrade removes the installed release first (validator.wxs,
# MajorUpgrade afterInstallInitialize), and that release's ServiceControl
# deletes the service with it. When a later step of the new .msi fails,
# Windows Installer's rollback puts the previous release's files and entry
# back, and the service too, unless another program still holds it open:
# then Windows only marks it for deletion, and it is gone once that program
# lets go. A tester's update failed that way (0x80070643) and left "Not
# installed". Without a hold, the rollback leaves it stopped.
#
# The .msi's rollback step ServiceBack starts this script, detached, as
# SYSTEM, in session 0 (no window). It waits until the rollback has
# finished and the previous release's program is back, then runs that
# release's own `validator service install`: the service as that release
# makes it, started unless the holder stopped it. While the old service is
# still held, the install fails; it tries again every 5 seconds for 30
# minutes, never while an installation runs, and one copy at a time. What
# it did goes to update-rollback.log in the updater's folder
# (%ProgramData%\6529-validator-updater), when that folder is SYSTEM's and
# the administrators' alone. Never in the validator's data folder: its
# service may change what is there, and could leave a link for SYSTEM's
# write to follow.
#
# installers.py passes this file to validator.wxs as -EncodedCommand, its
# comment lines left out (RestoreService).
Set-Location -LiteralPath $env:SystemRoot
$one = New-Object System.Threading.Mutex($false, 'Global\6529-validator-restore-service')
if (-not $one.WaitOne(0)) { exit 0 }
$exe = Join-Path $env:ProgramFiles '6529 Validator\validator.exe'
$data = Join-Path $env:ProgramData '6529-validator'
$u = Join-Path $env:ProgramData '6529-validator-updater'
$log = Join-Path $u 'update-rollback.log'
function Say([string]$t) {
  try {
    # A plain folder that SYSTEM or the administrators own and only they
    # may open, by SID, whatever the language; none: nothing is written.
    $a = Get-Acl $u; $S = [Security.Principal.SecurityIdentifier]; $k = 'S-1-5-18','S-1-5-32-544'
    if (((Get-Item $u -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -or ($k -notcontains $a.GetOwner($S)) -or ($a.GetAccessRules(1,1,$S) | ? { $k -notcontains $_.IdentityReference })) { return }
    Add-Content -LiteralPath $log -Value ([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') + ' ' + $t) -Encoding UTF8
  } catch { }
}
function Installing {
  try { ([System.Threading.Mutex]::OpenExisting('Global\_MSIExecute')).Dispose(); return $true }
  catch [System.Threading.WaitHandleCannotBeOpenedException] { return $false }
  catch { return $true }
}
Say 'An update did not finish. Windows Installer puts the previous release back; its service follows.'
$until = [DateTime]::UtcNow.AddMinutes(30)
$n = 0
while ([DateTime]::UtcNow -lt $until) {
  if ((Installing) -or -not (Test-Path -LiteralPath $exe)) { Start-Sleep -Seconds 2; continue }
  $n++
  # A half-made service of the failed release starts on demand, which the
  # previous release would take for the holder's Stop.
  if (-not (Test-Path -LiteralPath (Join-Path $data 'service-stopped'))) { & sc.exe config 6529-validator start= delayed-auto *> $null }
  $out = (& $exe service install --data-dir $data 2>&1 | ForEach-Object { "$_" } | Out-String).Trim()
  if ($LASTEXITCODE -eq 0) {
    # The holder's Stop holds whatever the previous release's install did
    # (a release before rc.8 starts the service in it): disabled and stopped.
    if (Test-Path -LiteralPath (Join-Path $data 'service-stopped')) { & sc.exe config 6529-validator start= disabled *> $null; & sc.exe stop 6529-validator *> $null }
    Say "The service is back (try $n). $out"; exit 0
  }
  if ($n -eq 1 -or $n % 12 -eq 0) { Say "Not yet (try $n, exit $LASTEXITCODE): $out" }
  Start-Sleep -Seconds 5
}
if (-not (Test-Path -LiteralPath $exe)) { Say 'The previous release is not there to bring back.'; exit 1 }
Say 'Not back after 30 minutes. Restart Windows, then run Setup.exe from 6529.io/validator again. Your key and data are kept.'
exit 1
