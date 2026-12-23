./work/package2.ps1
if($LASTEXITCODE){throw 'build failed'}
$p=Start-Process -FilePath "$pwd/work/enterprise/Monitor/Monitor.exe" -WindowStyle Hidden -ArgumentList '--self-test' -PassThru
if($p.WaitForExit(25000)){Write-Output "Exit $($p.ExitCode)"}else{Write-Output "test waiting PID $($p.Id)"}
