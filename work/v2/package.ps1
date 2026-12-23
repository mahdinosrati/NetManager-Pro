$ErrorActionPreference='Stop'
./work/venv/Scripts/python work/v2/pack.py
if($LASTEXITCODE){throw 'payload failed'}
$csc='C:/Windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe'
& $csc /nologo /target:winexe /platform:x64 /codepage:65001 /win32icon:work\v2\app.ico /r:System.IO.Compression.dll /r:System.IO.Compression.FileSystem.dll /r:System.ServiceProcess.dll /resource:work\v2\Dastkhat.ttf,font /resource:work\v2\Payload.zip,payload /out:outputs\Setup.exe work\v2\FinalSetup.cs
if($LASTEXITCODE){throw 'compiler failed'}
$check=Start-Process -FilePath "$pwd/outputs/Setup.exe" -WindowStyle Hidden -ArgumentList '/verify' -PassThru -Wait
Write-Output "Installer verification exit $($check.ExitCode)"
Get-FileHash outputs/Setup.exe
if($check.ExitCode){throw 'verification failed'}
