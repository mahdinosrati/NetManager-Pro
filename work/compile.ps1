$ErrorActionPreference='Stop'
$csc='C:/Windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe'
& $csc /nologo /target:winexe /platform:x64 /codepage:65001 /win32icon:work\v2\app.ico /out:work\v2\Launcher.exe /r:System.Web.Extensions.dll work\v2\Launcher.cs work\v2\Updates.cs
if($LASTEXITCODE){throw 'launcher'}
& $csc /nologo /target:winexe /platform:x64 /codepage:65001 /win32icon:work\v2\app.ico /r:System.IO.Compression.dll /r:System.IO.Compression.FileSystem.dll /r:System.ServiceProcess.dll /resource:work\v2\Dastkhat.ttf,font /out:work\v2\Check.exe work\v2\Setup.cs

