$ErrorActionPreference='Stop'
./work/venv/Scripts/python -m PyInstaller --noconfirm --onedir --windowed --name Monitor --distpath work/enterprise --specpath work --workpath work/cache2 --collect-all pysnmp --hidden-import win32timezone --hidden-import servicemanager --hidden-import win32service --hidden-import win32event --hidden-import _cffi_backend --add-data 'v2/Assistant.html:.' --add-data 'v2/demo.json:.' --add-data 'v2/OFL.txt:.' --icon v2/app.ico work/v2/agent.py *> work/package2.log
Get-Content work/package2.log -Tail 6
if($LASTEXITCODE){throw 'package'}
