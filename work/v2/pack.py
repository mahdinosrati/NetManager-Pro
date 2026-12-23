import zipfile,hashlib,sys
from pathlib import Path
src=Path('work/enterprise/Monitor')
p=Path('work/v2')
payload=p/'Payload.zip'
with zipfile.ZipFile(payload,'w',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
 for f in src.rglob('*'):
  if f.is_file():z.write(f,f.relative_to(src).as_posix())
 z.write(p/'Launcher.exe','Launcher.exe')
 z.write(p/'OFL.txt','Licenses/Dastkhat-OFL.txt')
 for root in Path('work/venv/Lib/site-packages').glob('*.dist-info'):
  for f in root.rglob('*'):
   if f.is_file() and f.name.lower().startswith(('license','copying','notice','copyright')):
    z.write(f,'Licenses/'+root.name+'/'+f.relative_to(root).as_posix())
 if (p/'Guide.txt').exists():z.write(p/'Guide.txt','Guide-fa.txt')
with zipfile.ZipFile(payload) as z:
 assert z.testzip()==None
 assert z.read('_internal/Assistant.html')==(p/'Assistant.html').read_bytes()
 print(len(z.namelist()),payload.stat().st_size)
(p/'FinalSetup.cs').write_text((p/'Setup.cs').read_text(encoding='utf8').replace('HASHHERE',hashlib.sha256(payload.read_bytes()).hexdigest().upper()),encoding='utf8')
