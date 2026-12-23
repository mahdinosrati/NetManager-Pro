using System;
using System.IO;
using System.Text;
using System.Diagnostics;
using System.Windows.Forms;
using System.Drawing;
using System.Drawing.Text;
using System.Reflection;
using System.IO.Compression;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using Microsoft.Win32;
[assembly:AssemblyTitle("NetManager Pro 2.1 Enterprise Setup")]
[assembly:AssemblyVersion("2.1.0.0")]
[assembly:AssemblyProduct("NetManager Pro 2.1 Enterprise")]
class Installer:Form {
 const string TitleText="NetManager Pro 2.1 Enterprise", svc="NetManagerPro2", reg=@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetManagerPro2";
 static string root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"NetManager Pro 2.0 Enterprise");
 static string data=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"NetManagerPro2");
 static string exe=Application.ExecutablePath;
 static string link=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),"NetManager Pro Enterprise.lnk");
 static string sc=Path.Combine(Environment.SystemDirectory,"sc.exe");
 static bool remove=false;
 static PrivateFontCollection fonts=new PrivateFontCollection();
 Label status; Button install;TextBox pin;
 static Stream resource(string key){return Assembly.GetExecutingAssembly().GetManifestResourceStream(key);}
 static void verify(){
 using(var stream=resource("payload"))using(var sha=SHA256.Create()){
 if(BitConverter.ToString(sha.ComputeHash(stream)).Replace("-","")!="HASHHERE")throw new IOException("Package integrity failure.");}}
 public Installer(){
 Text=TitleText;Icon=Icon.ExtractAssociatedIcon(exe);BackColor=Color.FromArgb(239,245,249);StartPosition=FormStartPosition.CenterScreen;
 AutoScaleMode=AutoScaleMode.Dpi;AutoScaleDimensions=new SizeF(96,96);
 using(var s=resource("font")){byte[] b=new byte[s.Length];s.Read(b,0,b.Length);var ptr=System.Runtime.InteropServices.Marshal.AllocCoTaskMem(b.Length);System.Runtime.InteropServices.Marshal.Copy(b,0,ptr,b.Length);fonts.AddMemoryFont(ptr,b.Length);}
 Font=fonts.Families.Length==0?new Font("Tahoma",11):new Font(fonts.Families[0],12);
 ClientSize=new Size(650,448);FormBorderStyle=FormBorderStyle.FixedDialog;MaximizeBox=false;
 var top=new Label{Text="   NetManager Pro   /   2.1 Enterprise",Font=new Font("Segoe UI",18,FontStyle.Bold),BackColor=Color.FromArgb(16,38,61),ForeColor=Color.White,TextAlign=ContentAlignment.MiddleLeft,Width=650,Height=78};Controls.Add(top);
 status=new Label{UseCompatibleTextRendering=true,RightToLeft=RightToLeft.Yes,Left=24,Top=100,Width=600,Height=182,Text=remove?"برنامه و سرویس ویندوز حذف می‌شوند. داده‌ها و بکاپ‌های محلی محفوظ می‌مانند.":"با انتخاب نصب، برنامه و سرویس پایش ویندوز برای این سیستم نصب یا به‌روزرسانی می‌شوند. نصب به مجوز مدیر ویندوز نیاز دارد. قبل از به‌روزرسانی برنامه را ببندید.\n\nسرویس پس از نصب شروع می‌شود. هیچ تجهیزی تا زمان ثبت و فعال‌سازی پایش بررسی نمی‌شود."};
 Controls.Add(status);
 pin=new TextBox{ReadOnly=true,Left=24,Top=286,Width=598,Font=new Font("Consolas",11),Text=root};Controls.Add(pin);
 install=new Button{UseCompatibleTextRendering=true,Text=remove?"حذف":"نصب یا به‌روزرسانی",BackColor=Color.Teal,ForeColor=Color.White,FlatStyle=FlatStyle.Flat,Left=400,Top=355,Height=54,Width=220};install.Click+=Apply;Controls.Add(install);
 var cancel=new Button{Text="بستن",UseCompatibleTextRendering=true,Left=30,Top=355,Width=132,Height=54};cancel.Click+=(s,e)=>Close();Controls.Add(cancel);
 }
 static void runSC(string args){
 var ps=Process.Start(new ProcessStartInfo(sc,args){UseShellExecute=false,CreateNoWindow=true});ps.WaitForExit();if(ps.ExitCode!=0)throw new IOException("Windows service error "+ps.ExitCode);}
 static bool exists(){foreach(var s in ServiceController.GetServices())if(s.ServiceName==svc)return true;return false;}
 static void stop(){using(var s=new ServiceController(svc)){if(s.Status!=ServiceControllerStatus.Stopped){s.Stop();s.WaitForStatus(ServiceControllerStatus.Stopped,TimeSpan.FromSeconds(40));}}}
 static void start(){using(var s=new ServiceController(svc)){s.Start();s.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(45));}}
 static void checkPath(string path){
 if(Directory.Exists(path)&&(File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0)throw new IOException("Unexpected linked directory.");
 }
 static void secure(string name,bool read){
 checkPath(name);
 var acl=new DirectorySecurity();acl.SetAccessRuleProtection(true,false);
 foreach(string id in new string[]{"S-1-5-32-544","S-1-5-18","S-1-5-19","S-1-5-32-545"}){
 if(!read&&id.EndsWith("545"))continue;
 var rights=id.EndsWith("545")?FileSystemRights.ReadAndExecute:(id.EndsWith("-19")?FileSystemRights.Modify:FileSystemRights.FullControl);
 acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(id),rights,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));}
 if(!Directory.Exists(name))Directory.CreateDirectory(name,acl);
 else {
 var owner=Directory.GetAccessControl(name).GetOwner(typeof(SecurityIdentifier)).Value;
 if(owner!="S-1-5-32-544"&&owner!="S-1-5-18"&&owner!=WindowsIdentity.GetCurrent().User.Value)throw new IOException("Invalid owner of data directory.");
 Directory.SetAccessControl(name,acl);}
 }
 static string pathInside(string folder,string rel){
 string p=Path.GetFullPath(Path.Combine(folder,rel));if(!p.StartsWith(folder+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase))throw new IOException("Unexpected archive path.");return p;}
 static void extract(string to){
 using(var stream=resource("payload"))using(var z=new ZipArchive(stream,ZipArchiveMode.Read)){
 foreach(var e in z.Entries){
 if(e.Name.Length==0)continue;string path=pathInside(to,e.FullName);
 Directory.CreateDirectory(Path.GetDirectoryName(path));e.ExtractToFile(path);
 }}}
 static void shortcut(){
 var ws=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
 dynamic shell=ws;dynamic l=shell.CreateShortcut(link);l.TargetPath=Path.Combine(root,"NetManager Pro.exe");l.WorkingDirectory=root;l.Save();}
 static void clean(string dir){
 if(!Directory.Exists(dir))return;
 if(!Path.GetFullPath(dir).StartsWith(root+@"\",StringComparison.OrdinalIgnoreCase))throw new IOException("Invalid path.");
 checkPath(dir);
 foreach(var file in Directory.GetFiles(dir))File.Delete(file);
 foreach(var d in Directory.GetDirectories(dir))clean(d);
 Directory.Delete(dir);
 }
 static string perform(){
 verify();checkPath(root);
 bool old=exists();string bin=Path.Combine(root,"Engine");string tray=Path.Combine(root,"NetManager Pro.exe");
 if(old&&(!File.Exists(Path.Combine(bin,"Monitor.exe"))||Registry.LocalMachine.OpenSubKey(reg)==null))throw new IOException("Existing service is not managed by this installer.");
 if(old && File.Exists(tray)){
 try{using(var t=File.Open(tray,FileMode.Open,FileAccess.ReadWrite,FileShare.None)){}}
 catch(IOException){throw new IOException("ابتدا آیکون برنامه را از سینی ویندوز ببندید و دوباره تلاش کنید.");}}
 if(remove){
 if(!old)throw new IOException("Service is not installed.");
 stop();runSC("delete "+svc);
 File.Delete(link);File.Delete(tray);clean(bin);Registry.LocalMachine.DeleteSubKeyTree(reg,false);
 string un=Path.Combine(root,"Maintenance.exe");
 if(File.Exists(un)&&!String.Equals(exe,un,StringComparison.OrdinalIgnoreCase))File.Delete(un);
 else if(File.Exists(un))MoveFileEx(un,null,4);
 return "";}
 if(Directory.Exists(root)&&!old&&Directory.Exists(bin))throw new IOException("Destination is not empty.");
 Directory.CreateDirectory(root);
 secure(data,true);string priv=Path.Combine(data,"Private");secure(priv,false);secure(Path.Combine(data,"Public"),true);
 string stage=Path.Combine(root,"Stage-"+Guid.NewGuid().ToString("N"));
 Directory.CreateDirectory(stage);extract(stage);
 string app=Path.Combine(stage,"Monitor.exe");
 var proc=Process.Start(new ProcessStartInfo(app,"--self-test"){UseShellExecute=false,CreateNoWindow=true});
 if(!proc.WaitForExit(90000)||proc.ExitCode!=0)throw new IOException("Runtime self-test failed.");
 string pinfile=Path.Combine(priv,"first.txt");
 if(!File.Exists(Path.Combine(priv,"vault.dat"))&&!File.Exists(pinfile)){
 var bytes=new byte[12];using(var g=RandomNumberGenerator.Create())g.GetBytes(bytes);
 File.WriteAllText(pinfile,BitConverter.ToString(bytes).Replace("-",""),Encoding.ASCII);}
 string prev=Path.Combine(root,"Previous-"+Guid.NewGuid().ToString("N"));
 if(old){stop();Directory.Move(bin,prev);}
 Directory.Move(stage,bin);
 try{
 if(!old)runSC("create "+svc+" binPath= \"\\\""+Path.Combine(bin,"Monitor.exe")+"\\\"\" start= auto obj= \"NT AUTHORITY\\LocalService\" DisplayName= \""+TitleText+"\"");
 string pub=Path.Combine(data,@"Public\port.txt");
 if(File.Exists(pub)) File.Delete(pub);
 start();
 for(int i=0;i<80&&!File.Exists(pub);i++)Thread.Sleep(250);
 if(!File.Exists(pub))throw new IOException("Local service did not start.");
 File.Copy(Path.Combine(bin,"Launcher.exe"),tray,true);
 string un=Path.Combine(root,"Maintenance.exe");if(!String.Equals(un,exe,StringComparison.OrdinalIgnoreCase))File.Copy(exe,un,true);
 using(var k=Registry.LocalMachine.CreateSubKey(reg)){k.SetValue("DisplayName",TitleText);k.SetValue("DisplayVersion","2.1.0");k.SetValue("DisplayIcon",tray);k.SetValue("InstallLocation",root);k.SetValue("UninstallString","\""+un+"\" /remove");}
 shortcut();
 string previousLink=Path.Combine(Path.GetDirectoryName(link),"NetManager Pro 2.0 Enterprise.lnk");
 if(old && File.Exists(previousLink))File.Delete(previousLink);
 }catch{
 if(exists()){stop();if(!old)runSC("delete "+svc);}
 clean(bin);if(old&&Directory.Exists(prev)){Directory.Move(prev,bin);start();}throw;}
 if(old)clean(prev);
 return File.Exists(pinfile)?File.ReadAllText(pinfile):"";
 }
 [System.Runtime.InteropServices.DllImport("kernel32.dll",CharSet=System.Runtime.InteropServices.CharSet.Unicode)]static extern bool MoveFileEx(string from,string to,int flags);
 async void Apply(object sender,EventArgs e){
 try{
 if(!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)){
 Process.Start(new ProcessStartInfo(exe,(remove?"/remove ":"")+"/apply"){UseShellExecute=true,Verb="runas"});Close();return;}
 install.Enabled=false;ControlBox=false;foreach(Control c in Controls)if(c is Button)c.Enabled=false;status.Text="در حال بررسی بسته و اعمال تغییرات…";Refresh();
 string key=await System.Threading.Tasks.Task.Run(()=>perform());
 status.Text=remove?"حذف انجام شد. پس از راه‌اندازی دوبارهٔ ویندوز فایل‌های در حال استفاده آزاد خواهند شد.":"نصب کامل شد. از منوی Start برنامه را باز کنید."+(key.Length>0?"\n\nکد مخفی را برای ساخت اولین مدیر کپی کنید. پس از ورود، کلیپ‌بورد و تاریخچهٔ آن را پاک کنید.":"\nبا حساب قبلی وارد شوید.");
 if(key.Length>0){
 pin.Text="";pin.Width=340;pin.UseSystemPasswordChar=true;pin.Text=key;
 var copy=new Button{Text="کپی کد راه‌اندازی",UseCompatibleTextRendering=true,Left=376,Top=279,Width=246,Height=48};
 copy.Click+=(source,evt)=>{
 try{Clipboard.SetText(key);copy.Text="کپی شد · در برنامه وارد کنید";}
 catch(System.Runtime.InteropServices.ExternalException){copy.Text="دوباره تلاش کنید";}
 };
 Controls.Add(copy);copy.Focus();
 }
 install.Visible=false;
 }catch(Exception err){status.Text="عملیات کامل نشد.\n"+err.Message;install.Enabled=true;}finally{ControlBox=true;foreach(Control c in Controls)if(c is Button)c.Enabled=true;}
 }
 [STAThread]static int Main(string[] args){
 if(Array.IndexOf(args,"/verify")>=0){try{
 verify();using(var st=resource("payload"))using(var z=new ZipArchive(st,ZipArchiveMode.Read)){
 if(z.GetEntry("Monitor.exe")==null||z.GetEntry("Launcher.exe")==null||z.GetEntry("_internal/Assistant.html")==null)return 3;
 foreach(var entry in z.Entries){pathInside(root,entry.FullName);using(var fs=entry.Open())fs.CopyTo(Stream.Null);}
 }using(var form=new Installer()){if(form.Controls.Count<5)return 4;}return 0;}catch{return 5;}}
 Application.EnableVisualStyles();remove=Array.IndexOf(args,"/remove")>=0;
 var app=new Installer();if(Array.IndexOf(args,"/apply")>=0)app.Shown+=(s,e)=>app.Apply(s,e);
 Application.Run(app);return 0;}
}
