using System;
using System.IO;
using System.Diagnostics;
using System.Windows.Forms;
using System.Drawing;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
[assembly:AssemblyTitle("NetManager Pro 2.1 Enterprise")]
[assembly:AssemblyVersion("2.1.0.0")]
class Launcher:ApplicationContext{
 const string title="NetManager Pro 2.1 Enterprise";
 NotifyIcon icon=new NotifyIcon();
 static void Open(){
 try{
 int port=Int32.Parse(File.ReadAllText(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),@"NetManagerPro2\Public\port.txt")));
 if(port<1024||port>65535)throw new Exception();
 string url="http://127.0.0.1:"+port+"/";
 string edge=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),@"Microsoft\Edge\Application\msedge.exe");
 if(File.Exists(edge))Process.Start(edge,"--app="+url+" --window-size=1480,980");
 else Process.Start(new ProcessStartInfo(url){UseShellExecute=true});
 }catch{MessageBox.Show("سرویس محلی در دسترس نیست. NetManagerPro2 را در Services بررسی کنید.",title);}}
 public Launcher(){
 var menu=new ContextMenuStrip();
 menu.Items.Add("باز کردن برنامه",null,(s,e)=>Open());
 menu.Items.Add("به‌روزرسانی از GitHub",null,(s,e)=>Updates.Run(icon));
 menu.Items.Add("بررسی بستهٔ محلی",null,(s,e)=>UpdateFile());
 menu.Items.Add("خروج از سینی ویندوز",null,(s,e)=>ExitThread());
 icon.Icon=Icon.ExtractAssociatedIcon(Application.ExecutablePath);icon.Text=title;icon.ContextMenuStrip=menu;icon.Visible=true;icon.DoubleClick+=(s,e)=>Open();Open();}
 void UpdateFile(){
 using(var f=new OpenFileDialog{Filter="Setup.exe|Setup.exe"}){
 if(f.ShowDialog()!=DialogResult.OK)return;
 string hex;using(var sha=SHA256.Create())using(var stream=File.OpenRead(f.FileName))hex=BitConverter.ToString(sha.ComputeHash(stream)).Replace("-","");
 var check=new Form{Text=title,ClientSize=new Size(650,205),StartPosition=FormStartPosition.CenterScreen};
 var expect=new TextBox{Left=15,Top=92,Width=610};var ok=new Button{Text="بررسی و اجرای نصب‌کننده",Left=300,Top=138,Height=46,Width=250};
 check.Controls.Add(new Label{Left=15,Top=14,Width=620,Height=72,Text="فقط از منبع معتبر دریافت کنید. مقدار رسمی SHA256 را از مسیری مستقل وارد کنید.\nبا اجرا، آیکون سینی بسته می‌شود. قبل از ادامه پنجره‌های برنامه را ببندید."});
 check.Controls.Add(expect);check.Controls.Add(ok);ok.Click+=(s,e)=>{if(!hex.Equals(expect.Text.Trim(),StringComparison.OrdinalIgnoreCase)){MessageBox.Show("مقدار صحیح نیست.");return;}Process.Start(new ProcessStartInfo(f.FileName){UseShellExecute=true});check.Close();ExitThread();};check.ShowDialog();}}
 protected override void ExitThreadCore(){icon.Visible=false;icon.Dispose();base.ExitThreadCore();}
 [STAThread]static void Main(){
 Application.EnableVisualStyles();bool first;
 using(var m=new Mutex(true,@"Local\NetManagerProTray2",out first)){if(first)Application.Run(new Launcher());else Open();}
 }}
