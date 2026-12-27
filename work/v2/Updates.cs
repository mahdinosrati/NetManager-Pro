using System;
using System.IO;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

static class Updates {
 const string title="NetManager Pro • GitHub";
 const string api="https://api.github.com/repos/mahdinosrati/NetManager-Pro/releases/latest";
 const string release="https://github.com/mahdinosrati/NetManager-Pro/releases/download/";
 public class Asset {public string name {get;set;} public string digest {get;set;} public long size {get;set;}}
 public class Release {public string tag_name {get;set;} public bool draft {get;set;} public bool prerelease {get;set;} public Asset[] assets {get;set;}}
 static bool busy;
 static WebClient Client(){
  ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
  var c=new WebClient();
  c.Headers["User-Agent"]="NetManager-Pro/3.0-preview";
  return c;
 }
 public static Release Latest(){
  using(var c=Client()){
   var r=new JavaScriptSerializer().Deserialize<Release>(c.DownloadString(api));
   Version v;
   if(r.draft||r.prerelease||String.IsNullOrEmpty(r.tag_name)||!Version.TryParse(r.tag_name.Substring(1),out v)||v.Build<0||v.Revision!=-1||"v"+v!=r.tag_name)throw new InvalidDataException();
   return r;
  }
 }
 public static void Check(Stream file,Asset a,string digest){
  if(file.Length!=a.size)throw new InvalidDataException();
  using(var sha=SHA256.Create()){
   var hash=BitConverter.ToString(sha.ComputeHash(file)).Replace("-","");
   if(!hash.Equals(digest,StringComparison.OrdinalIgnoreCase)||!String.Equals("sha256:"+hash,a.digest,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException();
  }
 }
 public static void Save(Release r,string path){
  var a=Array.Find(r.assets,x=>x.name=="Setup.exe");
  if(a==null||a.size<=0||a.size>268435456)throw new InvalidDataException();
  var url=release+r.tag_name+"/";
  string part=path+"."+Guid.NewGuid().ToString("N")+".part";
  try{
   using(var c=Client()){
    var hash=c.DownloadString(url+"Setup.sha256").Trim().Split(' ','\t')[0];
    using(var input=c.OpenRead(url+"Setup.exe"))
    using(var output=new FileStream(part,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None)){
     var buffer=new byte[65536];int n;
     while((n=input.Read(buffer,0,buffer.Length))>0){
      if(output.Length+n>a.size)throw new InvalidDataException();
      output.Write(buffer,0,n);
     }
     output.Position=0;Check(output,a,hash);
    }
    File.Move(part,path);
   }
  }finally{if(File.Exists(part))File.Delete(part);}
 }
 public static bool Newer(Version remote,Version installed,bool preview){
  var stable=new Version(installed.Major,installed.Minor,installed.Build);
  return remote>stable || (preview && remote==stable);
 }
 public static async void Run(NotifyIcon icon){
  if(busy){MessageBox.Show("بررسی یا دریافت هنوز در حال انجام است.",title);return;}
  busy=true;
  try{
   var r=await Task.Run(()=>Latest());
   var current=Assembly.GetExecutingAssembly().GetName().Version;
   if(!Newer(new Version(r.tag_name.Substring(1)),current,Assembly.GetExecutingAssembly().GetCustomAttributes(typeof(AssemblyInformationalVersionAttribute),false).Length>0 && Application.ProductVersion.Contains("-"))){
    MessageBox.Show("نسخهٔ جدیدتری پیدا نشد. نسخهٔ فعلی "+current.ToString(3),title);return;
   }
   using(var dialog=new SaveFileDialog{Title="ذخیرهٔ نسخهٔ "+r.tag_name,FileName="Setup.exe",Filter="Setup.exe|Setup.exe"}){
    if(dialog.ShowDialog()!=DialogResult.OK)return;
    string path=dialog.FileName;
    if(File.Exists(path)||!String.Equals(Path.GetFileName(path),"Setup.exe",StringComparison.OrdinalIgnoreCase)){
     MessageBox.Show("پوشه‌ای بدون فایل Setup.exe انتخاب کنید و نام فایل را تغییر ندهید.",title);return;
    }
    icon.ShowBalloonTip(3000,title,"در حال دریافت و بررسی بسته…",ToolTipIcon.Info);
    await Task.Run(()=>Save(r,path));
    if(MessageBox.Show("اندازه و هش نسخهٔ "+r.tag_name+" تأیید شد. این بررسی جایگزین امضای ناشر نیست.\n"+path+"\nپنجره‌ها را ببندید و سپس فایل را دستی اجرا کنید. از سینی ویندوز خارج می‌شوید؟",title,MessageBoxButtons.YesNo)==DialogResult.Yes)Application.ExitThread();
   }
  }catch(InvalidDataException){MessageBox.Show("اطلاعات انتشار، اندازه یا هش بسته معتبر نیست. فایل ذخیره نشد.",title);}
  catch(Exception){MessageBox.Show("به‌روزرسانی انجام نشد. دسترسی به GitHub و مجوز نوشتن در پوشه را بررسی کنید.",title);}
  finally{busy=false;}
 }
}
