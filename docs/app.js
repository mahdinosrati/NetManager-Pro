const root=document.documentElement
const language=document.querySelector('#lang')
let downloads
function render(en){
  root.lang=en?'en':'fa'
  if(downloads!==undefined) document.querySelector('output').textContent=downloads.toLocaleString(root.lang)
  root.dir=en?'ltr':'rtl'
  language.textContent=en?'فارسی':'EN'
  document.title='NetManager Pro 4.0 Enterprise | '+(en?'Network management':'مدیریت شبکه')
}
render(new URLSearchParams(location.search).get('lang')==='en')
language.onclick=()=>{
  render(root.lang==='fa')
  history.replaceState(null,'','?lang='+root.lang+location.hash)
}
document.querySelector('#theme').onclick=()=>root.classList.toggle('dark')
const zoom=document.querySelector('#zoom')
const slides=[...document.querySelectorAll('[data-shot]')]
slides.forEach((button,i)=>{
  button.onclick=()=>{
    slides.forEach(b=>b.setAttribute('aria-pressed',String(b===button)))
    zoom.href=zoom.firstElementChild.src='screenshots/'+button.dataset.shot+(button.dataset.ext||'.png')
    zoom.firstElementChild.alt=button.innerText
  }
  button.onkeydown=e=>{
    if(!['ArrowLeft','ArrowRight'].includes(e.key))return
    const next=slides[(i+slides.length+((e.key==='ArrowRight')===(root.dir==='ltr')?1:-1))%slides.length]
    next.focus()
    next.click()
  }
})
fetch('https://api.github.com/repos/mahdinosrati/NetManager-Pro/releases/tags/v4.0.0')
.then(r=>r.json()).then(data=>{
  const file=data.assets.find(a=>a.name==='Setup.exe')
  downloads=file.download_count
  render(root.lang==='en')
}).catch(()=>{})

const installer=document.querySelector('#installer'),result=document.querySelector('#result')
const states={
 busy:['در حال محاسبهٔ هش…','Calculating hash…'],
 ok:['فایل با نسخهٔ ۴.۰ منتشرشده مطابقت دارد.','File matches the published 4.0 installer.'],
 bad:['فایل با نسخهٔ ۴.۰ مطابقت ندارد. آن را اجرا نکنید.','File does not match version 4.0. Do not run it.'],
 error:['بررسی انجام نشد. از راهنمای بررسی دستی استفاده کنید.','Check failed. Use the manual verification guide.']
}
function displayResult(state){
 result.dataset.state=state
 result.replaceChildren(...states[state].map((text,i)=>Object.assign(document.createElement('span'),{lang:i?'en':'fa',textContent:text})))
}
let checkNumber=0
installer.onchange=async()=>{
 const id=++checkNumber,file=installer.files[0]
 if(!file)return result.replaceChildren()
 if(file.size!==31516672)return displayResult('bad')
 displayResult('busy')
 try{
  const bytes=await crypto.subtle.digest('SHA-256',await file.arrayBuffer())
  const hex=Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('')
  if(id===checkNumber)displayResult(hex===document.querySelector('#digest').textContent?'ok':'bad')
 }catch{if(id===checkNumber)displayResult('error')}
}
