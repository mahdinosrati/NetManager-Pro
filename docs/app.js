const root=document.documentElement
const language=document.querySelector('#lang')
let downloads
function render(en){
  root.lang=en?'en':'fa'
  if(downloads!==undefined) document.querySelector('output').textContent=downloads.toLocaleString(root.lang)
  root.dir=en?'ltr':'rtl'
  language.textContent=en?'فارسی':'EN'
  document.title='NetManager Pro 2.2 Enterprise | '+(en?'Network management':'مدیریت شبکه')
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
fetch('https://api.github.com/repos/mahdinosrati/NetManager-Pro/releases/latest')
.then(r=>r.json()).then(data=>{
  const file=data.assets.find(a=>a.name==='Setup.exe')
  downloads=file.download_count
  render(root.lang==='en')
}).catch(()=>{})
