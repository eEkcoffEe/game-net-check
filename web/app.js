let snapshot={connections:[],candidates:[],events:[],stats:{},collectors:{}};
const $=s=>document.querySelector(s);
async function api(path,options){const r=await fetch(path,options);if(!r.ok)throw new Error(await r.text());return r.headers.get('content-type')?.includes('json')?r.json():r.text()}
async function init(){
 const ps=await api('/api/processes'); ps.forEach(p=>{$('#process').add(new Option(p.name+' ('+p.pid+')',p.name))});
 const ips=await api('/api/local-ips'); ips.ips.forEach(ip=>$('#ip').add(new Option(ip,ip)));
 render();
}
function esc(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function fmt(v){const d=new Date((v||0)*1000);return v?d.toLocaleTimeString():''}
function render(){
 const s=snapshot.stats||{};['total','tcp','udp','problems','proxy'].forEach(k=>$('#'+k).textContent=s[k]||0);
 const q=$('#search').value.toLowerCase(),f=$('#filter').value;
 const rows=(snapshot.connections||[]).filter(c=>{
  if(f==='problem'&&!c.needs_attention)return false;if(f==='proxy'&&!c.candidate)return false;
  if(f==='tcp'&&c.protocol!=='TCP')return false;if(f==='udp'&&c.protocol!=='UDP')return false;
  return !q||(c.remote_ip||'').includes(q)||(c.domain||'').toLowerCase().includes(q)
 });
 $('#rows').innerHTML=rows.map(c=>`<tr class="${c.needs_attention?'problem':''}"><td>${esc(c.process)}</td><td>${esc(c.pid)}</td><td>${esc(c.protocol)}</td><td>${esc(c.domain||'—')}<br><small>${esc(c.domain_source||'')}</small></td><td>${esc(c.remote_ip)}</td><td>${esc(c.remote_port)}</td><td>${esc(c.local_port)}</td><td>${esc(c.sent_packets)}</td><td>${esc(c.recv_packets)}</td><td>${Math.round((c.reply_ratio||0)*100)}</td><td>${esc(c.sent_bytes)} / ${esc(c.recv_bytes)}</td><td>${fmt(c.last_reply)}</td><td>${esc(c.status)}</td><td>${esc(c.finding)}</td><td>${esc(c.recommendation)}</td></tr>`).join('');
 $('#candidates').innerHTML=(snapshot.candidates||[]).map(c=>`<div><b>${esc(c.value)}</b> — ${esc(c.reason)}<br><small>${esc(c.recommendation)} · соединений: ${(c.connections||[]).length}</small></div>`).join('')||'Нет кандидатов';
 $('#events').innerHTML=(snapshot.events||[]).map(e=>`<div class="event">${fmt(e.time)} [${esc(e.kind)}] ${esc(e.message)}</div>`).join('');
 const coll=snapshot.collectors||{}; const dur=snapshot.duration||0;
 $('#status').textContent=`ETW: ${coll.etw?.state||'—'} · Npcap: ${coll.npcap?.state||'—'} · ${String(Math.floor(dur/60)).padStart(2,'0')}:${String(dur%60).padStart(2,'0')}`;
}
async function refresh(){try{snapshot=await api('/api/status');render()}catch(e){$('#status').textContent='Сервер недоступен'}} 
$('#start').onclick=async()=>{let process=$('#process').value,manual=$('#manual').value.trim();let pid=null;if(/^\\d+$/.test(manual))pid=Number(manual);else if(manual)process=manual;try{await api('/api/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({process,pid,local_ip:$('#ip').value})});await refresh()}catch(e){alert(e.message)}};
$('#stop').onclick=()=>api('/api/stop',{method:'POST'}).then(refresh);
$('#clear').onclick=()=>api('/api/clear',{method:'POST'}).then(refresh);
$('#theme').onclick=()=>document.body.classList.toggle('dark');
$('#filter').onchange=render;$('#search').oninput=render;
function candidateValues(){return (snapshot.candidates||[]).map(c=>c.value)}
async function copy(text){await navigator.clipboard.writeText(text)}
$('#copyIP').onclick=()=>copy(candidateValues().filter(v=>/^\\d+\\.\\d+\\.\\d+\\.\\d+(\\/32)?$/.test(v)).join('\\n'));
$('#copyDomains').onclick=()=>copy(candidateValues().filter(v=>!/^\\d+\\.\\d+/.test(v)).join('\\n'));
$('#download').onclick=()=>location.href='/api/candidates/podkop';
init();setInterval(refresh,1000);
