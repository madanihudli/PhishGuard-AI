
let T={}, lang=localStorage.getItem("pg_lang")||"en";
async function loadLang(){
  T=await(await fetch(`/api/i18n/${lang}`)).json();
  const meta=await(await fetch("/api/langs")).json();
  document.documentElement.dir=meta[lang]?.dir||"ltr";
  document.documentElement.lang=lang;
  document.querySelectorAll("[data-i18n]").forEach(el=>{const k=el.dataset.i18n;if(T[k])el.textContent=T[k];});
  document.querySelectorAll("[data-i18n-ph]").forEach(el=>{const k=el.dataset.i18nPh;if(T[k])el.placeholder=T[k];});
  const sel=document.getElementById("langSelect");
  if(sel&&!sel.options.length){for(const[k,v]of Object.entries(meta)){const o=document.createElement("option");o.value=k;o.textContent=v.name;if(k===lang)o.selected=true;sel.appendChild(o);}}
}
function t(k){return T[k]||k;}
function setLang(l){lang=l;localStorage.setItem("pg_lang",l);loadLang().then(()=>{if(typeof refreshDynamic==="function")refreshDynamic();});}
async function analyze(){
  const content=document.getElementById("inputText").value.trim();
  if(!content)return alert("Please enter content to analyze.");
  const inputType=window.currentTab==="url"?"url":"message";
  const res=await fetch("/api/analyze",{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({content,input_type:inputType,lang})});
  showResult(await res.json());
}
function verdictClass(v){return v==="Safe"?"v-Safe":v==="Suspicious"?"v-Suspicious":"v-Fraudulent";}
function verdictLabel(v){return v==="Safe"?t("safe"):v==="Suspicious"?t("suspicious"):t("fraudulent");}
function scoreColor(s){return s>=70?"var(--fraud)":s>=35?"var(--susp)":"var(--safe)";}
function showResult(d){
  const box=document.getElementById("result");box.style.display="block";
  document.getElementById("verdictBadge").className="verdict-badge "+verdictClass(d.verdict);
  document.getElementById("verdictBadge").textContent=verdictLabel(d.verdict);
  document.getElementById("scoreNum").textContent=d.score+"/100";
  document.getElementById("scoreFill").style.width=d.score+"%";
  document.getElementById("scoreFill").style.background=scoreColor(d.score);
  const ul=document.getElementById("reasonList");ul.innerHTML="";
  (d.reasons||[]).forEach(r=>{const li=document.createElement("li");li.textContent=r;ul.appendChild(li);});
  const hl=document.getElementById("highlightBox");
  if(d.highlight&&d.highlight.length&&d.input_type!=="url"){
    hl.style.display="block";let text=d.content||"";
    d.highlight.forEach(p=>{text=text.replace(new RegExp(p.replace(/[.*+?^${}()|[\]\\]/g,"\\$&"),"gi"),m=>`<span class="hl">${m}</span>`);});
    hl.innerHTML=`<h3>${t("highlighted")}</h3><p>${text}</p>`;
  } else hl.style.display="none";
  const fb=document.getElementById("feedback");fb.style.display="flex";fb.dataset.id=d.id;
  document.getElementById("fbMsg").textContent="";
}
async function sendFeedback(correct){
  const fb=document.getElementById("feedback");
  await fetch("/api/feedback",{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({history_id:+fb.dataset.id,correct})});
  document.getElementById("fbMsg").textContent=t("thanks");
}
function setTab(tab){
  window.currentTab=tab;
  document.querySelectorAll(".tab").forEach(b=>b.classList.toggle("active",b.dataset.tab===tab));
  document.getElementById("inputText").placeholder=tab==="url"?t("ph_url"):t("ph_message");
  document.getElementById("qrCard").style.display=tab==="qr"?"block":"none";
  document.getElementById("analyzeBtn").style.display=tab==="qr"?"none":"inline-block";
}
async function uploadQR(){
  const f=document.getElementById("qrFile").files[0];
  if(!f)return alert("Choose an image first.");
  const fd=new FormData();fd.append("qr",f);
  const res=await fetch("/api/qr",{method:"POST",body:fd});
  const d=await res.json();
  const box=document.getElementById("qrResult");box.style.display="block";
  if(d.error){box.innerHTML=`<p style="color:var(--fraud)">${d.error==="no_qr"?t("qr_fail"):d.message||d.error}</p>`;return;}
  box.innerHTML=`<h3>${t("result")}</h3><div class="decoded">QR: ${d.decoded}</div>`;
  showResult(d);
}
function initIndex(){
  document.querySelectorAll(".tab").forEach(b=>b.onclick=()=>setTab(b.dataset.tab));
  setTab("message");
  document.getElementById("analyzeBtn").onclick=analyze;
  document.getElementById("qrBtn").onclick=uploadQR;
}
async function loadHistory(){
  const rows=await(await fetch("/api/history")).json();
  const tb=document.querySelector("#historyTable tbody");
  if(!rows.length){document.getElementById("emptyMsg").style.display="block";document.getElementById("historyTable").style.display="none";return;}
  document.getElementById("emptyMsg").style.display="none";document.getElementById("historyTable").style.display="table";
  tb.innerHTML="";
  rows.forEach(r=>{
    const tr=document.createElement("tr");
    tr.innerHTML=`<td>${r.input_type}</td><td style="max-width:320px;word-break:break-all">${r.content.slice(0,120)}</td>
      <td><span class="verdict-badge ${verdictClass(r.verdict)}" style="font-size:.75rem">${verdictLabel(r.verdict)}</span></td>
      <td>${r.score}</td><td>${r.created_at.slice(0,16).replace("T"," ")}</td>
      <td><button class="btn danger" onclick="delItem(${r.id})">${t("delete")}</button></td>`;
    tb.appendChild(tr);
  });
}
async function delItem(id){await fetch(`/api/history/${id}`,{method:"DELETE"});loadHistory();}
function exportCSV(){
  fetch("/api/history").then(r=>r.json()).then(rows=>{
    let csv="id,type,verdict,score,date,content\n";
    rows.forEach(r=>{csv+=`${r.id},${r.input_type},${r.verdict},${r.score},${r.created_at},"${r.content.replace(/"/g,'""')}"\n`;});
    const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([csv],{type:"text/csv"}));a.download="phishguard_history.csv";a.click();
  });
}
async function refreshDynamic(){
  if(document.getElementById("statsBox")){
    const s=await(await fetch("/api/stats")).json();
    document.getElementById("sTotal").textContent=s.total;
    document.getElementById("sAvg").textContent=s.avg_score;
    const bv=document.getElementById("byVerdict"),bt=document.getElementById("byType");
    bv.innerHTML="";bt.innerHTML="";
    const labels={Safe:t("safe"),Suspicious:t("suspicious"),Fraudulent:t("fraudulent")};
    for(const[k,v]of Object.entries(s.by_verdict))bv.innerHTML+=`<div class="stat"><div class="num">${v}</div><div class="lbl">${labels[k]||k}</div></div>`;
    for(const[k,v]of Object.entries(s.by_type))bt.innerHTML+=`<div class="stat"><div class="num">${v}</div><div class="lbl">${k.toUpperCase()}</div></div>`;
    if(!s.total){bv.innerHTML=`<p class="lead">${t("empty")}</p>`;bt.innerHTML="";}
  }
  if(document.getElementById("historyTable"))loadHistory();
}
window.addEventListener("DOMContentLoaded",async()=>{
  await loadLang();
  const sel=document.getElementById("langSelect");
  if(sel)sel.onchange=()=>setLang(sel.value);
  if(document.getElementById("analyzeBtn"))initIndex();
  if(document.getElementById("statsBox"))refreshDynamic();
  if(document.getElementById("datasetsTable"))loadDatasets();
});
async function loadDatasets(){
  const data=await(await fetch("/api/datasets")).json();
  const tb=document.querySelector("#datasetsTable tbody");tb.innerHTML="";
  data.forEach(d=>{
    const tr=document.createElement("tr");
    tr.innerHTML=`<td><b>${d.name}</b></td><td>${d.records}</td><td><a href="${d.url}" target="_blank" rel="noopener" style="color:var(--accent)">${d.source}</a></td><td style="color:var(--muted)">${d.description}</td>`;
    tb.appendChild(tr);});
}
