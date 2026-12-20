const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt = ts => ts ? new Date(ts*1000).toLocaleString() : '-';
let currentTab = 'overview';

async function api(path, opts){
  const options = {headers:{'Content-Type':'application/json'}, ...opts};
  if((options.method || 'GET')==='GET' && globalThis.AbortSignal?.timeout){
    const timeout=AbortSignal.timeout(15000);
    if(!options.signal) options.signal=timeout;
    else if(AbortSignal.any) options.signal=AbortSignal.any([options.signal,timeout]);
  }
  const r = await fetch(path, options);
  if(r.status === 401){ location.href='/'; throw new Error('unauthorized'); }
  if(!r.ok) throw new Error('HTTP '+r.status);
  return await r.json();
}
function kv(o){ return Object.entries(o).map(([k,v])=>`<span class="tag">${esc(k)}: ${esc(typeof v==='object'?JSON.stringify(v):v)}</span>`).join(' '); }

const tabLoaders = {
  overview:loadOverview, sessions:loadSessions, minecraft:loadMinecraft,
  events:loadEvents, creds:loadCreds, decoys:loadDecoys, analysis:loadAnalysis,
  graph:loadGraph, samples:loadSamples, personas:loadPersonas, simulators:loadSimulators,
  ports:()=>Promise.all([loadPorts(),loadSoftware()]), real:loadReal, monitor:loadMonitor,
  ai:loadAI, integrity:loadIntegrity, settings:loadSettings,
  evidence:()=>Promise.all([loadReports(),loadStatus()])
};
let tabVersion=0, actionVersion=0;
async function withFeedback(action){
  const view=++actionVersion, error=$('#console-error');
  error.hidden=true;
  try {
    await action();
  } catch {
    if(view===actionVersion) error.hidden=false;
  }
}
function setTab(t){
  ++tabVersion;
  closeModal();
  if(currentTab==='real'&&t!=='real') cancelReal();
  if(currentTab==='creds') maskCredential();
  if(currentTab==='events') cancelEvents();
  currentTab = t;
  document.querySelectorAll('nav button').forEach(b=>{
    b.classList.toggle('active', b.dataset.tab===t);
    if(b.dataset.tab===t) b.setAttribute('aria-current','page'); else b.removeAttribute('aria-current');
  });
  for(const name of Object.keys(tabLoaders)){
    $('#tab-'+name).style.display = name===t ? '' : 'none';
  }
  return withFeedback(tabLoaders[t]);
}
// Reload the view only. A failed write may already have reached the server.
$('#retry-tab').onclick=()=>setTab(currentTab);
document.querySelectorAll('nav button').forEach(b=>b.onclick=()=>setTab(b.dataset.tab));

let overviewLoading = false;
async function loadOverview(){
  if(overviewLoading || document.hidden) return;
  overviewLoading = true;
  const error = $('#overview-error');
  try {
    const d = await api('/api/overview');
    renderOverview(d);
    error.hidden = true;
  } catch {
    error.textContent = '总览更新失败，当前数据可能已过期。15 秒后自动重试。';
    error.hidden = false;
  } finally {
    overviewLoading = false;
  }
}
function renderOverview(d){
  $('#hostinfo').textContent = d.host + ' · ' + d.persona_count + ' personas';
  $('#sesspill').textContent = '活跃会话 ' + (d.sessions_active??0);
  $('#timepill').textContent = new Date(d.as_of*1000).toLocaleTimeString();
  const c = [
    ['会话总数','sessions_total',''], ['进行中','sessions_active','green'],
    ['24h 会话','sessions_24h','blue'], ['事件总数','events_total',''],
    ['24h 事件','events_24h','blue'], ['捕获凭据','creds_total','red'],
    ['诱饵触发','triggers_total','purple'], ['分析发现','findings_total','yellow'],
    ['上传文件','uploads_total','red'], ['命令执行','commands_total',''],
  ];
  $('#cards').innerHTML = c.map(([l,k,cls])=>`<div class="card"><div class="label">${l}</div><div class="value ${cls}">${esc(d[k]??0)}</div></div>`).join('');
  renderBars('#topports', d.top_ports.map(x=>({name: ':'+x.dest_port, n:x.n, extra:x.srcs+' src'})));
  renderBars('#topsources', d.top_sources.map(x=>({name:x.source_ip, n:x.n, extra:x.ports+' ports'})));
  renderBars('#bytype', d.by_type.map(x=>({name:x.event_type, n:x.n})));
  $('#recent').innerHTML = '<tr><th>时间</th><th>来源</th><th>端口</th><th>服务</th><th>类型</th><th>Persona</th><th>数据</th></tr>' +
    d.recent.map(e=>`<tr><td class="mono">${fmt(e.ts)}</td><td class="mono">${esc(e.source_ip)}</td><td>${esc(e.dest_port)}</td>
      <td>${esc(e.service_id)}</td><td><span class="tag">${esc(e.event_type)}</span></td><td>${esc(e.persona_id)}</td>
      <td class="small mono">${esc((e.data||'').slice(0,220))}</td></tr>`).join('');
  drawChart(d.series);
}
function renderBars(sel, rows){
  const max = Math.max(1, ...rows.map(r=>r.n));
  $(sel).innerHTML = rows.length ? rows.map(r=>`<div class="bar"><div class="name" title="${esc(r.name)}">${esc(r.name)}</div>
    <div class="track"><div class="fill" style="width:${Math.max(2,(r.n/max)*100)}%"></div></div>
    <div class="num">${r.n}${r.extra?' · '+esc(r.extra):''}</div></div>`).join('') : '<div class="empty">暂无数据</div>';
}
function drawChart(series){
  const chart = $('#chart');
  if(!series.length){ chart.textContent = '过去 24 小时暂无事件'; return; }
  const max = Math.max(1,...series.map(x=>x.n));
  chart.innerHTML = '<table aria-label="每小时事件数"><thead><tr><th>小时（本地时间）</th><th>相对峰值</th><th>事件数</th></tr></thead><tbody>' +
    [...series].reverse().map(({bucket,n})=>{
      const hour = new Date(bucket*1000).toLocaleString('zh-CN',{month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit'});
      return `<tr><td>${esc(hour)}</td><td><meter min="0" max="${max}" value="${Number(n)}" aria-label="${esc(hour)} 事件数" title="${Number(n)} / ${max}"></meter></td><td>${Number(n)}</td></tr>`;
    }).join('') + '</tbody></table>';
}

const mcForm = $('#mc-form');
let mcPage = {cursors:[''], next:null}, mcLoad = 0;
function mcRow(item, labels){
  const {action, channel, result, step, previous, gap_ms, streak, ...details} = item.data;
  const color = ['invalid','error','denied'].includes(result) ? 'red' :
    result==='incomplete' ? 'yellow' : ['reply','allowed'].includes(result) ? 'green' : '';
  const priority = ['reason','app','method','status','file_kind','power','dimension','phase',
                    'intent_name','engine','instance_found','category','version','prior_seen','last_action','observations','active_ms'];
  const states = {running:'运行中',starting:'启动中',stopped:'已停止'};
  if(details.instance_state) details.instance_state=states[details.instance_state];
  if(details.engine) details.engine=labels.engine[details.engine];
  const entries = Object.entries(details);
  const fields = entries.sort(([a],[b])=>Number(priority.includes(b))-Number(priority.includes(a))).map(([k,v])=>{
    const text = k==='last_action' ? labels.action[v] : typeof v==='boolean' ? (v?'是':'否') : v;
    const warn = ['prior_seen','same_version','port_match','magic_ok','padding_ok','instance_found'].includes(k) && v===false;
    return `<span class="mc-pair${warn?' mc-notice':''}"><span class="muted">${esc(labels.fields[k])}</span> ${esc(text)}</span>`;
  });
  const extra = fields.length > 6 ? `<details><summary>另有 ${fields.length-6} 项详情</summary>${fields.slice(6).join('')}</details>` : '';
  const from = previous ? `<div class="muted small">上一步 ${esc(labels.action[previous])} · +${esc(gap_ms)} ms</div>` : '';
  const repeated = streak ? `<span class="tag yellow">连续 ${esc(streak)} 次</span>` : '';
  return `<article>
    <div><div class="small muted">${esc(fmt(item.ts))}</div><div class="mono">${esc(item.source_ip)} → ${esc(item.dest_port)}</div>
    <button type="button" class="mono" data-session="${esc(item.session_id)}">${esc(item.session_id)}</button></div>
    <div><span class="tag blue">${esc(labels.channel[channel])}</span>
      <span class="tag ${color}">${esc(labels.result[result])}</span>${repeated}
      <div><b>${step?'#'+esc(step)+' · ':''}${esc(labels.action[action])}</b></div>${from}</div>
    <div class="small">${fields.slice(0,6).join('')}${extra}</div></article>`;
}
async function loadMinecraft(direction=0){
  const load = ++mcLoad;
  const activeExtra = [...$('#mc-extra').querySelectorAll('select,input')].filter(el=>el.value).length;
  $('#mc-extra-count').textContent = activeExtra ? ' · 已选 '+activeExtra+' 项' : '';
  const params = direction ? new URLSearchParams(mcPage.params) : new URLSearchParams(new FormData(mcForm));
  const cursors = direction ? [...mcPage.cursors] : [''];
  if(direction>0) cursors.push(mcPage.next);
  if(direction<0) cursors.pop();
  if(direction) params.set('until',mcPage.until);
  params.set('before',cursors[cursors.length-1]);
  $('#mc-prev').disabled = $('#mc-next').disabled = true;
  $('#mc-status').textContent='正在查询…';
  try {
    const d = await api('/api/minecraft?'+params);
    if(load!==mcLoad) return;
    for(const select of mcForm.querySelectorAll('select:not([name=hours])')){
      if(select.options.length===1){
        const options = Object.entries(d.labels[select.name]);
        if(select.name==='action') options.sort((a,b)=>a[1].localeCompare(b[1],'zh-CN'));
        for(const [value,label] of options) select.add(new Option(label,value));
      }
    }
    const stats = [['n','活动记录','blue'],['sessions','会话',''],['sources','来源 IP','purple'],
                   ['replies','已响应','green'],['anomalies','异常 / 未完成','red'],['denied','拒绝','']];
    $('#mc-cards').innerHTML = stats.map(([k,label,color])=>
      `<div class="card"><div class="label">${label}</div><div class="value ${color}">${esc(d.summary[k].toLocaleString())}</div></div>`).join('');
    $('#mc-feed').innerHTML=d.items.map(item=>mcRow(item,d.labels)).join('')||
      '<div class="empty">该时段内没有匹配的 MC 活动。仅显示升级后产生的记录。</div>';
    mcPage={params,until:d.until,cursors,next:d.next};
    $('#mc-status').textContent='第 '+cursors.length+' 页 · 截至 '+fmt(d.until/1000);
    $('#mc-prev').disabled = cursors.length===1;
    $('#mc-next').disabled = !d.next;
  } catch(e) {
    if(load!==mcLoad) return;
    $('#mc-cards').replaceChildren();
    $('#mc-feed').textContent = e.message==='HTTP 400' ? '请检查筛选条件、响应码或会话 ID。' : '查询未完成，请缩短时间范围或稍后重试。';
    $('#mc-status').textContent='查询失败';
  }
}
mcForm.onsubmit=e=>{e.preventDefault(); loadMinecraft();};
mcForm.elements.namedItem('focus').onchange=()=>mcForm.requestSubmit();
mcForm.oninput=()=>{
  $('#mc-prev').disabled = $('#mc-next').disabled = true;
  $('#mc-status').textContent='筛选条件已修改，请查询';
};
$('#mc-reset').onclick=()=>{mcForm.reset(); loadMinecraft();};
$('#mc-next').onclick=()=>loadMinecraft(1);
$('#mc-prev').onclick=()=>loadMinecraft(-1);
$('#mc-feed').onclick=e=>{
  const b=e.target.closest('button[data-session]');
  if(!b) return;
  mcForm.reset();
  mcForm.elements.namedItem('hours').value=mcPage.params.get('hours');
  mcForm.elements.namedItem('session').value=b.dataset.session;
  loadMinecraft();
  mcForm.scrollIntoView({block:'nearest'});
};

let sessionsView=0;
async function loadSessions(){
  const view=++sessionsView;
  const ip = $('#sess-ip').value.trim();
  const d = await api('/api/sessions?limit=300&ip='+encodeURIComponent(ip));
  if(view!==sessionsView || currentTab!=='sessions') return;
  if(!d.sessions.length){
    $('#sessions').innerHTML='<div class="empty">无会话</div>';
    return;
  }
  $('#sessions').innerHTML = `<table><tr><th>开始</th><th>来源</th><th>端口</th><th>服务</th><th>Persona</th>
    <th>状态</th><th>事件</th><th>认证✓/✗</th><th>命令</th><th>Session</th></tr>` +
    d.sessions.map(s=>`<tr class="click" data-key="${esc(s.session_id)}">
      <td class="mono">${fmt(s.started)}</td><td class="mono">${esc(s.source_ip)}</td><td>${esc(s.dest_port)}</td>
      <td>${esc(s.service_id)}</td><td>${esc(s.persona_id)}</td><td><span class="tag ${s.status==='active'?'green':''}">${esc(s.status)}</span></td>
      <td>${esc(s.event_count)}</td><td>${esc(s.auth_ok)}/${esc(s.auth_fail)}</td><td>${esc(s.cmd_count)}</td>
      <td class="mono small">${esc(s.session_id)}</td></tr>`).join('') + '</table>';
}

function objOf(v){
  try{const o=JSON.parse(v);return o && typeof o==='object'?o:{};}catch{return {};}
}
const evValues = {success:'成功',failed:'失败',error:'错误',reply:'响应',invalid:'格式异常',denied:'拒绝',
  ignored:'未响应',seen:'收到',allowed:'模拟通过',closed:'结束',incomplete:'未完成',missing:'未找到'};
function guardLine(d){
  const port=d.port?' · '+d.port:'';
  const types=Object.entries(d.types||{}).map(([k,v])=>esc(k)+' × '+esc(v)).join(' · ');
  return `<div class="guard-line"><strong>${esc(d.label)}</strong>
    <span class="tag yellow">${esc(d.count)} ${esc(d.unit)}</span>
    <span class="muted">${esc(d.protocol)}${esc(port)}</span>
    <time>${esc(fmt(d.first_ts))}${d.first_ts!==d.last_ts?' 至 '+esc(fmt(d.last_ts)):''}</time>${types?`<div class="small">${types}</div>`:''}</div>`;
}
function eventDetail(e){
  const x=objOf(e.context_json);
  const labels=[x.group||e.event_type,evValues[x.outcome],x.method,x.status,x.tls?'TLS':null,
    x.direction==='client'?'客户端':x.direction==='server'?'服务端':null,
    x.elapsed_ms!=null?'起始 +'+x.elapsed_ms+' ms':null,x.gap_ms!=null?'间隔 '+x.gap_ms+' ms':null,
    x.in_delta?'收 '+x.in_delta+' B':null,x.out_delta?'发 '+x.out_delta+' B':null,
    x.handler_ms!=null?'处理 '+x.handler_ms+' ms':null];
  const meta={事件:e.event_id,上一事件:x.previous_id,关联事件:e.parent_event_id,来源:e.origin,
    阶段:e.phase,置信度:e.confidence,哈希:e.evidence_hash,记录字段数:x.fields};
  const guard=e.event_type==='GUARD'?guardLine(objOf(e.data)):'';
  return `${guard}<div>${labels.filter(Boolean).map(v=>`<span class="tag">${esc(v)}</span>`).join('')}</div>
    <details><summary>记录详情${e.truncated?'（只显示开头）':''}</summary>
    <div class="small mono">${kv(Object.fromEntries(Object.entries(meta).filter(([,v])=>v!=null)))}</div>
    <pre style="white-space:pre-wrap;overflow-wrap:anywhere">${esc(e.data)}</pre></details>`;
}
let sessionView=0;
async function openSession(id,after=0){
  const view=++sessionView;
  let d;
  try {
    d=await api('/api/session?id='+encodeURIComponent(id)+'&after='+encodeURIComponent(after));
  } catch {
    if(view===sessionView){
      $('#modalbody').textContent='暂时无法加载会话，请关闭后重试。';
      $('#modal').classList.add('open');
    }
    return;
  }
  if(view!==sessionView) return;
  const s=d.session;
  if(!s){ $('#modalbody').textContent='未找到会话'; $('#modal').classList.add('open'); return; }
  const a=objOf(s.meta).activity||{};
  const labels={来源:s.source_ip,源端口:s.source_port,目标端口:s.dest_port,协议:s.protocol,服务:s.service_id,
    环境:s.persona_id,关联组:s.campaign_id,状态:s.status,客户端:s.client_fp,开始:fmt(s.started),结束:fmt(s.ended),
    接收字节:s.bytes_in,发送字节:s.bytes_out,认证通过:s.auth_ok,认证失败:s.auth_fail,命令:s.cmd_count,
    '持续 ms':a.duration_ms,'首收 ms':a.first_in_ms,'首发 ms':a.first_out_ms,'最长间隔 ms':a.max_gap_ms,
    读取次数:a.reads,写出次数:a.writes,结束原因:a.end_reason};
  const counts=Object.entries(a.outcomes||{}).map(([k,v])=>[evValues[k]||k,v]);
  $('#modalbody').innerHTML=`<h2>会话 ${esc(s.session_id)}</h2>
    <div class="small">${kv(Object.fromEntries(Object.entries(labels).filter(([,v])=>v!=null && v!=='')))}</div>
    <div style="margin:8px 0">${kv(a.groups||{})} ${kv(Object.fromEntries(counts))}</div>
    <h2>事件时间线</h2><div class="list" style="max-height:55vh;overflow-wrap:anywhere">${d.events.map(e=>`
      <div style="padding:8px 0;border-bottom:1px solid #21262d">
        <span class="mono muted">#${esc(e.seq)} · ${esc(fmt(e.ts))}</span>
        <span class="tag">${esc(e.event_type)}</span><span class="tag">${esc(e.service_id)}</span>
        ${eventDetail(e)}
      </div>`).join('') || '<div class="empty">无事件</div>'}</div>
    ${after?'<button class="btn" id="evt-first">回到开头</button>':''}
    ${d.next?'<button class="btn" id="evt-more">下一页</button>':''}`;
  if(after) $('#evt-first').onclick=()=>openSession(id);
  if(d.next) $('#evt-more').onclick=()=>openSession(id,d.next);
  $('#modal').classList.add('open');
}
function closeModal(){ ++sessionView; $('#modal').classList.remove('open'); }

let eventView=0;
async function loadGuardLog(view, signal){
  const el=$('#guard-live');
  try{
    const d=await api('/api/guards', {signal});
    if(view!==eventView) return;
    el.hidden=!d.pending && $('#ev-type').value!=='GUARD';
    const open=el.querySelector('details')?.open;
    el.innerHTML=`<div><strong>防护摘要</strong><span class="tag ${d.pending?'yellow':'green'}">${d.pending?'等待写入':'暂无待写入记录'}</span>
      <span class="small muted">全局汇总 · 通常每 ${esc(d.interval)} 秒写入 · 下表仅显示已保存的事件</span></div>
      ${d.rows.length?`<details ${open?'open':''}><summary class="small">查看待写入的 ${d.rows.length} 组记录</summary>
        <ul>${d.rows.map(row=>`<li>${guardLine(row)}</li>`).join('')}</ul></details>`:''}`;
  }catch{
    if(view===eventView){el.hidden=false;el.textContent='暂时无法获取待写入的防护摘要。'}
  }
}
let eventPage = {cursors:[''], next:null, snapshot:null};
let eventRequest;
function cancelEvents(){
  ++eventView;
  eventRequest?.abort();
}
function eventFilters(){
  const params=new URLSearchParams({limit:100});
  for(const key of ['hours','ip','type','service','origin','protocol','port','phase']){
    const value=$('#ev-'+key).value.trim();
    if(value) params.set(key,value);
  }
  return params;
}
function renderEvents(events){
  if(!events.length){
    $('#events').innerHTML='<div class="empty">当前条件下没有事件</div>';
    return;
  }
  $('#events').innerHTML=`<table><thead><tr><th>时间</th><th>来源</th><th>端口</th><th>服务</th><th>类型</th><th>会话</th><th>活动</th></tr></thead><tbody>` +
    events.map(e=>`<tr>
      <td class="mono" data-label="时间">${esc(fmt(e.ts))}</td>
      <td class="mono" data-label="来源">${esc(e.source_ip||'—')}</td>
      <td data-label="端口">${esc(e.dest_port??'—')} / ${esc(e.protocol)}</td>
      <td data-label="服务">${esc(e.service_id)}</td>
      <td data-label="类型"><span class="tag">${esc(e.event_type)}</span><br>${esc(e.origin)} · ${esc(e.phase)}</td>
      <td data-label="会话">${e.session_id?`<button class="btn" data-sid="${esc(e.session_id)}">${esc(e.session_id.slice(0,12))}</button>`:'—'}</td>
      <td class="small">${eventDetail(e)}</td></tr>`).join('') + '</tbody></table>';
}

async function loadEvents(direction=0){
  cancelEvents();
  const view=eventView;
  eventRequest=new AbortController();
  const params=eventFilters();
  const cursors=direction ? eventPage.cursors.slice() : [''];
  if(direction>0) cursors.push(eventPage.next);
  if(direction<0) cursors.pop();
  if(direction) params.set('snapshot',eventPage.snapshot);
  if(cursors.at(-1)) params.set('before',cursors.at(-1));

  const prev=$('#ev-prev'), next=$('#ev-next'), status=$('#ev-status');
  prev.disabled=next.disabled=true;
  status.textContent='正在查询…';
  if(!direction) $('#events').replaceChildren();
  loadGuardLog(view, eventRequest.signal);
  try{
    const d=await api('/api/events?'+params, {signal:eventRequest.signal});
    if(view!==eventView) return;
    renderEvents(d.events);
    eventPage={cursors,next:d.next,snapshot:d.snapshot};
    status.textContent='第 '+cursors.length+' 页 · '+d.events.length+' 条'+(d.next?'':' · 已到底');
  }catch(error){
    if(view!==eventView) return;
    if(!direction) eventPage={cursors:[''],next:null,snapshot:null};
    status.textContent=(direction?'翻页失败，仍显示原页。':'查询未完成。')+
      (error.message==='HTTP 400'?'请检查筛选条件。':'请缩小时间范围或稍后再试。');
  }finally{
    if(view===eventView){
      prev.disabled=eventPage.cursors.length===1;
      next.disabled=!eventPage.next;
    }
  }
}
$('#ev-form').onsubmit=e=>{e.preventDefault();loadEvents();};
$('#ev-form').oninput=()=>{
  cancelEvents();
  $('#ev-prev').disabled=$('#ev-next').disabled=true;
  $('#ev-status').textContent='筛选条件已变更，请重新查询。';
};
$('#ev-reset').onclick=()=>{$('#ev-form').reset();loadEvents();};
$('#ev-next').onclick=()=>loadEvents(1);
$('#ev-prev').onclick=()=>loadEvents(-1);
$('#events').onclick=e=>{
  const b=e.target.closest('button[data-sid]');
  if(b) openSession(b.dataset.sid);
};

async function loadCreds(){
  const d = await api('/api/credentials?limit=300');
  $('#creds').innerHTML = `<table><tr><th>时间</th><th>来源</th><th>服务</th><th>用户名</th><th>密码</th>
    <th>类型</th><th>指纹</th><th>来源诱饵</th><th></th></tr>` +
    d.credentials.map(c=>`<tr><td class="mono">${fmt(c.capture_ts)}</td><td class="mono">${esc(c.source_ip)}</td>
      <td>${esc(c.service_id)}</td><td class="mono">${esc(c.username)}</td>
      <td class="mono"><span id="pw-${esc(c.credential_id)}">${esc(c.masked)}</span></td>
      <td><span class="tag ${c.synthetic?'purple':''}">${esc(c.credential_type)}${c.synthetic?' · synthetic':''}</span></td>
      <td class="mono small">${esc(c.password_fingerprint)}</td><td class="small">${esc(c.source_lure||'')}</td>
      <td><button class="btn" data-key="${esc(c.credential_id)}">查看</button></td></tr>`).join('') + '</table>';
}
let revealVersion=0, revealed, maskTimer;
function maskCredential(){
  ++revealVersion;
  clearTimeout(maskTimer);
  if(revealed) revealed.textContent='********';
  revealed=null;
}
document.addEventListener('visibilitychange',()=>{
  if(document.hidden) maskCredential();
  else if(currentTab==='overview') loadOverview();
});
window.addEventListener('pagehide', maskCredential);
async function revealCred(id){
  if(!confirm('查看明文会记录审计日志。继续？')) return;
  maskCredential();
  const version=revealVersion;
  const d = await api('/api/credential/reveal', {method:'POST', body: JSON.stringify({id})});
  const el = document.getElementById('pw-'+id);
  if(version!==revealVersion || currentTab!=='creds' || document.hidden || !el) return;
  revealed=el;
  el.textContent=d.password;
  maskTimer=setTimeout(maskCredential,30000);
}

async function loadDecoys(){
  const d = await api('/api/decoys');
  $('#decoys').innerHTML = `<table><tr><th>Persona</th><th>路径</th><th>类型</th><th>凭据</th><th>触发次数</th></tr>` +
    d.decoys.map(x=>`<tr><td>${esc(x.persona_id)}</td><td class="mono">${esc(x.path)}</td>
      <td><span class="tag yellow">${esc(x.kind)}</span></td><td class="small">${esc(x.description)}</td>
      <td>${x.trigger_count}</td></tr>`).join('') + '</table>';
  $('#triggers').innerHTML = `<table><tr><th>时间</th><th>来源</th><th>诱饵</th><th>动作</th><th>Session</th></tr>` +
    d.triggers.map(t=>`<tr><td class="mono">${fmt(t.ts)}</td><td class="mono">${esc(t.source_ip)}</td>
      <td class="mono small">${esc(t.lure_id)}</td><td><span class="tag red">${esc(t.action)}</span></td>
      <td class="mono small">${esc((t.session_id||'').slice(0,12))}</td></tr>`).join('') + '</table>';
}

async function rotateDecoys(){
  if(!confirm('为全部 Persona 生成新一代诱饵 lure_id？旧记录仍保留用于取证。')) return;
  try {
    const d=await api('/api/decoys/rotate',{method:'POST',body:'{}'});
    alert('已轮换 '+d.count+' 个诱饵');
    return loadDecoys();
  } catch(e){ alert('轮换失败: '+e.message); }
}

async function loadAnalysis(){
  const d = await api('/api/findings');
  $('#findings').innerHTML = d.findings.length ? d.findings.map(f=>{
    const cls = f.severity==='critical'?'red':f.severity==='high'?'yellow':f.severity==='medium'?'blue':'';
    return `<div style="padding:10px 0;border-bottom:1px solid #21262d">
      <span class="tag ${cls}">${esc(f.severity)}</span> <b>${esc(f.rule)}</b>
      <span class="tag purple">${esc(f.attack_id)}</span>
      <span class="mono muted small">${fmt(f.created)} · ${esc(f.source_ip)} · ${esc(f.campaign_id||'')}</span>
      <div class="small" style="margin-top:4px">${esc(f.detail)}</div>
      <div class="mono small muted">${esc((f.evidence||'').slice(0,300))}</div></div>`;
  }).join('') : '<div class="empty">暂无发现，等待分析器运行或点击「立即分析」</div>';
  const c = await api('/api/campaigns');
  $('#campaigns').innerHTML = `<table><tr><th>Campaign</th><th>来源</th><th>会话</th><th>端口</th><th>服务</th><th>首次</th><th>最近</th></tr>` +
    c.campaigns.map(x=>`<tr><td class="mono small">${esc(x.campaign_id)}</td><td class="mono">${esc(x.source_ip)}</td>
      <td>${x.sessions}</td><td>${x.ports}</td><td>${x.services}</td><td class="mono">${fmt(x.first_ts)}</td>
      <td class="mono">${fmt(x.last_ts)}</td></tr>`).join('') + '</table>';
  try {
    const ci = await api('/api/cross-instance');
    $('#crossinstance').innerHTML = ci.candidates && ci.candidates.length ?
      `<p class="muted small">instance=${esc(ci.instance_id)}</p><table><tr><th>客户端指纹</th><th>Campaign</th><th>来源</th><th>置信度</th></tr>` +
      ci.candidates.map(x=>`<tr><td class="mono small">${esc(x.client_fp).slice(0,40)}</td>
        <td class="mono small">${x.campaigns.map(c=>esc(c.campaign_id)).join('<br>')}</td>
        <td class="mono small">${esc((x.sources||[]).join(', '))}</td><td>${esc(x.confidence)}</td></tr>`).join('')+'</table>'
      : '<div class="empty">暂无跨 Campaign 指纹重合</div>';
  } catch(e) { $('#crossinstance').textContent = e.message; }
}
async function runAnalyze(){
  const view=tabVersion;
  await api('/api/analyze', {method:'POST', body:'{}'});
  setTimeout(()=>{ if(view===tabVersion) withFeedback(loadAnalysis); }, 800);
}

async function loadReports(){
  const d = await api('/api/reports');
  $('#reports').innerHTML = d.reports.length ? `<table><tr><th>文件</th><th>大小</th><th>时间</th><th></th></tr>` +
    d.reports.map(r=>`<tr><td class="mono">${esc(r.name)}</td><td>${(r.size/1024).toFixed(1)} KB</td>
      <td class="mono">${fmt(r.mtime)}</td><td><a href="/api/download?name=${encodeURIComponent(r.name)}">下载</a></td></tr>`).join('') + '</table>'
    : '<div class="empty">暂无证据包</div>';
}
async function makeReport(){
  const campaign = $('#rep-campaign').value.trim();
  try {
    const d = await api('/api/report', {method:'POST', body: JSON.stringify({campaign})});
    alert('已生成 '+d.name);
    return loadReports();
  } catch(e) {
    alert(e.message==='HTTP 413'?'报告过大，请选择单个活动组后重试。':'暂时无法生成报告，请检查系统状态。');
  }
}
async function loadStatus(){
  const d = await api('/api/status');
  const reason=d.disk_low?'剩余磁盘空间不足':d.admission_paused?'队列或写入压力过高':'';
  const mib=n=>(Number(n)/1048576).toFixed(1);
  $('#status').innerHTML = `<p role="status"><span class="tag ${reason?'red':'green'}">${reason?'暂停接入':'正常接入'}</span> ${reason}</p>
    <p>写入队列 ${d.bus_queue} / ${d.bus_queue_capacity} 条 · 估算 ${mib(d.bus_queue_bytes)} / ${mib(d.bus_bytes_capacity)} MiB</p>
    <p>丢弃 ${d.events_dropped} · 写入失败 ${d.writer_failures} · UDP 限流 ${d.udp_throttled} · 防护摘要待写入计数 ${d.guard_pending}</p>
    <details><summary>完整状态</summary><pre>${esc(JSON.stringify(d, null, 2))}</pre></details>`;
}

async function loadGraph(){
  let cid = $('#graph-campaign').value.trim();
  if(!cid){
    try { const c = await api('/api/campaigns'); cid = (c.campaigns[0]||{}).campaign_id || ''; } catch(e){}
  }
  if(!cid){ $('#graph-summary').textContent = '暂无 campaign'; return; }
  const d = await api('/api/graph?campaign='+encodeURIComponent(cid));
  const s = d.summary || {};
  $('#graph-summary').innerHTML = `campaign <b>${esc(cid)}</b> · ${s.sessions||0} 会话 · ${s.events||0} 事件 · ${(d.nodes||[]).length} 节点 · ${(d.edges||[]).length} 边 · ATT&CK ${esc((s.attacks||[]).join(', ')||'无')}`;
  drawGraph(d);
  try {
    const df = await api('/api/diff?campaign='+encodeURIComponent(cid));
    const block = (title, v) => `<p><b>${title}</b> 新增: ${esc((v.added||[]).join(', ')||'无')}<br>消失: ${esc((v.removed||[]).join(', ')||'无')}</p>`;
    $('#diff').innerHTML = block('服务', df.services||{}) + block('文件', df.files||{}) +
      block('命令', df.commands||{}) + block('ATT&CK', df.attacks||{});
  } catch(e){ $('#diff').textContent = e.message; }
  const sess = (d.nodes||[]).find(n=>n.type==='session');
  if(sess){
    try {
      const p = await api('/api/process?session='+encodeURIComponent(sess.id.replace('session:','')));
      const rows=(p.nodes||[]).map(n=>`<tr><td>${n.pid}</td><td>${n.ppid}</td><td>${esc(n.name)}</td><td class="mono small">${esc(n.cmd||'')}</td><td>${esc(n.attack_id||'')}</td></tr>`).join('');
      $('#process').innerHTML=`<table><tr><th>PID</th><th>PPID</th><th>进程</th><th>命令</th><th>ATT&CK</th></tr>${rows}</table>`;
    } catch(e){ $('#process').textContent = e.message; }
  }
}
function drawGraph(d){
  const order=['campaign','source','session','service','persona_host','credential','file','decoy','upload','command','attack','finding'];
  const colors={campaign:'#bc8cff',source:'#f85149',session:'#58a6ff',service:'#3fb950',
    persona_host:'#d29922',credential:'#ff7b72',file:'#79c0ff',decoy:'#ffa657',upload:'#56d364',
    command:'#a5d6ff',attack:'#ff7b72',finding:'#e3b341'};
  const W=1100,H=580,colW=W/order.length;
  const nodes=(d.nodes||[]).slice(0,160);
  const byType={}; nodes.forEach(n=>{(byType[n.type]=byType[n.type]||[]).push(n)});
  const pos={};
  order.forEach((t,ci)=>{const arr=byType[t]||[]; arr.forEach((n,i)=>{
    pos[n.id]={x:Math.round(colW*ci+colW/2), y:Math.round(35+(H-70)*(i+1)/(arr.length+1))};
  })});
  let svg=`<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" style="background:#0d1117;border:1px solid #30363d;border-radius:8px">`;
  (d.edges||[]).forEach(e=>{
    const a=pos[e.source], b=pos[e.target];
    if(a&&b){ svg+=`<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="#30363d" stroke-width="1"/>`; }
  });
  nodes.forEach(n=>{
    const p=pos[n.id]; if(!p) return;
    const c=colors[n.type]||'#8b949e';
    svg+=`<circle cx="${p.x}" cy="${p.y}" r="5" fill="${c}"/>`;
    svg+=`<text x="${p.x+7}" y="${p.y+4}" fill="#c9d1d9" font-size="9" font-family="sans-serif">${esc(String(n.label).slice(0,26))}</text>`;
  });
  order.forEach((t,ci)=>{
    if((byType[t]||[]).length){ svg+=`<text x="${colW*ci+colW/2}" y="16" fill="#8b949e" font-size="10" text-anchor="middle">${esc(t)}</text>`; }
  });
  svg+='</svg>';
  $('#graph-svg').innerHTML=svg;
}

async function loadSamples(){
  const d=await api('/api/uploads');
  $('#samples').innerHTML = `<table><tr><th>时间</th><th>来源</th><th>文件名</th><th>类型</th><th>Magic</th>
    <th>风险</th><th>熵</th><th>密码本条目</th><th>SHA-256</th></tr>` +
    d.uploads.map(u=>{const a=u.analysis||{}; const wl=a.wordlist||{};
      return `<tr><td class="mono">${fmt(u.created)}</td><td class="mono">${esc(u.source_ip)}</td>
        <td>${esc(u.filename)}</td><td>${esc(a.kind||'')}</td><td>${esc(a.magic||'')}</td>
        <td><span class="tag ${a.risk_level==='critical'||a.risk_level==='high'?'red':''}">${esc(a.risk_level||'')}</span></td>
        <td>${esc(a.entropy??'')}</td><td>${esc(wl.entries??'')}</td>
        <td class="mono small">${esc((u.sha256||'').slice(0,24))}</td></tr>`}).join('') + '</table>';
}

async function loadPersonas(){
  const d=await api('/api/personas');
  $('#personas').innerHTML=d.personas.map(p=>{
    const topo=p.topology||{}; const users=(p.users||[]).map(u=>esc(u.name)).join(', ');
    return `<div class="panel" style="margin-bottom:12px"><h2>${esc(p.id)} · ${esc(p.hostname)}
      <span class="sub">${esc(p.env_type)}</span></h2>
      <div class="small">${kv({os:p.os,domain:p.domain,network:p.network,users,files:p.files,decoys:p.decoys,
        vlans:(topo.vlans||[]).length,hosts:(topo.arp||[]).length,routes:(topo.routes||[]).length,
        firewall:(topo.firewall||[]).length})}</div>
      <details style="margin-top:8px"><summary class="muted">主机 / 服务 / 拓扑</summary>
      <pre>${esc(JSON.stringify({hosts:p.hosts,services:p.services,topology:topo},null,1).slice(0,4000))}</pre></details></div>`;
  }).join('');
}

async function loadSimulators(){
  const d=await api('/api/simulators');
  $('#simulators').innerHTML = `<table><tr><th>服务</th><th>端口</th><th>协议</th><th>评级</th>
    <th>24h 事件</th><th>状态</th><th>说明</th></tr>` +
    d.simulators.map(s=>`<tr><td><b>${esc(s.name)}</b><div class="muted small">${esc(s.service)}</div></td>
      <td class="mono small">${esc((s.ports||[]).join(', '))}</td><td class="small">${esc((s.protocols||[]).join(', '))}</td>
      <td><span class="tag ${s.rating==='S3'?'green':s.rating==='S2'?'blue':''}">${esc(s.rating)}</span></td>
      <td>${s.events_24h}</td><td>${esc(s.health)}</td><td class="small">${esc(s.description)}</td></tr>`).join('') + '</table>';
}

async function loadMonitor(){
  const d=await api('/api/monitor');
  const link=$('#grafana-link'); if(link && d.grafana_url){ link.href=d.grafana_url; link.textContent='Grafana 仪表盘'; }
  const up=(d.targets||[]).filter(t=>t.health==='up').length;
  const down=(d.targets||[]).filter(t=>t.health!=='up').length;
  $('#monitor').innerHTML = `<div class="cards">
      <div class="card"><div class="label">抓取目标 UP</div><div class="value green">${up}</div></div>
      <div class="card"><div class="label">抓取目标 DOWN</div><div class="value ${down?'red':''}">${down}</div></div>
      <div class="card"><div class="label">活动告警</div><div class="value ${(d.alerts||[]).length?'red':''}">${(d.alerts||[]).length}</div></div>
    </div>
    <h2>Prometheus Targets</h2><table><tr><th>Job</th><th>URL</th><th>状态</th><th>错误</th></tr>` +
    (d.targets||[]).map(t=>`<tr><td>${esc(t.job)}</td><td class="mono small">${esc(t.url)}</td>
      <td><span class="tag ${t.health==='up'?'green':'red'}">${esc(t.health)}</span></td>
      <td class="small">${esc(t.error||'')}</td></tr>`).join('') + `</table>
    <h2>Alerts</h2><table><tr><th>告警</th><th>状态</th><th>级别</th><th>摘要</th></tr>` +
    ((d.alerts||[]).length ? d.alerts.map(a=>`<tr><td>${esc(a.name)}</td><td>${esc(a.state)}</td>
      <td>${esc(a.severity||'')}</td><td>${esc(a.summary||'')}</td></tr>`).join('') : '<tr><td colspan=4>无活动告警</td></tr>') +
    `</table><p class="muted small">${esc(d.error||'')}</p>`;
  try {
    const r=await api('/api/routing');
    $('#routing').innerHTML = `<p class="muted small">TTL=${esc(r.ttl)}s · 当前映射 ${r.routes.length} · 最近识别 ${r.detections.length}</p>` +
      `<table><tr><th>端口</th><th>协议</th><th>来源</th><th>置信度</th><th>命中</th><th>过期</th></tr>` +
      (r.routes.length ? r.routes.map(x=>`<tr><td>${esc(x.port)}</td><td><span class="tag purple">${esc(x.service)}</span></td>
        <td>${esc(x.source)}</td><td>${esc(x.confidence)}</td><td>${esc(x.hits)}</td>
        <td class="mono small">${fmt(x.expires_at)}</td></tr>`).join('') : '<tr><td colspan=6>暂无</td></tr>') +
      `</table><h2>最近协议识别</h2><table><tr><th>时间</th><th>来源 IP</th><th>端口</th><th>协议</th>
        <th>方式</th><th>provider</th><th>置信度</th></tr>` +
      ((r.detections||[]).length ? r.detections.slice(0,30).map(x=>`<tr><td class="mono">${fmt(x.ts)}</td>
        <td class="mono">${esc(x.source_ip)}</td><td>${esc(x.dest_port)}</td><td>${esc(x.service)}</td>
        <td>${esc(x.source)}</td><td>${esc(x.provider||'')}</td><td>${esc(x.confidence)}</td></tr>`).join('')
        : '<tr><td colspan=7>暂无</td></tr>') + '</table>';
  } catch(e) { $('#routing').textContent = e.message; }
}

async function loadPorts(){
  const q=$('#port-search').value.trim();
  try {
    const d=await api('/api/ports?q='+encodeURIComponent(q)+'&limit=120');
    const s=d.summary||{};
    $('#port-summary').textContent=`已编目 ${s.ports_with_catalog} 个端口 · 有服务名 ${s.ports_assigned} · 有默认软件 ${s.ports_with_software} · 动态/私有端口 49152-65535 无标准服务`;
    const hot=d.hot||[];
    $('#hotports').innerHTML=`<h2>热门请求端口与后端（24h）</h2>`+
      (hot.length?`<table><tr><th>端口</th><th>请求数</th><th>来源 IP</th><th>实际协议</th>
        <th>目录服务</th><th>默认软件</th><th>后端</th><th>常驻</th></tr>`+
        hot.map(x=>`<tr><td class="mono">${esc(x.port)}</td><td>${esc(x.hits)}</td><td>${esc(x.ips)}</td>
          <td><span class="tag purple">${esc(x.observed_service||'')}</span></td>
          <td>${esc(x.service||'')}</td><td>${esc(x.software||'')}</td>
          <td>${esc(x.backend||'simulated')}</td><td>${x.pinned?'<span class="tag green">是</span>':'否'}</td></tr>`).join('')+'</table>'
        :'<div class="empty">暂无请求记录</div>');
    const rows=d.results||[];
    $('#port-results').innerHTML=rows.length?`<table><tr><th>端口</th><th>已分配</th><th>IANA 区间</th>
      <th>服务</th><th>默认开源软件</th><th>说明</th><th>协议/频率</th></tr>`+
      rows.map(x=>`<tr><td class="mono">${esc(x.port)}</td><td>${x.assigned?'<span class="tag green">是</span>':'<span class="tag">否</span>'}</td>
        <td>${esc(x.category)}</td><td>${esc(x.service)}</td><td>${esc(x.software||'—')}</td><td class="small">${esc(x.note||'')}</td>
        <td class="mono small">${(x.protocols||[]).slice(0,3).map(p=>esc(p.protocol)+' '+esc(p.service)+' '+esc(p.frequency)).join('<br>')}</td></tr>`).join('')+'</table>'
      :'<div class="empty">无匹配端口</div>';
  } catch(e) { $('#port-results').textContent=e.message; }
}

async function loadSoftware(){
  const q=$('#soft-search').value.trim();
  const verified=$('#soft-verified').checked?'1':'0';
  try {
    const d=await api('/api/software?q='+encodeURIComponent(q)+'&limit=200&verified='+verified);
    const s=d.summary||{};
    $('#soft-summary').textContent=`共 ${s.total} 个开源项目 · 已验证镜像 ${s.verified_images} · 分类 ${Object.entries(s.categories||{}).map(([k,v])=>k+':'+v).join(' ') }`;
    const rows=d.results||[];
    $('#soft-results').innerHTML=rows.length?`<table><tr><th>名称</th><th>分类</th><th>默认端口</th>
      <th>镜像</th><th>内存</th><th>认证/采集</th><th>说明</th><th>操作</th></tr>`+
      rows.map(x=>`<tr><td class="mono">${esc(x.name)}</td><td>${esc(x.category)}</td>
        <td class="mono small">${(x.ports||[]).map(p=>esc(p.port)+'/'+esc(p.proto)).join(', ')}</td>
        <td class="mono small">${esc(x.image||'—')} ${x.image_exists?'<span class="tag green">已验证</span>':'<span class="tag">未验证</span>'}</td>
        <td>${esc(x.memory||'')}</td><td>${esc(x.auth_capture||'')}</td>
        <td class="small">${esc((x.notes||'').slice(0,220))}</td>
        <td>${x.image_exists?`<button class="btn" data-key="${esc(x.name)}">部署</button>`:''}</td></tr>`).join('')+'</table>'
      :'<div class="empty">无匹配软件</div>';
  } catch(e) { $('#soft-results').textContent=e.message; }
}

async function deploySoftware(name){
  if(!confirm('按需启动 '+name+' 真实容器？将拉取镜像并占用端口/内存。')) return;
  try {
    const d=await api('/api/software/deploy',{method:'POST',body:JSON.stringify({name:name})});
    if(d.ok){ alert('已启动 '+name+'\\n服务键: '+d.service+'\\n端口: '+d.port+'\\n容器: '+d.container); loadSoftware(); }
    else alert('部署失败: '+(d.error||'unknown'));
  } catch(e){ alert('部署失败: '+e.message); }
}

async function loadUndeployed(){
  try {
    const d=await api('/api/undeployed?limit=1000');
    const s=d.summary||{};
    $('#undeployed-summary').textContent=`已分配端口 ${s.assigned_ports} · 已覆盖 ${s.covered_ports} · 未部署 ${s.undeployed_ports} · 有候选项目 ${s.with_candidate_projects}`;
    const rows=d.items||[];
    $('#undeployed-results').innerHTML=rows.length?`<table><tr><th>端口</th><th>目录服务</th><th>默认软件</th>
      <th>候选开源项目 / 镜像</th></tr>`+
      rows.map(x=>`<tr><td class="mono">${esc(x.port)}</td><td>${esc(x.service)}</td><td>${esc(x.software||'—')}</td>
        <td class="small">${(x.candidates||[]).length ? x.candidates.map(c=>`<div><b>${esc(c.name)}</b>
          <span class="mono">${esc(c.image||'')}</span> ${c.image_exists?'<span class="tag green">已验证</span>':'<span class="tag">未验证</span>'}
          ${esc(c.memory||'')} ${esc(c.auth_capture||'')}</div>`).join('') : '<span class="muted">目录中暂无项目，需补充</span>'}
        </td></tr>`).join('')+'</table>'
      :'<div class="empty">没有未部署的已分配端口</div>';
  } catch(e) { $('#undeployed-results').textContent=e.message; }
}

function backendTag(kind){
  if(kind==='lab') return '<span class="tag yellow">! 漏洞实验室</span>';
  return kind==='lumen' ? '<span class="tag">Lumen</span>' : '';
}
let backendRows=[];
function filterBackends(){
  const query=$('#backend-search').value.trim().toLowerCase(), filter=$('#backend-filter').value;
  const rows=backendRows.filter(s=>{
    if(!`${s.service} ${s.image} ${(s.ports||[]).join(" ")}`.toLowerCase().includes(query)) return false;
    if(filter==='running') return s.running;
    if(filter==='disabled') return s.enabled===false;
    if(filter==='cooldown') return s.retry_in>0;
    if(filter==='stopped') return s.enabled!==false&&!s.running;
    if(filter==='pinned') return s.pinned;
    return filter==='all'||s.kind===filter;
  });
  $('#backend-count').textContent=`显示 ${rows.length} / ${backendRows.length}`;
  $('#backends').innerHTML=rows.length ? `<table aria-label="动态后端"><thead><tr>
    <th>服务</th><th>状态</th><th>常驻</th><th>入口端口</th><th>连接数</th><th>回收（秒）</th><th>镜像</th><th>内部端点</th><th>容器端口</th><th>最近使用（本地）</th></tr></thead><tbody>`+
    rows.map(s=>`<tr><td><span class="mono">${esc(s.service)}</span> ${backendTag(s.kind)}</td>
      <td class="state ${s.running?'up':''}">${s.enabled===false?'已禁用':s.retry_in?'冷却 '+esc(s.retry_in)+'s':s.running?'运行中':'未运行'}</td><td>${s.pinned?'是':'否'}</td>
      <td>${esc((s.ports||[]).join(', ')||'按协议')}</td><td>${esc(s.connections??0)}</td><td>${esc(s.ttl??'—')}</td>
      <td class="mono">${esc(s.image||'—')}</td><td class="mono">${esc(s.endpoint||'—')}</td>
      <td class="mono">${esc(s.container_port??'—')}</td><td><time>${s.last_used?esc(fmt(s.last_used)):'—'}</time></td></tr>`
    ).join('')+'</tbody></table>' : `<div class="empty">${backendRows.length?'无匹配后端':'未配置动态后端'}</div>`;
}
function renderBackends(d){
  backendRows=d.services;
  const group=kind=>{
    const rows=backendRows.filter(s=>s.kind===kind);
    return rows.length?`${rows.filter(s=>s.running).length}/${rows.length} 运行`:'未登记';
  };
  $('#backend-summary').textContent=(d.enabled?'':'管理器已禁用 · ')+
    `运行 ${d.running}/${backendRows.length} · 常驻 ${d.pinned} · 漏洞实验室 ${group('lab')} · Lumen ${group('lumen')}`+
    ` · 累计启动 ${d.starts_total} / 停止 ${d.stops_total} / 错误 ${d.errors_total}`;
  filterBackends();
}
function renderContainers(d){
  const host=d.host||'';
  const links=new Map([['hp-gitea','http://'+host+':65532/'],['hp-grafana','http://'+host+':65533/']]);
  const count=kind=>d.containers.filter(c=>c.kind===kind).length;
  $('#container-summary').textContent=`运行 ${d.containers.length} · 漏洞实验室 ${count('lab')} · Lumen ${count('lumen')}`;
  $('#real').innerHTML=d.containers.length ? `<table aria-label="运行中的容器"><thead><tr><th>容器</th><th>镜像</th>
    <th>状态</th><th>端口</th></tr></thead><tbody>`+d.containers.map(c=>`<tr><td class="mono">${esc(c.name)} ${backendTag(c.kind)}
      ${host&&!c.kind&&links.has(c.name)?`<a href="${esc(links.get(c.name))}" target="_blank" rel="noopener noreferrer">打开</a>`:''}</td>
      <td class="mono">${esc(c.image)}</td><td>${esc(c.status)}</td><td class="mono">${esc(c.ports||'—')}</td></tr>`
    ).join('')+'</tbody></table>' : '<div class="empty">没有正在运行的容器</div>';
}
function renderAudit(d){
  $('#audit').innerHTML=d.actions.length ? '<table aria-label="操作审计"><thead><tr><th>时间</th><th>操作</th></tr></thead><tbody>'+
    d.actions.map(a=>`<tr><td><time>${esc(fmt(a.ts))}</time></td><td class="mono">${esc(a.action)}</td></tr>`).join('')+
    '</tbody></table>' : '<div class="empty">暂无操作记录</div>';
}
let realRequest=null;
function cancelReal(){
  if(!realRequest) return;
  realRequest.abort();
  realRequest=null;
  $('#real-refresh').disabled=false;
  $('#real-status').textContent='刷新已暂停';
}
async function loadReal(){
  if(currentTab!=='real'||document.hidden||realRequest) return;
  const request=realRequest=new AbortController();
  const timeout=setTimeout(()=>request.abort(),12000);
  $('#real-refresh').disabled=true;
  $('#real-status').textContent='正在读取状态…';
  async function loadPanel(id,label,render){
    const panel=$('#'+id), error=$('#'+id+'-error');
    try {
      const data=await api('/api/'+id,{signal:request.signal});
      if(realRequest!==request) return;
      render(data);
      panel.dataset.updated=new Date().toLocaleTimeString();
      error.textContent='';
      return true;
    } catch(e){
      if(realRequest!==request) return;
      const last=panel.dataset.updated;
      error.textContent=label+(request.signal.aborted?'读取超时':'读取失败（'+e.message+'）')+
        (last?`，下方保留 ${last} 的快照。`:'，请检查服务后重试。');
      return false;
    }
  }
  const results=await Promise.all([loadPanel('backends','后端管理器',renderBackends),
    loadPanel('real','Docker',renderContainers),loadPanel('audit','审计记录',renderAudit)]);
  clearTimeout(timeout);
  if(realRequest!==request) return;
  realRequest=null;
  $('#real-refresh').disabled=false;
  $('#real-status').textContent=(results.every(Boolean)?'已更新':'有数据未更新')+' · '+new Date().toLocaleTimeString();
}
$('#backend-search').oninput=filterBackends;
$('#backend-filter').onchange=filterBackends;
$('#real-refresh').onclick=loadReal;
document.addEventListener('visibilitychange',()=>{
  if(document.hidden) cancelReal();
  else if(currentTab==='real'&&$('#real-auto').checked) loadReal();
});

function renderAI(r){
  if(!r){ $('#ai').innerHTML='<div class="empty">暂无分析，点击生成</div>'; return; }
  const c=r.content||{};
  const tl=(c.timeline||[]).map(t=>`<li><span class="mono muted">${esc(t.time)}</span>
    <span class="tag">${esc(t.stage)}</span> ${esc(t.description)}
    <span class="muted small">${esc((t.evidence_ids||[]).join(', '))}</span></li>`).join('');
  const mt=(c.mitre||[]).map(m=>`<li><b>${esc(m.technique)}</b> (${esc(m.confidence)}) — ${esc(m.reason)}
    <span class="muted small">${esc((m.evidence_ids||[]).join(', '))}</span></li>`).join('');
  $('#ai').innerHTML=`<p class="muted small">provider=${esc(r.provider)} model=${esc(r.model)} 置信度=${esc(c.confidence)}</p>
    <p>${esc(c.summary)}</p><h2>攻击链</h2><ol>${(c.attack_chain||[]).map(x=>`<li>${esc(x)}</li>`).join('')}</ol>
    <h2>MITRE</h2><ul>${mt||'<li>无</li>'}</ul><h2>时间线</h2><ul>${tl||'<li>无</li>'}</ul>
    <h2>待验证</h2><ul>${(c.open_questions||[]).map(x=>`<li>${esc(x)}</li>`).join('')}</ul>`;
}
async function loadAI(){
  let cid=$('#ai-campaign').value.trim();
  if(!cid){ try{const c=await api('/api/campaigns'); cid=(c.campaigns[0]||{}).campaign_id||'';}catch(e){} }
  if(!cid){ $('#ai').innerHTML='<div class="empty">暂无 campaign</div>'; }
  else {
    $('#ai-campaign').value=cid;
    const d=await api('/api/ai?campaign='+encodeURIComponent(cid));
    renderAI(d.report);
  }
  try {
    const l=await api('/api/llm?limit=100');
    const b64ascii = s => { try { return esc(atob(s||'').replace(/[^\x20-\x7e\r\n]/g,'.').slice(0,160)); } catch(e){ return ''; } };
    $('#llmunknown').innerHTML = `<p class="muted small">provider=${esc(l.stats.provider||'')} model=${esc(l.stats.model||'')} generated=${esc(l.stats.generated||0)} cache_hits=${esc(l.stats.cache_hits||0)} day_calls=${esc(l.stats.day_calls||0)} last_error=${esc(l.stats.last_error||'')}</p>` +
      `<table><tr><th>时间</th><th>来源</th><th>端口</th><th>协议猜测</th><th>provider</th><th>model</th><th>缓存</th><th>延迟</th><th>请求</th><th>响应</th></tr>` +
      (l.records||[]).map(r=>`<tr><td class="mono">${fmt(r.ts)}</td><td class="mono">${esc(r.source_ip)}</td>
        <td>${esc(r.dest_port)}</td><td><span class="tag purple">${esc(r.protocol_guess)}</span></td>
        <td>${esc(r.provider)}</td><td class="small">${esc(r.model)}</td><td>${r.cached?'yes':'no'}</td>
        <td>${esc(r.latency_ms)}ms</td><td class="mono small">${b64ascii(r.request_b64)}</td>
        <td class="mono small">${b64ascii(r.response_b64)}</td></tr>`).join('') + '</table>';
  } catch(e) { $('#llmunknown').textContent = e.message; }
}
async function genAI(){
  const cid=$('#ai-campaign').value.trim();
  if(!cid){ alert('请输入 campaign_id'); return; }
  const d=await api('/api/ai',{method:'POST',body:JSON.stringify({campaign:cid,force:true})});
  renderAI(d);
}

async function loadIntegrity(){
  const d=await api('/api/integrity');
  const c=d.event_chain||{};
  let html=`<p>事件哈希链: <span class="tag ${c.valid?'green':'red'}">${c.valid?'VALID':'INVALID'}</span>
    ${c.truncated?'仅检查最新记录，共':'检查 '}${c.checked} 条，最后哈希 <code>${esc((c.last_hash||'').slice(0,24))}…</code></p>
    <p class="muted small">文件: ${esc((c.files||[]).join(', '))}</p>`;
  const rp=await api('/api/reports');
  html+=`<h2>证据包签名校验</h2><table><tr><th>文件</th><th>时间</th><th>操作</th></tr>`+
    rp.reports.map(r=>`<tr><td class="mono">${esc(r.name)}</td><td class="mono">${fmt(r.mtime)}</td>
      <td><button class="btn" data-key="${esc(r.name)}">验证 Ed25519</button></td></tr>`).join('')+'</table>';
  $('#integrity').innerHTML=html;
}
async function verifyRep(name){
  const d=await api('/api/integrity?name='+encodeURIComponent(name));
  alert(d.report && d.report.valid ? '签名有效 (Ed25519)' : '验证失败: '+JSON.stringify(d.report));
}

let backendConfig;
function backendStatus(d){
  return (d.enabled?'':'管理器已关闭 · ')+(d.pending?'已保存，等待重启 hp-core':'已与运行配置同步');
}
async function loadBackendPolicy(){
  const status=$('#dyn-status'), save=$('#dyn-save');
  save.disabled=true;
  status.textContent='正在读取后端策略…';
  try {
    const d=await api('/api/backends/policy');
    $('#dyn-profiles').innerHTML='<table><thead><tr><th>启用</th><th>镜像</th><th>入口端口</th><th>空闲回收（秒）</th></tr></thead><tbody>'+
      Object.entries(d.config.profiles).map(([name,item])=>`<tr>
        <td><label><input type="checkbox" id="dyn-on-${name}" ${item.enabled?'checked':''}> ${esc(name)}</label></td>
        <td class="mono">${esc(d.images[name])}</td>
        <td><input required aria-label="${name} 端口" id="dyn-ports-${name}" value="${esc(item.ports.join(', '))}"></td>
        <td><input required aria-label="${name} 空闲回收" type="number" id="dyn-ttl-${name}" min="60" max="604800" value="${item.ttl}" style="width:100px"></td></tr>`
      ).join('')+'</tbody></table>';
    $('#dyn-tuning').innerHTML=Object.entries(d.fields).map(([key,[,lo,hi,label]])=>
      `<label class="small">${esc(label)} <input required type="number" min="${lo}" max="${hi}" id="dyn-${key}" value="${d.config[key]}" style="width:96px"></label>`).join('');
    backendConfig=d;
    status.textContent=backendStatus(d);
    save.disabled=false;
  } catch(e) { status.textContent='读取失败 · '+e.message; }
}
async function saveBackendPolicy(event){
  event.preventDefault();
  const status=$('#dyn-status'), save=$('#dyn-save'), d=backendConfig;
  if(!d||save.disabled) return;
  save.disabled=true;
  try {
    const config={profiles:{}};
    for(const key of Object.keys(d.fields)) config[key]=Number($('#dyn-'+key).value);
    for(const name of Object.keys(d.config.profiles)){
      const ports=$('#dyn-ports-'+name).value.split(/[,，]/).map(p=>p.trim());
      if(ports.some(p=>!/^\d{1,5}$/.test(p))) throw new Error(name+' 端口格式错误');
      config.profiles[name]={enabled:$('#dyn-on-'+name).checked, ports:ports.map(Number),
                             ttl:Number($('#dyn-ttl-'+name).value)};
    }
    const response=await fetch('/api/backends/policy',{method:'POST',
      headers:{'Content-Type':'application/json'},body:JSON.stringify({config,revision:d.revision})});
    const data=await response.json();
    if(!response.ok) throw new Error(data.error||'HTTP '+response.status);
    backendConfig=data;
    status.textContent=backendStatus(data);
  } catch(e) { status.textContent='保存失败 · '+e.message; }
  finally { save.disabled=false; }
}

async function loadSettings(){
  loadBackendPolicy();
  try {
    const d=await api('/api/llm/config');
    $('#llm-base').value=d.base_url||'';
    $('#llm-model').value=d.model||'';
    $('#llm-json').checked=!!d.json_mode;
    $('#llm-server-first').checked=!!d.allow_server_first;
    $('#llm-auth').value=(d.auth_header||'Authorization');
    $('#llm-key').value='';
    $('#llm-key').placeholder=d.configured ? 'API Key 已配置（留空保持不变）' : '请输入 API Key';
    $('#llm-config-status').innerHTML=`provider=<b>${esc(d.provider)}</b> · configured=<b>${d.configured}</b> · model=<b>${esc(d.model)}</b> · env=<code>${esc(d.env_file||'')}</code>`;
  } catch(e) { $('#llm-config-status').textContent=e.message; }
  try {
    const a=await api('/api/auth/policy');
    $('#auth-prob').value=Math.round((a.success_probability||0)*100);
    $('#auth-honeytoken').checked=!!a.honeytoken_always_succeeds;
    $('#auth-single-password').checked=a.single_password_per_ip_service!==false;
    $('#auth-per-service').value=Object.keys(a.per_service||{}).length ? JSON.stringify(a.per_service) : '';
    $('#auth-status').textContent=`当前成功率 ${Math.round((a.success_probability||0)*100)}% · 诱饵凭据始终成功=${!!a.honeytoken_always_succeeds} · 单密码锁定=${a.single_password_per_ip_service!==false}`;
  } catch(e) { $('#auth-status').textContent=e.message; }
}
async function saveAuthPolicy(){
  let per={};
  const raw=$('#auth-per-service').value.trim();
  if(raw){
    try { per=JSON.parse(raw); } catch(e) { alert('按服务覆盖必须是合法 JSON'); return; }
    if(Object.values(per).some(v=>typeof v!=='number'||v<0||v>1)){ alert('服务成功率必须在 0~1 之间'); return; }
  }
  const prob=Math.max(0,Math.min(100,Number($('#auth-prob').value||0)))/100;
  try {
    const d=await api('/api/auth/policy',{method:'POST',body:JSON.stringify({
      success_probability:prob, honeytoken_always_succeeds:$('#auth-honeytoken').checked,
      single_password_per_ip_service:$('#auth-single-password').checked,
      per_service:per})});
    $('#auth-status').textContent=`已保存 · 成功率 ${Math.round((d.success_probability||0)*100)}%`;
  } catch(e) { $('#auth-status').innerHTML=`<span style="color:var(--red)">保存失败：${esc(e.message)}</span>`; }
}
async function fetchLLMModels(){
  const base=$('#llm-base').value.trim();
  const key=$('#llm-key').value.trim();
  $('#llm-config-status').textContent='正在获取模型列表…';
  try {
    const d=await api('/api/llm/models',{method:'POST',body:JSON.stringify({base_url:base,api_key:key||null})});
    $('#llm-models').innerHTML=(d.models||[]).map(m=>`<option value="${esc(m)}"></option>`).join('');
    if(!$('#llm-model').value && d.models && d.models.length) $('#llm-model').value=d.models[0];
    $('#llm-config-status').textContent=`获取到 ${d.count} 个模型，可在输入框选择或手动填写`;
  } catch(e) {
    $('#llm-config-status').innerHTML=`<span style="color:var(--red)">获取失败：${esc(e.message)}</span>（可手动填写模型名）`;
  }
}
async function saveLLMConfig(){
  const body={
    base_url:$('#llm-base').value.trim(),
    api_key:$('#llm-key').value.trim()||null,
    model:$('#llm-model').value.trim(),
    json_mode:$('#llm-json').checked,
    auth_header:$('#llm-auth').value,
    allow_server_first:$('#llm-server-first').checked,
  };
  if(!body.base_url || !body.model){ alert('Base URL 与模型不能为空'); return; }
  try {
    const d=await api('/api/llm/config',{method:'POST',body:JSON.stringify(body)});
    $('#llm-key').value='';
    $('#llm-config-status').innerHTML=`已保存 · provider=<b>${esc(d.provider)}</b> · configured=<b>${d.configured}</b> · model=<b>${esc(d.model)}</b>`;
    return loadAI();
  } catch(e) {
    $('#llm-config-status').innerHTML=`<span style="color:var(--red)">保存失败：${esc(e.message)}</span>`;
  }
}


// Bind only known controls. Values from event records never become code.
$('#logout').onclick = () => withFeedback(async () => {
  maskCredential();
  await api('/api/logout', {method:'POST', body:'{}'});
  location.replace('/');
});
$('#dyn-form').onsubmit = saveBackendPolicy;
$('#modal').onclick = event => { if(event.target === event.currentTarget) closeModal(); };
$('#load-sessions').onclick = () => withFeedback(loadSessions);
$('#rotate-decoys').onclick = () => withFeedback(rotateDecoys);
$('#run-analyze').onclick = () => withFeedback(runAnalyze);
$('#load-graph').onclick = () => withFeedback(loadGraph);
$('#load-samples').onclick = () => withFeedback(loadSamples);
$('#load-ports').onclick = () => withFeedback(loadPorts);
$('#load-software').onclick = () => withFeedback(loadSoftware);
$('#load-undeployed').onclick = () => withFeedback(loadUndeployed);
$('#gen-ai').onclick = () => withFeedback(genAI);
$('#load-ai').onclick = () => withFeedback(loadAI);
$('#load-backend-policy').onclick = () => withFeedback(loadBackendPolicy);
$('#fetch-llm-models').onclick = () => withFeedback(fetchLLMModels);
$('#save-llm-config').onclick = () => withFeedback(saveLLMConfig);
$('#save-auth-policy').onclick = () => withFeedback(saveAuthPolicy);
$('#make-report').onclick = () => withFeedback(makeReport);
$('#load-reports').onclick = () => withFeedback(loadReports);
$('#close-modal').onclick = closeModal;

function bindRow(container, selector, action){
  $(container).onclick = event => {
    const row = event.target.closest(selector);
    if(row) withFeedback(()=>action(row.dataset.key));
  };
}
bindRow('#sessions', 'tr[data-key]', openSession);
bindRow('#creds', 'button[data-key]', revealCred);
bindRow('#soft-results', 'button[data-key]', deploySoftware);
bindRow('#integrity', 'button[data-key]', verifyRep);

setTab('overview');
setInterval(()=>{
  if(document.hidden) return;
  if(currentTab==='overview') loadOverview();
  else if(currentTab==='real'&&$('#real-auto').checked) loadReal();
},15000);
