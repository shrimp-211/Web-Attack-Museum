'use strict';
const $ = id => document.getElementById(id);
const colors = ['#9375ff','#479dff','#42d3c5','#ffb562','#ef769f','#7686cf'];
const categories = [
  ['端口扫描','同一来源在短时间内尝试连接多个端口，可能正在探测可访问的服务。'],
  ['暴力破解','短时间内连续多次认证失败，可能在尝试不同的登录组合。'],
  ['连接洪泛','大量连接触发了频率限制，可能来自自动化请求或流量突增。'],
  ['文件上传','包括上传文件、疑似密码字典和可疑样本的告警。上传记录本身不代表文件已执行。'],
  ['诱饵触发','有人访问了特意布置的诱饵文件，或在其他服务中尝试使用诱饵凭据。'],
  ['高危命令','在模拟环境中观察到可能用于破坏数据或获取凭据的命令。']
];
const levels = [['中危','#6d95ff'],['高危','#ffae65'],['严重','#fa718e']];
const steps = [1,6,24], bins = [24,28,30], periods = ['24 小时','7 天','30 天'];
const sum = a => a.reduce((n,v)=>n+v,0);
const num = n => n.toLocaleString('en-US');
const ratio = (part,total) => (total ? part / total * 100 : 0).toFixed(1) + '%';
const pad = v => String(v).padStart(2,'0');
function stamp(t, format='full') {
  const d = new Date((t+28800)*1000);
  const day = pad(d.getUTCMonth()+1)+'/'+pad(d.getUTCDate());
  const time = pad(d.getUTCHours())+':00';
  return format==='day'?day:format==='time'?time:day+' '+time;
}
let data, period=0, mode=0, selected=-1, busy=false;
const current = () => data.windows[period];
const start = () => data.end - bins[period]*steps[period]*3600;
const timeAt = i => start()+i*steps[period]*3600;
const count = n => Number.isSafeInteger(n) && n>=0 && n<=1e12;
const array = (v,n) => Array.isArray(v) && v.length===n && v.every(count);
function valid(d) {
  return d?.version===1 && count(d.end) && d.end%3600===0 && d.end>0 &&
    Array.isArray(d.windows) && d.windows.length===3 && d.windows.every((w,i)=>{
      if (!w || !array(w.types,6) || !array(w.levels,3) || !array(w.hourly,24) ||
          !count(w.sources) || !Array.isArray(w.series) || w.series.length!==bins[i] ||
          !w.series.every(p=>array(p,2)&&p[1]<=p[0])) return false;
      const n=sum(w.types);
      return w.sources<=n && n===sum(w.levels) && n===sum(w.hourly) &&
        n===sum(w.series.map(p=>p[0])) && n-w.levels[0]===sum(w.series.map(p=>p[1]));
    });
}
function el(tag,text) {
  const node=document.createElement(tag);
  if (text!==undefined) node.textContent=text;
  return node;
}
function show(title,...text) {
  $('modal-title').textContent=title;
  $('detail').replaceChildren(...text.map(t=>el('p',t)));
  $('info').showModal();
}
$('about').onclick=()=>show('统计说明',
  '统计对象是蜜罐分析器按规则和时间窗口去重后的中危及以上告警。一次访问可能触发多个规则，告警不代表系统已被攻破。',
  '独立来源 IP 在所选周期内去重，多个访问者可能共用一个地址。页面不公开实际地址、账号、请求和命令。',
  '所有时间为北京时间。统计截至完整小时，至少延迟 15 分钟。新部署或历史数据不足时，仅统计库中已有的记录。地球上的连线不表示真实来源。');
function toggle(id,change) {
  const buttons=[...$(id).children];
  buttons.forEach((b,i)=>b.onclick=()=>{
    buttons.forEach(btn=>btn.setAttribute('aria-pressed',String(btn===b)));
    selected=-1;
    change(i);
    if(data) render();
  });
}
toggle('period',i=>period=i);
toggle('mode',i=>mode=i);

function distribution(w,total) {
  const donut=$('donut'), legend=$('legend');
  donut.replaceChildren();legend.replaceChildren();
  $('ringTotal').textContent=total>999999 ? new Intl.NumberFormat('zh-CN',{notation:'compact'}).format(total) : num(total);
  function circle(color,portion,offset,gap) {
    const segment=document.createElementNS('http://www.w3.org/2000/svg','circle');
    for (const [key,v] of Object.entries({cx:100,cy:100,r:85,fill:'none',stroke:color,
      'stroke-width':22,transform:'rotate(-90 100 100)',pathLength:100,
      'stroke-dasharray':Math.max(0,portion-gap)+' 100','stroke-dashoffset':-offset-gap/2})) {
      segment.setAttribute(key,v);
    }
    donut.append(segment);
  }
  if(!total) circle('#252b45',100,0,0);
  let offset=0;
  w.types.map((n,i)=>({n,i})).sort((a,b)=>b.n-a.n).forEach(({n,i})=>{
    const portion=total?n*100/total:0;
    if(n) circle(colors[i],portion,offset,n===total?0:Math.min(.65,portion*.2));
    offset+=portion;
    const btn=el('button'),dot=el('i'),pct=ratio(n,total);
    dot.style.backgroundColor=colors[i];
    btn.className='legend-row';
    btn.append(dot,el('span',categories[i][0]),el('b',pct));
    btn.title=num(n)+' 次';
    btn.onclick=()=>show(categories[i][0], '近 '+periods[period]+'记录到 '+num(n)+' 次，占全部告警的 '+pct+'。',categories[i][1]);
    legend.append(btn);
  });
}
function risk(w,total) {
  const ruler=el('div'),risk=el('div');
  ruler.className='ruler';risk.className='risk';
  levels.forEach(([name,color],i)=>{
    const n=w.levels[i], block=el('div'),dot=el('i'),label=el('span');
    dot.style.backgroundColor=color;
    if(n){
      const seg=el('div');
      seg.style.flexGrow=String(n);seg.style.backgroundColor=color;ruler.append(seg);
    }
    label.append(dot,name);
    block.append(label,el('strong',num(n)),el('small',' · '+ratio(n,total)));
    risk.append(block);
  });
  $('levels').replaceChildren(ruler,risk);
}
function hours(values) {
  const max=Math.max(...values);
  const hour=i=>pad(i)+':00 – '+pad(i+1)+':00';
  const describe=i=>hour(i)+'  ·  '+num(values[i])+' 次';
  $('hours').replaceChildren();
  function highlight(i) {
    [...$('hours').children].forEach((node,j)=>node.classList.toggle('active',i===j));
    $('hour-label').textContent=max ? (values[i]===max?'高峰时段　':'')+describe(i) : '该周期暂无告警';
  }
  values.forEach((n,i)=>{
    const b=el('button');
    b.setAttribute('aria-label',describe(i));
    b.style.backgroundColor='rgba(144,119,255,'+(.12+(max ? .88*n/max : 0))+')';
    b.onmouseenter=b.onfocus=b.onclick=()=>highlight(i);
    $('hours').append(b);
  });
  highlight(values.indexOf(max));
}
const chart=$('chart');
const margin={left:46,right:12,top:16,bottom:30};
function plot() {
  const width=chart.clientWidth,height=chart.clientHeight,scale=Math.min(3,window.devicePixelRatio||1);
  if(!width||!height)return;
  chart.width=Math.round(width*scale);chart.height=Math.round(height*scale);
  const c=chart.getContext('2d');
  c.scale(scale,scale);
  const values=data?current().series.map(p=>p[mode]):[];
  const max=Math.max(0,...values);
  const unit=Math.pow(10,Math.floor(Math.log10(Math.max(max/4,1))));
  const ceil=Math.ceil(max/4/unit)*unit || 1;
  const base=height-margin.bottom, range=base-margin.top;
  const x=i=>margin.left+(width-margin.left-margin.right)*i/(values.length-1);
  const y=n=>base-range*n/(4*ceil);
  c.font='12px system-ui,sans-serif';c.lineWidth=1;
  c.textBaseline='middle';c.textAlign='right';c.fillStyle='#96a1bb';
  c.setLineDash([4,5]);c.strokeStyle='#2a314b';
  for(let i=0;i<=4;i++) {
    const v=i*ceil;
    c.fillText(v>=10000?v/1000+'k':num(v),margin.left-10,y(v),margin.left-11);
    c.beginPath();c.moveTo(margin.left,y(v));c.lineTo(x(values.length-1),y(v));c.stroke();
  }
  if(!values.length)return;
  c.setLineDash([]);
  const labels=width<420?4:6;
  for(let j=0;j<=labels;j++){
    const i=Math.round((values.length-1)*j/labels);
    c.textAlign=j===0?'left':j===labels?'right':'center';
    c.fillText(stamp(timeAt(i),period?'day':'time'),x(i),base+21);
  }
  if(!max) {
    c.textAlign='center';c.fillText('该周期暂无告警',width/2,y(2*ceil)-14);
    return;
  }
  const rgb=mode?'255,155,117':'154,125,255';
  const line=new Path2D();line.moveTo(x(0),y(values[0]));
  for(let i=1;i<values.length;i++){
    const mid=(x(i-1)+x(i))/2;
    line.bezierCurveTo(mid,y(values[i-1]),mid,y(values[i]),x(i),y(values[i]));
  }
  const area=new Path2D(line);area.lineTo(x(values.length-1),base);area.lineTo(x(0),base);area.closePath();
  const fill=c.createLinearGradient(0,0,0,base);
  fill.addColorStop(0,'rgba('+rgb+',.48)');fill.addColorStop(1,'rgba('+rgb+',.025)');
  c.fillStyle=fill;c.fill(area);c.strokeStyle='rgb('+rgb+')';c.lineWidth=2.6;
  c.shadowBlur=9;c.shadowColor='rgba('+rgb+',.45)';c.stroke(line);c.shadowBlur=0;
  const i=selected<0?values.indexOf(max):selected;
  const px=x(i),py=y(values[i]);
  c.beginPath();c.moveTo(px,py);c.lineTo(px,base);c.lineWidth=1;
  c.setLineDash([3,4]);c.strokeStyle='rgba('+rgb+',.78)';c.stroke();c.setLineDash([]);
  for(const [r,color] of [[9,'rgba('+rgb+',.33)'],[5,'#fff'],[3,'rgb('+rgb+')']]) {
    c.beginPath();c.arc(px,py,r,0,Math.PI*2);c.fillStyle=color;c.fill();
  }
  if(selected<0)return;
  const label=stamp(timeAt(i))+'  ·  '+num(values[i])+' 次';
  const size=c.measureText(label).width+22,left=Math.min(width-size,Math.max(0,px-size/2));
  const top=py>45?py-43:py+12;
  c.fillStyle='#343957';c.beginPath();c.roundRect(left,top,size,30,7);c.fill();
  c.fillStyle='white';c.textAlign='left';c.fillText(label,left+11,top+15);
  $('point').textContent=label;
}
function choose(e){
  if(!data)return;
  const f=(e.clientX-chart.getBoundingClientRect().left-margin.left)/(chart.clientWidth-margin.left-margin.right);
  selected=Math.round(Math.max(0,Math.min(1,f))*(bins[period]-1));plot();
}
chart.onpointermove=chart.onpointerdown=choose;
chart.onpointerleave=e=>{if(e.pointerType==='mouse'){selected=-1;plot();}};
chart.onblur=()=>{selected=-1;plot();};
chart.onkeydown=e=>{
  if(!data||!['ArrowRight','ArrowLeft','Escape'].includes(e.key))return;
  e.preventDefault();
  selected=e.key==='Escape'?-1:Math.max(0,Math.min(bins[period]-1,selected+(e.key==='ArrowRight'?1:-1)));
  plot();
};
new ResizeObserver(plot).observe(chart);
function render() {
  const w=current(),total=sum(w.types),high=w.levels[1]+w.levels[2];
  $('total').textContent=num(total);
  $('window').textContent=stamp(start())+' – '+stamp(data.end)+'　北京时间';
  $('sources').textContent=num(w.sources);$('high').textContent=num(high);
  $('type-count').textContent=w.types.filter(Boolean).length;
  const values=w.series.map(p=>p[mode]),peak=Math.max(...values);
  const unit=['每小时','每 6 小时','每 24 小时'][period];
  $('peak').textContent=unit+'统计'+(peak?'　·　峰值 '+num(peak)+' 次　'+stamp(timeAt(values.indexOf(peak))):'');
  chart.setAttribute('aria-label',unit+'告警量，峰值 '+num(peak)+' 次，左右方向键查看各时段');
  distribution(w,total);risk(w,total);hours(w.hourly);plot();
}
async function refresh(){
  if(busy||document.hidden)return;
  busy=true;
  const ctl=new AbortController(), timeout=setTimeout(()=>ctl.abort(),8000);
  const status=$('status'), notice=$('notice');
  try{
    const r=await fetch('/stats.json',{signal:ctl.signal,credentials:'omit',redirect:'error'});
    if(!r.ok||!r.headers.get('content-type')?.includes('application/json'))throw Error();
    const payload=await r.text();
    if(payload.length>16384)throw Error();
    const next=JSON.parse(payload);
    if(!valid(next))throw Error();
    data=next;
    const demo=data.demo===true, stale=Date.now()/1000-data.end>7200;
    status.className='stamp '+(demo?'demo':stale?'':'fresh');
    status.textContent=(demo?'演示数据 · ':stale?'历史快照 · ':'更新至 ')+stamp(data.end);
    notice.hidden=true;
    render();
  }catch{
    status.className='stamp';
    status.textContent=data?(data.demo?'演示数据 · ':'上次更新 ')+stamp(data.end):'数据暂不可用';
    notice.hidden=false;
    notice.textContent=data?'更新失败，当前展示上一次可用快照。':'暂时无法读取统计快照，稍后会自动重试。';
  }finally{clearTimeout(timeout);busy=false;}
}
refresh();
setInterval(refresh,300000);
document.addEventListener('visibilitychange',refresh);
