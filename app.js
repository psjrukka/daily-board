'use strict';
// 이 파일은 공개된다. 자료·주소·열쇠를 적지 않는다. 자료는 연결 코드로 받은 암호문을 이 기기 안에서만 푼다.
(() => {
if (window.top !== window.self) { document.body.textContent = ''; return }   // 다른 사이트 안에 끼워 넣기 막기
const $=i=>document.getElementById(i),all=s=>[...document.querySelectorAll(s)],cv=c=>`var(--c${c%6})`;
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';'),nf=x=>Math.round(x).toLocaleString('ko-KR');
const sum=(l,f=h=>h.v)=>l.reduce((s,h)=>s+(f(h)||0),0),isn=x=>typeof x==='number'&&isFinite(x);
const LOCK='<svg class="i" viewBox="0 0 24 24"><rect x="5" y="11" width="14" height="9" rx="2.5"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>';
const store={get(k){try{return localStorage.getItem(k)}catch{return null}},set(k,v){try{localStorage.setItem(k,v);return true}catch{return false}},del(k){try{localStorage.removeItem(k)}catch{}}};

// ───── 암호 ─────
const te=new TextEncoder(),td=new TextDecoder(),AAD=te.encode('board-v1'),ITER=600000;
const ub=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0)),b6=a=>btoa(String.fromCharCode(...new Uint8Array(a)));
function parseCode(t){const m=/^B1\.([A-Za-z0-9-]{1,39})\.([0-9a-f]{20,40})\.([A-Za-z0-9_-]{43})$/.exec(t.replace(/\s+/g,''));return m&&{u:m[1],g:m[2],k:m[3]}}
async function wrapKey(pw,salt){const b=await crypto.subtle.importKey('raw',te.encode(pw.normalize('NFC')),'PBKDF2',false,['deriveKey']);return crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:ITER},b,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])}
async function seal(code,pw){const s=crypto.getRandomValues(new Uint8Array(16)),n=crypto.getRandomValues(new Uint8Array(12)),k=await wrapKey(pw,s);return JSON.stringify({s:b6(s),n:b6(n),c:b6(await crypto.subtle.encrypt({name:'AES-GCM',iv:n},k,te.encode(JSON.stringify(code))))})}
async function unseal(pw){const w=JSON.parse(store.get('w')),k=await wrapKey(pw,ub(w.s));return JSON.parse(td.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:ub(w.n)},k,ub(w.c))))}
// 지문: 휴대폰의 패스키가 지문 확인 뒤에만 내주는 비밀값(PRF)으로 연결을 한 번 더 감싸 'f' 에 둔다. 비밀번호로 감싼 'w' 는 예비로 남긴다.
const rnd=n=>crypto.getRandomValues(new Uint8Array(n));let fpAb=null;
async function fpCan(){try{if(!await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable())return false;return(await PublicKeyCredential.getClientCapabilities?.())?.['extension:prf']!==false}catch{return false}}
async function fpKey(secret){const b=await crypto.subtle.importKey('raw',secret,'HKDF',false,['deriveKey']);return crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:new Uint8Array(32),info:te.encode('board-fp-v1')},b,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])}
async function fpAsk(id,salt){fpAb?.abort();const ab=fpAb=new AbortController();const a=await navigator.credentials.get({signal:ab.signal,publicKey:{challenge:rnd(32),allowCredentials:[{type:'public-key',id,transports:['internal']}],userVerification:'required',timeout:60000,extensions:{prf:{eval:{first:salt}}}}});
 const v=a.getClientExtensionResults().prf?.results?.first;if(!v)throw Error('noprf');return v}
async function fpSeal(code){fpAb?.abort();const ab=fpAb=new AbortController(),salt=rnd(32),c=await navigator.credentials.create({signal:ab.signal,publicKey:{challenge:rnd(32),rp:{name:'자산관리'},user:{id:rnd(16),name:'자산관리',displayName:'자산관리'},pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-257}],authenticatorSelection:{authenticatorAttachment:'platform',residentKey:'required',userVerification:'required'},timeout:60000,extensions:{prf:{eval:{first:salt}}}}});
 const x=c.getClientExtensionResults().prf;if(!x?.enabled){fpDrop(b6(c.rawId));throw Error('noprf')}
 const k=await fpKey(x.results?.first||await fpAsk(c.rawId,salt)),n=rnd(12);return JSON.stringify({i:b6(c.rawId),p:b6(salt),n:b6(n),c:b6(await crypto.subtle.encrypt({name:'AES-GCM',iv:n},k,te.encode(JSON.stringify(code))))})}
async function fpUnseal(){const f=JSON.parse(store.get('f')),k=await fpKey(await fpAsk(ub(f.i),ub(f.p)));return JSON.parse(td.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:ub(f.n)},k,ub(f.c))))}
function fpDrop(i){try{PublicKeyCredential.signalUnknownCredential?.({rpId:location.hostname,credentialId:i.replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')})?.catch(()=>{})}catch{}}
function fpOff(){try{const f=JSON.parse(store.get('f'));if(f)fpDrop(f.i)}catch{}store.del('f')}
async function fetchData(c){
 let r;try{r=await fetch(`https://gist.githubusercontent.com/${c.u}/${c.g}/raw/d.json`,{cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(20000)})}catch{throw Error('net')}
 if(r.status===404)throw Error('gone');if(!r.ok)throw Error('net');
 let e;try{e=await r.json()}catch{throw Error('bad')}
 if(e.v===0)throw Error('empty');if(e.v!==1)throw Error('bad');
 let t;try{const k=await crypto.subtle.importKey('raw',ub(c.k+'='),'AES-GCM',false,['decrypt']);t=await crypto.subtle.decrypt({name:'AES-GCM',iv:ub(e.n),additionalData:AAD},k,ub(e.c))}catch{throw Error('key')}
 const d=JSON.parse(td.decode(t));if(d.v!==1)throw Error('bad');return d}
const MSG={net:['자료를 받지 못했어요','인터넷 연결을 확인하고 다시 시도해 주세요. 지난 숫자는 보여 주지 않습니다.'],gone:['자료가 있던 곳이 없어졌어요','연결이 바뀌었을 수 있어요. 새 연결 코드가 필요합니다.'],key:['연결 코드가 맞지 않아요','열쇠가 달라 자료를 풀 수 없습니다. 새 연결 코드를 넣어 주세요.'],empty:['아직 자료가 없어요','첫 자료를 만드는 중일 수 있어요. 몇 분 뒤 다시 시도해 주세요.'],bad:['자료 모양이 달라요','앱이나 자료가 바뀐 것 같아요. 잠시 뒤 다시 시도해 주세요.']};

const UI=5;   // 이 화면이 아는 자료 모양. 자료가 더 새것이면 휴대폰에 남은 예전 화면이라는 뜻
let D=null,conn=null,H=[],A=[],S={tab:'home',hide:store.get('hide')==='1',acc:'전체',view:0,grp:0,sel:null,tg:0,rv:0,ro:{}},enter=true,gen=0;

// ───── 첫 화면: 연결, 잠금, 오류 ─────
function gate(html){$('main').hidden=$('nav').hidden=true;const g=$('gate');g.hidden=false;g.innerHTML=html;g.querySelector('input,textarea')?.focus();return g}
const say=t=>{const e=$('gmsg');if(e)e.textContent=t};
function gateConnect(){stopCam();const cam='BarcodeDetector' in window&&navigator.mediaDevices?.getUserMedia;
 gate(`${LOCK}<h1>처음 연결하기</h1><p>PC 화면에 뜬 연결 코드를 읽어 주세요</p>${cam?'<button id="cam">카메라로 읽기</button>':'<p>이 브라우저는 카메라로 읽기를 지원하지 않아요. 크롬에서 열거나 코드를 직접 넣어 주세요.</p>'}<video id="vid" playsinline muted hidden></video><textarea id="code" rows="3" aria-label="연결 코드" placeholder="또는 연결 코드 직접 입력" autocomplete="off" autocapitalize="off" spellcheck="false"></textarea><button id="cgo" class="sub">다음</button><p class="err" id="gmsg" role="alert"></p>`);
 if(cam)$('cam').onclick=scan;$('cgo').onclick=()=>{const c=parseCode($('code').value);c?tryCode(c):say('연결 코드 모양이 아니에요. 빠진 글자가 없는지 확인해 주세요.')}}
let stream=null;const stopCam=()=>{stream?.getTracks().forEach(t=>t.stop());stream=null};
async function scan(){const v=$('vid');say('');try{const bd=new BarcodeDetector({formats:['qr_code']});stream=await navigator.mediaDevices.getUserMedia({video:{facingMode:'environment'}});v.srcObject=stream;v.hidden=false;await v.play();
  const my=stream;let last='';while(stream===my&&v.isConnected){for(const b of await bd.detect(v)){const c=parseCode(b.rawValue);if(c){stopCam();return tryCode(c)}if(last!==b.rawValue){last=b.rawValue;say('이 앱의 연결 코드가 아니에요')}}await new Promise(r=>setTimeout(r,250))}
 }catch{stopCam();v.hidden=true;say('카메라를 쓸 수 없어요. 권한을 허용하거나 코드를 직접 넣어 주세요.')}}
async function tryCode(c){const my=++gen;gate(`${LOCK}<h1>확인하는 중</h1><p>자료를 받아 풀어 보고 있어요</p>`);let d;try{d=await fetchData(c)}catch(e){if(my!==gen)return;
   if(e.message==='empty')return gateFail(e.message,()=>tryCode(c));gateConnect();return say(MSG[e.message]?.join('. ')||MSG.bad[0])}
 if(my!==gen)return;
 gate(`${LOCK}<h1>앱 비밀번호 정하기</h1><p>이 휴대폰에서 앱을 열 때 쓰는 비밀번호예요. 6자 이상, 휴대폰 잠금 번호와 다르게 정해 주세요. 잊으면 연결 코드를 새로 만들어야 합니다.</p><form id="pf"><input id="p1" type="password" autocomplete="new-password" aria-label="새 비밀번호" placeholder="새 비밀번호"><input id="p2" type="password" autocomplete="new-password" aria-label="한 번 더" placeholder="한 번 더"><button>시작하기</button></form><p class="err" id="gmsg" role="alert"></p>`);
 $('pf').onsubmit=async e=>{e.preventDefault();const a=$('p1').value;if(a.length<6)return say('6자 이상으로 정해 주세요');if(a!==$('p2').value)return say('두 비밀번호가 달라요');say('저장하는 중');
  if(!store.set('w',await seal(c,a))){gate(`${LOCK}<h1>저장할 수 없어요</h1><p>시크릿 창에서는 연결을 저장하지 못할 수 있어요. 일반 창에서 다시 열어 주세요.</p>`);return}
  fpOff();store.del('fno');navigator.storage?.persist?.();conn=c;offer(d)}}
// 지문 켜기: 비밀번호로 연 직후 한 번만 묻고, 나중에는 화면 모드 창에서 켜고 끈다
const fpMsg=e=>e.message==='noprf'?'이 휴대폰은 지문으로 여는 방식을 지원하지 않아요. 비밀번호를 그대로 써 주세요.':'지문 확인이 끝나지 않았어요. 다시 시도해 주세요.';
async function fpOn(){const my=gen,f=await fpSeal(conn);if(my!==gen)return false;if(!store.set('f',f))throw Error('noprf');return true}
async function offer(d){const my=gen;if(store.get('f')||store.get('fno')||!await fpCan())return my===gen&&show(d);if(my!==gen)return;
 gate(`${LOCK}<h1>다음부터 지문으로 열까요?</h1><p>비밀번호는 지문이 안 될 때 쓰도록 남겨 둡니다. 켤 때 지문을 두 번 물을 수 있어요.</p><p>휴대폰 잠금 번호를 아는 사람도 앱을 열 수 있게 됩니다.</p><button id="fo">지문 켜기</button><button class="txt" id="fl">나중에</button><p class="err" id="gmsg" role="alert"></p>`);
 $('fo').onclick=async()=>{const b=$('fo');b.disabled=true;say('');try{if(await fpOn())show(d)}catch(e){if(my===gen){say(fpMsg(e));b.disabled=false}}};
 $('fl').onclick=()=>{fpAb?.abort();store.set('fno','1');show(d)}}
function gateUnlock(auto){if(!store.get('f')||!window.PublicKeyCredential)return gatePw();
 gate(`${LOCK}<h1>잠겨 있어요</h1><button id="fu">지문으로 열기</button><button class="txt" id="fp">비밀번호로 열기</button><p class="err" id="gmsg" role="alert"></p>`);
 const go=async()=>{const my=++gen;say('');let c;try{c=await fpUnseal()}catch(e){if(my===gen)say('지문으로 열지 못했어요. 다시 누르거나 비밀번호로 열어 주세요.');return}if(my!==gen)return;conn=c;load()};
 $('fu').onclick=go;$('fp').onclick=()=>{gen++;fpAb?.abort();gatePw()};if(auto&&!document.hidden)go()}
function gatePw(){gate(`${LOCK}<h1>잠겨 있어요</h1><form id="pf"><input id="p1" type="password" autocomplete="current-password" aria-label="앱 비밀번호" placeholder="앱 비밀번호"><button>열기</button></form><p class="err" id="gmsg" role="alert"></p><button class="txt" id="fg">비밀번호를 잊었어요</button>`);
 $('pf').onsubmit=async e=>{e.preventDefault();const my=++gen;say('여는 중');let c;try{c=await unseal($('p1').value)}catch{if(my===gen){say('비밀번호가 맞지 않아요');$('p1').value=''}return}if(my!==gen)return;conn=c;load(offer)};
 $('fg').onclick=gateForget}
function gateForget(){gate(`${LOCK}<h1>연결 지우기</h1><p>이 휴대폰에 저장된 연결을 지웁니다. 다시 쓰려면 PC 에서 새 연결 코드를 만들어야 해요.</p><button id="fy">지우기</button><button class="txt" id="fn">돌아가기</button>`);$('fy').onclick=()=>{fpOff();store.del('fno');store.del('w');wipe();gateConnect()};$('fn').onclick=()=>conn?load():gateUnlock()}
function gateFail(k,retry){const m=MSG[k]||MSG.bad;gate(`${LOCK}<h1>${m[0]}</h1><p>${m[1]}</p><button id="re">다시 시도</button>${store.get('w')?'<button class="txt" id="nc">새 연결 코드 넣기</button>':''}`);$('re').onclick=retry;if($('nc'))$('nc').onclick=gateForget}
async function load(done=show){const my=++gen;wipeView();gate(`${LOCK}<h1>불러오는 중</h1>`);try{const d=await fetchData(conn);if(my===gen)done(d)}catch(e){if(my===gen)gateFail(e.message,()=>load(done))}}
function wipeView(){D=null;H=[];A=[];all('dialog[open]').forEach(x=>x.close());['warn','total','today','when','pxat','trio','todo','mini','minit','mring','mgoal','mv','acc','kid','fil','av','rs','rv','rat','dh','dv','dp','dd','ladt','lad'].forEach(i=>$(i).textContent='')}
function wipe(){gen++;fpAb?.abort();conn=null;wipeView();S={...S,tab:'home',acc:'전체',sel:null,ro:{}}}
const lock=auto=>{wipe();store.get('w')?gateUnlock(auto):gateConnect()};
function show(d){D=d;A=d.acc;H=d.h.map((h,i)=>({...h,i,x:A[h.a],kid:A[h.a].kid}));$('gate').hidden=true;$('gate').textContent='';$('main').hidden=$('nav').hidden=false;enter=true;draw();$('main').scrollTop=0}

// ───── 자료가 얼마나 오래됐나 (이 휴대폰 시각 기준) ─────
const kst=()=>new Date(Date.now()+9*36e5),ymd=d=>d.toISOString().slice(0,10),md=s=>s?`${+s.slice(5,7)}/${+s.slice(8,10)}`:'?',mdt=s=>s?md(s)+(s.length>10?' '+s.slice(11,16):''):'?';
const ago=s=>Math.round((Date.parse(ymd(kst()))-Date.parse(s.slice(0,10)))/864e5);
// 점검은 화~토 아침. 낮 12시가 지났는데 그날 자료가 없으면 늦은 것으로 본다
function due(){const d=kst();if(d.getUTCHours()<12)d.setUTCDate(d.getUTCDate()-1);while([0,1].includes(d.getUTCDay()))d.setUTCDate(d.getUTCDate()-1);return ymd(d)}
const isOld=s=>!s||s.slice(0,10)<due();
function warns(){const w=[],bad=A.filter(a=>!a.ok);if(isOld(D.nh))w.push(`잔고가 ${mdt(D.nh)} 자료예요. 오늘 값이 아닙니다`);
 if(bad.length)w.push(`${bad.map(a=>a.a).join(', ')} 조회 실패. 합계가 실제보다 적을 수 있어요`);
 if(D.rule.err)w.push('규칙 점검이 실패했어요');else if(isOld(D.rule.at))w.push(`규칙 점검이 ${mdt(D.rule.at)} 자료예요`);
 A.filter(a=>a.how==='qty'&&a.asof&&ago(a.asof)>35).forEach(a=>w.push(`${a.a} 수량이 ${ago(a.asof)}일 전 것이에요`));
 const ex=D.px;if([ex.us,ex.kr].some(x=>x&&ago(x)>5))w.push('시세가 5일 넘게 지난 종가예요');
 const o=sum(A.filter(a=>!a.kid),a=>a.old);if(o)w.push(`종가를 못 구해 예전 평가금액으로 넣은 금액 ${man(o)}`);return[...w,...D.warn]}

// ───── 그리기 ─────
const won=x=>S.hide?'•••••원':nf(x)+'원',wonB=x=>S.hide?'•••••••':nf(x)+'<i>원</i>',man=x=>S.hide?'••••만 원':nf(x/1e4)+'만 원';
const sg=(x,d=1)=>(x>0?'+':x<0?'-':'')+Math.abs(x).toFixed(d)+'%',kl=x=>x>0?'up':x<0?'down':'',ar=x=>x>0?'▲ ':x<0?'▼ ':'',pc=(x,t)=>(t?x/t*100:0).toFixed(1)+'%';
const mask=t=>S.hide?String(t).replace(/\$\s?[\d,.]+|[\d,.]+\s*(?=만|원|주(?!년|일|간|\s?변동))/g,'•••'):String(t);
const BC=['#4d5b63','#a34a17','#0b7a66','#8a5d00','#a03065','#2f6b3a'];
const gain=h=>isn(h.cost)&&h.cost>0?(h.v/h.cost-1)*100:null,dayc=h=>isn(h.t)?h.v-h.v/(1+h.t/100):0;
const badge=(h,z=40)=>`<span class="bd" style="background:linear-gradient(145deg,color-mix(in srgb,${BC[h.c]},#fff 16%),${BC[h.c]});${z!==40?`width:${z}px;height:${z}px`:''}">${esc(h.b)}</span>`;
const spark=a=>{if(!a)return'';const lo=Math.min(...a),hi=Math.max(...a),n=a.length-1;return`<svg class="spark" viewBox="0 0 52 28" aria-hidden="true"><path d="${a.map((v,i)=>(i?'L':'M')+(i*52/n).toFixed(1)+' '+(26-(v-lo)/(hi-lo||1)*24).toFixed(1)).join('')}" fill="none" stroke="var(--${a[n]>=a[0]?'up':'down'})" stroke-width="1.6" stroke-linejoin="round"/></svg>`};
const evq=h=>{const g=gain(h);return h.cash?['현금','']:g==null?['수익률 확인 어려움','']:[ar(g)+sg(g),kl(g)]};
const sub=h=>h.x.a+(h.old?`, ${md(h.old)} 평가금액`:'');
const hrow=h=>{const q=evq(h);return`<button class="li" data-h="${h.i}">${badge(h)}<span><b>${esc(h.n)}</b><small>${esc(sub(h))}</small></span>${spark(h.s)}<em><b>${won(h.v)}</b><small class="${q[1]}">${q[0]}</small></em></button>`};
const list=l=>`<div class="card" style="padding:8px 16px">${[...l].sort((a,b)=>b.v-a.v).map(hrow).join('')||'<p style="padding:14px 0"><small>보유한 것이 없어요</small></p>'}</div>`;
function donut(it,sel,act){let o=0;const t=sum(it);return`<svg viewBox="0 0 100 100" aria-hidden="true">${it.map((x,i)=>{const L=x.v/t*100,g=Math.min(.9,L/3),s=`<circle ${act?`data-s="${i}"`:''} cx="50" cy="50" r="41" pathLength="100" stroke="${x.c}" stroke-dasharray="${L-g} ${100-L+g}" stroke-dashoffset="${-o-g/2}" style="${sel!=null&&sel!==i?'opacity:.28;':''}${sel===i?'stroke-width:16':''}"/>`;o+=L;return s}).join('')}</svg>`}
const ring=(p,z,w)=>{const q=Math.max(0,Math.min(100,p));return`<div class="ring" style="width:${z}px;height:${z}px"><svg viewBox="0 0 100 100" aria-hidden="true"><defs><linearGradient id="g${z}"><stop stop-color="var(--g1)"/><stop offset="1" stop-color="var(--g2)"/></linearGradient></defs><circle cx="50" cy="50" r="42" fill="none" stroke="var(--track)" stroke-width="${w}"/><circle cx="50" cy="50" r="42" fill="none" stroke="url(#g${z})" stroke-width="${w}" stroke-linecap="round" pathLength="100" stroke-dasharray="${q} 100"/></svg><b>${p.toFixed(0)}%</b></div>`};
function seg(id,it,c,fn){$(id).innerHTML=it.map(([v,t])=>`<button aria-pressed="${v===c}">${esc(t)}</button>`).join('');[...$(id).children].forEach((b,i)=>b.onclick=()=>{fn(it[i][0]);draw()})}
const fit=(n,a,b)=>{const z=a>110&&b>80?17:14,w=[...n].reduce((q,c)=>q+(/[가-힣]/.test(c)?.95:c===' '?.3:.68),0)*z,m=Math.max(...n.split(' ').map(x=>[...x].reduce((q,c)=>q+(/[가-힣]/.test(c)?.95:.68),0)*z));return m<=a-22&&Math.ceil(w/(a-22))*z*1.25+40<=b};
function squar(l,X,Y,W,Hh){const out=[],t=sum(l);let r=l.map(h=>({h,a:h.v/t*W*Hh}));while(r.length){const sd=Math.min(W,Hh);let row=[],best=1e9;while(r.length){const c=[...row,r[0]],s=c.reduce((q,z)=>q+z.a,0),e=s/sd,wst=Math.max(...c.map(z=>Math.max(z.a/e/e,e*e/z.a)));if(wst>best)break;best=wst;row=c;r=r.slice(1)}const s=row.reduce((q,z)=>q+z.a,0),e=s/sd;let o=0;row.forEach(z=>{const f=z.a/e;out.push(W>=Hh?[z.h,X,Y+o,e,f]:[z.h,X+o,Y,f,e]);o+=f});if(W>=Hh){X+=e;W-=e}else{Y+=e;Hh-=e}}return out}
const dup=(h,L)=>L.filter(x=>x.n===h.n).length>1?h.n+' '+h.x.a:h.n;
function assets(L){const P=L.filter(h=>h.v>0),t=sum(L),el=$('av');
 if(!P.length){el.innerHTML='<p style="padding:30px 4px"><small>보여 줄 자산이 없어요</small></p>';return}
 if(S.view===0){let it;const by=(ks,f,n)=>ks.map((k,i)=>({n:n(k),c:cv(i),l:L.filter(h=>f(h)===k)})).map(x=>({...x,v:sum(x.l)})).filter(x=>x.v>0).sort((a,b)=>b.v-a.v);
  if(S.grp===0)it=by(D.cls.map((_,i)=>i),h=>h.c,k=>D.cls[k]);else if(S.grp===1)it=by([...new Set(L.map(h=>h.x))],h=>h.x,k=>k.a);else{const s=[...P].sort((a,b)=>b.v-a.v),r=s.slice(5);it=s.slice(0,5).map((h,i)=>({n:dup(h,L),c:cv(i),l:[h],v:h.v}));if(r.length)it.push({n:'나머지 '+r.length+'개',c:'var(--mute)',l:r,v:sum(r)})}
  if(S.sel!=null&&!it[S.sel])S.sel=null;const x=S.sel==null?null:it[S.sel];
  el.innerHTML=`<div class="chips" id="grp" style="margin:14px 0 0;padding:0;justify-content:center"></div><div class="donut">${donut(it,S.sel,1)}<div><small>${x?esc(x.n):'합계'}</small><b>${x?pc(x.v,t):man(t)}</b><small>${x?man(x.v):L.filter(h=>!h.cash).length+'개 보유'}</small></div></div><div class="card" style="padding:8px 16px">${it.map((y,i)=>`<button class="li" data-s="${i}" aria-pressed="${S.sel===i}"><i class="dot" style="background:${y.c}"></i><span><b>${esc(y.n)}</b><small>${man(y.v)}</small></span><em><b>${pc(y.v,t)}</b></em></button>`).join('')}</div>${x?`<div class="sec"><h2>${esc(x.n)}에 든 것</h2></div>${list(x.l)}`:''}`;
  seg('grp',[[0,'분류별'],[1,'계좌별'],[2,'종목별']],S.grp,v=>{S.grp=v;S.sel=null})}
 else if(S.view===1)el.innerHTML=`<div class="row sec"><small>합계 ${won(t)}</small><small>작은 그래프는 최근 1개월 가격</small></div>${list(L)}`;
 else{const w=el.clientWidth||340;el.innerHTML=`<div class="map">${squar([...P].sort((a,b)=>b.v-a.v),0,0,w,430).map(([h,x,y,a,b])=>{const k=isn(h.t),m=k?Math.min(1,Math.abs(h.t)/3)*78+(h.t?18:0):0;return`<button data-h="${h.i}" aria-label="${esc(h.n)} ${k?sg(h.t):''}" style="left:${x}px;top:${y}px;width:${a}px;height:${b}px;background:color-mix(in srgb,${h.t<0?'#2463c4':'#c42f3a'} ${m}%,var(--tile));font-size:${a>110&&b>80?17:a<44||b<30?11:14}px;${a<56?'padding:'+(b<30?2:8)+'px 3px;letter-spacing:-.05em':b<30?'padding:3px 6px':''}">${a<26||b<16?'':fit(h.n,a,b)?esc(h.n):esc(h.b)}${b>44&&a>34?`<small>${h.cash?'현금':k?(a<56?sg(h.t).replace('%',''):sg(h.t)):'?'}</small>`:''}</button>`}).join('')}</div><small>칸이 클수록 비중이 크고, 색이 진할수록 마지막 거래일에 많이 움직였어요. 빨강은 상승, 파랑은 하락, ?는 확인 어려움.</small>`}}
const acrow=(a,T)=>{const l=H.filter(h=>h.x===a),n=l.filter(h=>!h.cash).length,at=a.how==='qty'?`수량 ${md(a.asof)} 기준`:`${mdt(a.asof)} 조회`;return`<button class="li" data-acc="${esc(a.a)}"><span><b>${esc(a.a)}</b><small>${n}개, ${at}</small></span><em><b>${a.ok?won(a.v):'확인 어려움'}</b><small>${a.ok?(T?pc(a.v,T):''):'조회 실패'}</small></em></button>`};
const steps=r=>r.tr.now&&r.tr.all.length?`<div class="steps" style="grid-template-columns:repeat(${r.tr.all.length},1fr)">${r.tr.all.map((_,i)=>`<i class="${i<r.tr.now?'on':''}"></i>`).join('')}</div>`:'';
// 할 일은 그날 점검에서만 유효하다. 점검이 늦거나 실패했으면 보여 주지 않는다
const todoOk=r=>!r.err&&!isOld(r.at);
function todo(r){if(r.err)return['점검 실패','규칙 점검이 실패해 할 일을 보여 줄 수 없어요'];if(!todoOk(r))return['오래됨',`마지막 점검이 ${mdt(r.at)} 이라 할 일을 보여 주지 않아요`];if(r.hold)return['보류','주문표 보류: '+r.hold];
 return r.orders.length?[r.orders.length+'건',r.heads.join(', ')||'규칙상 해당하는 줄이 있어요']:['없음','오늘 점검에서 규칙상 해당하는 주문 줄이 없어요']}
function home(){const M=H.filter(h=>!h.kid),T=sum(A.filter(a=>!a.kid&&a.ok)),d=sum(M,dayc),miss=A.some(a=>!a.ok&&!a.kid),w=warns(),r=D.rule;
 if($('upd'))$('upd').hidden=!(D.ui>UI);$('trial').hidden=!D.trial;$('warn').innerHTML=w.length?`<div class="note"><b>확인할 점 ${w.length}가지</b><ul>${w.map(x=>`<li>${esc(x)}</li>`).join('')}</ul></div>`:'';
 $('when').textContent=`총 자산${miss?' (일부 계좌 빠짐)':''}, ${mdt(D.nh)} 잔고 기준${isOld(D.nh)?' (오래된 값)':''}`;$('total').innerHTML=wonB(T);
 $('today').innerHTML=`<span class="${kl(d)}">${ar(d)}${won(Math.abs(d))} (${sg(d/(T-d)*100,2)})</span> <small>마지막 거래일 가격 변화</small>`;$('pxat').textContent=`미국 ${md(D.px.us)}, 국내 ${md(D.px.kr)} 종가, 환율 변화는 뺌`;
 const C=M.filter(h=>isn(h.cost)&&!h.cash),K=sum(C,h=>h.cost),g=sum(C)-K;$('trio').innerHTML=[['평가 손익',(g>0?'+':g<0?'-':'')+man(Math.abs(g)),kl(g)],['산 금액',man(K),''],['수익률',K?sg(g/K*100):'-',kl(g)]].map(([t,v,k])=>`<div><small>${t}</small><b class="${k}">${v}</b></div>`).join('');
 const [n,t]=todo(r);$('todo').innerHTML=`<div class="row"><h2>규칙상 할 일</h2><span class="st ${/건$/.test(n)?'go':''}">${n}</span></div><p style="margin-top:6px">${esc(mask(t))}</p>${todoOk(r)?steps(r)+(r.tr.now?`<small style="display:block;margin-top:7px">적립 분할매수 ${r.tr.all.length}번 중 ${r.tr.now}회차</small>`:''):''}`;
 const cl=D.cls.map((n,c)=>({n,c:cv(c),v:sum(M.filter(h=>h.c===c))})).filter(x=>x.v>0),top=[...cl].sort((a,b)=>b.v-a.v)[0];$('mini').innerHTML=donut(cl);$('minit').innerHTML=top?`${esc(top.n)} 비중이 가장 커요<br>${pc(top.v,T)}`:'';
 const G=r.goal;if(G&&G.target_krw){$('mring').innerHTML=ring(G.current_krw/G.target_krw*100, 104, 11);$('mgoal').innerHTML=`목표까지 ${man(Math.max(0,G.target_krw-G.current_krw))}<br>${mdt(r.at.slice(0,10))} 점검`}else{$('mring').innerHTML='';$('mgoal').textContent='확인 어려움 (규칙 점검 실패)'}
 const mv=[...new Map(M.filter(h=>isn(h.t)&&h.c!==5).map(h=>[h.k||h.n,h])).values()].sort((a,b)=>Math.abs(b.t)-Math.abs(a.t)).slice(0,6);
 $('mv').innerHTML=mv.map(h=>`<button data-h="${h.i}"><div class="row">${badge(h,34)}${spark(h.s)}</div><b>${esc(h.n)}</b><em class="${kl(h.t)}">${sg(h.t)}</em></button>`).join('')||'<small>등락 확인 어려움 (시세를 못 받음)</small>';
 $('acc').innerHTML=A.filter(a=>!a.kid).map(a=>acrow(a,T)).join('');const kd=A.filter(a=>a.kid);$('kidw').hidden=!kd.length;$('kid').innerHTML=kd.map(a=>acrow(a,0)).join('')}
const ST={now:'지금 해당',run:'진행 중',near:'가까움',stop:'제한',wait:'기다림',keep:'남겨 둠'};
// 계좌별 매도·매수 규칙. 점검이 늦거나 실패했으면 rules() 가 부르지 않는다
function byAcc(r){const now=l=>l.filter(x=>x.s==='now').length,row=x=>{const hold=r.hold&&x.s==='now';return`<div class="ord"><span class="st ${x.s==='now'&&!hold?'go':''}">${hold?'보류':ST[x.s]}</span><span><b>${esc(x.n)}</b><small>${esc(mask(x.t))}</small></span>${isn(x.q)?`<em><b>${S.hide?'•••':nf(x.q)}주</b><small>${man(x.krw)}</small></em>`:''}</div>${x.items?.length?`<div class="its">${x.items.map(y=>`<div><span><b>${esc(y.n)}</b>${y.st?`<small>${esc(y.st)}</small>`:''}</span><em><b>${S.hide?'•••':nf(y.q)}주</b><small>${man(y.krw)}</small></em></div>`).join('')}</div>`:''}`};
 return r.by.map((a,i)=>{const s=now(a.sell),b=now(a.buy),n=a.sell.length+a.buy.length;if(!n)return`<div class="card"><h2>${esc(a.a)}</h2><small>${esc(a.note||'해당하는 규칙이 없어요')}</small></div>`;
  const op=S.ro[a.a]??(s+b>0);return`<details class="card acd" data-r="${i}" ${op?'open':''}><summary><span><b>${esc(a.a)}</b><small>${md(a.at)} 수량 기준</small></span><span class="st ${s?'go':''}">매도 ${s}</span><span class="st ${b?'go':''}">매수 ${b}</span></summary>${[['매도 규칙',a.sell],['매수 규칙',a.buy]].map(([t,l])=>`<h3>${t}</h3>${l.length?l.map(row).join(''):'<small>해당하는 것이 없어요</small>'}`).join('')}${a.note?`<small class="fn">${esc(a.note)}</small>`:''}</details>`}).join('')
  +'<p style="margin:4px 4px 14px"><small>숫자는 ‘지금 해당’ 개수예요. ‘기다림’은 정해진 회차나 리밸런싱 때 보는 것, ‘제한’은 새로 사는 것을 줄이거나 멈추는 규칙이에요. 실제 수량은 텔레그램 주문표와 맞춰 보세요</small></p>'}
// 알림: 다른 화면에 없는 것만 펼쳐 두고, 겹치는 것과 참고는 접어 둔다
const alItem=x=>`<div class="ali"><b>${esc(x.h)}</b>${x.b.map(t=>`<p>${esc(mask(t))}</p>`).join('')}</div>`;
function alerts(r,full){const l=r.al2||r.al.map(t=>({k:'main',h:'알림',b:[t]})),m=l.filter(x=>x.k==='main'),z=l.filter(x=>x.k!=='main');
 return(m.length?`<div class="card"><div class="row"><h2>확인할 알림</h2><span class="st go">${m.length}건</span></div>${m.map(alItem).join('')}</div>`:'')+(full&&z.length?`<details class="card acd"><summary><span><b>이미 나온 알림과 참고</b><small>${m.length?'':'따로 챙길 알림은 없어요. '}눌러서 원래 내용 보기</small></span><span class="st">${z.length}건</span></summary>${z.map(alItem).join('')}</details>`:'')}
function rules(){const r=D.rule,o=[];$('rs').hidden=!r.by||!todoOk(r);if(!$('rs').hidden){seg('rs',[[0,'계좌별'],[1,'전체']],S.rv,v=>S.rv=v);if(!S.rv){$('rat').textContent=`${mdt(r.at)} 점검. 내 규칙과 맞춰 본 결과이며 매수·매도 권유가 아니에요`;$('rv').innerHTML=(r.hold?`<div class="note"><b>주문표 보류</b><p>${esc(r.hold)}</p></div>`:'')+alerts(r)+byAcc(r);all('.acd').forEach(e=>e.ontoggle=()=>{S.ro[r.by[e.dataset.r].a]=e.open});return}}
 $('rat').textContent=`${mdt(r.at)} 점검${r.ver?', 규칙 '+r.ver:''}. 내가 정한 규칙과 맞춰 본 결과이며 매수·매도 권유가 아니에요`;
 const li=(t,s,v,go)=>`<div class="li"><span><b>${esc(t)}</b><small class="wrap">${esc(mask(s))}</small></span><i class="st ${go?'go':''}" style="font-style:normal">${esc(v)}</i></div>`;
 if(r.err){$('rv').innerHTML=`<div class="note"><b>규칙 점검이 실패했어요</b><p>${esc(mask(r.err))}</p></div>`;return}
 if(isOld(r.at))o.push(`<div class="note"><b>오래된 점검이에요</b><p>${mdt(r.at)} 결과라 할 일은 숨겼어요. 아래 비중도 그날 값입니다.</p></div>`);
 const G=r.goal;if(G.target_krw)o.push(`<div class="card row" style="display:flex;gap:18px">${ring(G.current_krw/G.target_krw*100, 112, 10)}<div style="flex:1"><small>목돈 만들기, ${esc((G.date||'').slice(0,7))}까지</small><p style="font-size:22px;font-weight:700;letter-spacing:-.02em">${man(G.current_krw)}</p><small>목표 ${man(G.target_krw)}<br>남은 금액 ${man(Math.max(0,G.target_krw-G.current_krw))}</small></div></div>`);
 if(G.plan_signal)o.push(`<p style="margin:0 4px 14px"><small>${esc(mask(G.plan_signal))}</small></p>`);
 const [n,t]=todo(r);o.push(`<div class="card"><div class="row"><h2>규칙상 할 일</h2><span class="st ${/건$/.test(n)?'go':''}">${n}</span></div>${todoOk(r)&&!r.hold&&r.orders.length?r.orders.map(x=>`<div class="ord"><span class="st">${x.s==='sell'?'매도':'매수'}</span><span><b>${esc(x.n)}</b><small>${esc(x.a)}${x.why?', '+esc(x.why):''}</small></span><em><b>${S.hide?'•••':nf(x.q)}주</b><small>${man(x.krw)}</small></em></div>`).join('')+'<small style="display:block;margin-top:8px">금액은 전 거래일 종가 기준. 실제 주문은 텔레그램 주문표와 맞춰 보세요</small>':`<p style="margin-top:6px;color:var(--mute)">${esc(mask(t))}</p>`}</div>`);
 if(todoOk(r)&&r.tr.now)o.push(`<div class="card"><h2>적립 분할매수</h2><p style="margin-top:6px;color:var(--mute)">${r.tr.all.length}번 중 ${r.tr.now}회차, 시작일 ${r.tr.all.map(md).join(', ')}</p>${steps(r)}</div>`);
 const hit=Object.entries(r.lad).filter(([,x])=>x.hit.length),nm=c=>H.find(h=>h.k===c)?.n||c,dd=r.dd;
 o.push('<div class="card" style="padding:8px 16px">'+li('시장 국면',isn(r.regime.vs_ma200_pct)?`QQQ가 200일선보다 ${sg(r.regime.vs_ma200_pct)}`:'확인 어려움',r.regime.state||'?')+li('익절 단계',hit.length?hit.map(([c,x])=>`${nm(c)} ${x.hit.join('·')}`).join(', '):'새로 닿은 종목 없음',hit.length?hit.length+'종목':'해당 없음',hit.length)+li('계좌 낙폭',isn(dd.drawdown_pct)?`고점보다 ${sg(-Math.abs(dd.drawdown_pct))}, 다음 기준 ${sg(-Math.abs(dd.next_level_pct))}`:'확인 어려움',dd.level?'기준 닿음':isn(dd.drawdown_pct)?'정상':'?',dd.level)+r.lev.map(x=>li('레버리지 '+x.n,`${x.b||''} ${x.t||''}. ${x.r||''}`,isn(x.held)?x.held.toFixed(1)+'%':'?')).join('')+(r.rebal?li('다음 정기 리밸런싱','3·6·9·12월 첫째 주',md(r.rebal)):'')+'</div>');
 if(r.tg.length){if(!r.tg[S.tg])S.tg=0;const g=r.tg[S.tg];o.push(`<div class="row sec"><h2>목표와 차이</h2><small>${md(g.at)} 기준, 가운데 선이 목표</small></div><div class="seg" id="tgs" style="margin-bottom:10px"></div><div class="card">${g.r.map((x,i)=>{const e=x.c-x.t,z=Math.min(50,Math.abs(e)*2.5);return`<div style="${i?'margin-top:22px':''}"><div class="row"><b style="font-weight:600">${esc(x.n)}</b><b>${Math.abs(e)<.05?'목표와 같음':Math.abs(e).toFixed(1)+'%p '+(e<0?'부족':'초과')}</b></div><div class="dev"><i style="width:${z}%;${e<0?'right':'left'}:50%;background:${cv(i)}"></i><u></u></div><div class="row" style="margin-top:7px"><small>지금 ${x.c.toFixed(1)}%</small><small>목표 ${x.t}%</small></div></div>`}).join('')}</div>`)}else o.push('<p class="sec"><small>목표와 차이: 확인 어려움 (이번 점검의 비중 표가 없음)</small></p>');
 if(todoOk(r)&&r.al.length)o.push(`<div class="sec"></div>${alerts(r,1)}`);
 $('rv').innerHTML=o.join('');if($('tgs'))seg('tgs',r.tg.map((g,i)=>[i,g.a.replace(/^[^-]+-/,'')]),S.tg,v=>S.tg=v)}
function draw(){if(!D)return;all('[data-v]').forEach(e=>{e.hidden=e.dataset.v!==S.tab;e.classList.toggle('in',enter&&!e.hidden)});
 $('nav').innerHTML=[['home','홈','M4 11l8-7 8 7v8a1 1 0 0 1-1 1h-4v-6H9v6H5a1 1 0 0 1-1-1z'],['asset','자산','M11 4a8.5 8.5 0 1 0 9 9h-9zM15 3.5A8.5 8.5 0 0 1 20.500 9H15z'],['rule','규칙','M4 6l2 2 3-4M4 14l2 2 3-4M13 6h7M13 14h7M4 21h16']].map(([k,t,d])=>`<button data-go="${k}" ${k===S.tab?'aria-current="page"':''}><svg class="i" viewBox="0 0 24 24"><path d="${d}"/></svg>${t}</button>`).join('');
 $('eye').setAttribute('aria-pressed',S.hide);$('slash').setAttribute('visibility',S.hide?'visible':'hidden');
 if(S.tab==='home')home();else if(S.tab==='rule')rules();else{seg('fil',['전체',...A.map(a=>a.a)].map(x=>[x,x]),S.acc,v=>{S.acc=v;S.sel=null});seg('view',[[0,'비중'],[1,'종목'],[2,'지도']],S.view,v=>{S.view=v});assets(S.acc==='전체'?H.filter(h=>!h.kid):H.filter(h=>h.x.a===S.acc))}
 enter=false}
const price=(x,c)=>!isn(x)?'확인 어려움':c==='KRW'?nf(x)+'원':(c==='USD'?'$':c+' ')+x.toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:2});
function open(i){const h=H[i],g=gain(h),t=sum(H.filter(x=>h.kid?x.x===h.x:!x.kid)),l=h.k&&!D.rule.err&&D.rule.lad[h.k];$('dh').innerHTML=badge(h)+`<div><h2 id="dn">${esc(h.n)}</h2><small>${esc(sub(h))}</small></div>`;$('dv').innerHTML=wonB(h.v);
 $('dp').innerHTML=h.cash?'<small>현금</small>':g==null?'<small>수익률 확인 어려움</small>':`<span class="${kl(g)}">${ar(g)}${won(Math.abs(h.v-h.cost))} (${sg(g)})</span>`;
 $('dd').innerHTML=[...(h.cash?[]:[['수량',S.hide?'•••':(+h.q).toLocaleString('ko-KR')+'주'],['마지막 거래일',isn(h.t)?`<span class="${kl(h.t)}">${ar(h.t)}${sg(h.t)}</span>`:'확인 어려움'],[h.old?'예전 평가 가격':'계산에 쓴 가격',price(h.px,h.cur)],['평균 매수가',S.hide?'•••':price(h.avg,h.cur)]]),[h.kid?'이 계좌에서 비중':'전체에서 비중',pc(h.v,t)],['분류',esc(D.cls[h.c])]].map(([a,b])=>`<div><dt>${a}</dt><dd>${b}</dd></div>`).join('');
 $('ladw').hidden=!l||h.kid||!isn(l.g);if(!$('ladw').hidden){$('ladt').textContent=`${l.basis||'기준가'} 대비 ${sg(l.g)}${l.next?', 다음 '+l.next:''}`;$('lad').innerHTML=`<i style="width:${Math.max(0,Math.min(100,l.g/2))}%"></i>`+[50, 100, 200].map(x=>`<u style="left:${x/2-(x===200?.6:0)}%"><small>+${x}%</small></u>`).join('')}
 if(!$('dlg').open)$('dlg').showModal();$('dlg').scrollTop=0}

// ───── 누르기 ─────
document.addEventListener('click',e=>{const b=e.target.closest('[data-go],[data-acc],[data-h],[data-s],[data-x]');if(!b||!D)return;const d=b.dataset;if('x' in d)return b.closest('dialog').close();if(d.h)return open(+d.h);if(d.s){S.sel=S.sel===+d.s?null:+d.s;return draw()}enter=true;if(d.go){S.tab=d.go}else{S.tab='asset';S.acc=d.acc;S.view=1;S.sel=null}draw();$('main').scrollTop=0});
$('eye').onclick=()=>{S.hide=!S.hide;store.set('hide',S.hide?'1':'0');draw()};$('lockb').onclick=()=>lock(false);$('reb').onclick=()=>load();
all('dialog').forEach(d=>d.onclick=e=>{if(e.target===d&&e.clientY<d.getBoundingClientRect().top)d.close()});
let mode='auto';const setm=v=>{mode=['light','dark'].includes(v)?v:'auto';if(mode==='auto')delete document.documentElement.dataset.mode;else document.documentElement.dataset.mode=mode;store.set('mode',mode);$('mode').innerHTML=[['auto','자동'],['light','일반'],['dark','다크']].map(([k,t])=>`<button data-m="${k}" aria-pressed="${k===mode}">${t}</button>`).join('')};
setm(store.get('mode'));$('mode').onclick=e=>{const b=e.target.closest('[data-m]');if(b)setm(b.dataset.m)};
async function fpRow(){const on=!!store.get('f');$('fpw').hidden=!on&&!await fpCan();$('fpt').textContent=on?'켜짐. 휴대폰 잠금 번호로도 열립니다':'꺼짐. 켜면 휴대폰 잠금 번호로도 열립니다';$('fpb').textContent=on?'끄기':'켜기'}
$('modeb').onclick=()=>{fpRow();$('md').showModal()};
$('fpb').onclick=async()=>{const b=$('fpb');if(store.get('f')){fpOff();store.set('fno','1');return fpRow()}b.disabled=true;let m='';try{await fpOn()}catch(e){m=fpMsg(e)}b.disabled=false;await fpRow();if(m)$('fpt').textContent=m};
// 다른 앱을 3분 넘게 쓰다 돌아오면 잠근다
if($('updb'))$('updb').onclick=()=>location.reload();
let hid=0;document.addEventListener('visibilitychange',()=>{if(document.hidden){hid=Date.now();stopCam()}else if(conn&&hid&&Date.now()-hid>18e4)lock(true)});
let lw=0;new ResizeObserver(()=>{const w=$('main').clientWidth;if(w&&w!==lw){lw=w;if(S.tab==='asset'&&S.view===2)draw()}}).observe($('main'));
store.get('w')?gateUnlock(true):gateConnect();
})();
