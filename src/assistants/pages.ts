import { randomBytes } from "node:crypto";
import type { ServerResponse } from "node:http";
import { page } from "../identity/pages.js";

const CONNECT = /^\/cloud\/assistants\/connect\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/;
/** One prefix for every page, so an edge needs one route to Control. */
export const CONNECTIONS_PATH = "/cloud/assistants";
export const APPS_PATH = "/cloud/assistants/apps";

export function isAssistantPage(publicPath: string): boolean {
  return publicPath === CONNECTIONS_PATH || publicPath.startsWith(`${CONNECTIONS_PATH}/`);
}

// Shared by both pages. Everything from the server is set as text, never markup.
const COMMON = String.raw`
const api='/cloud/api/v1',root=document.getElementById('view'),alertBox=document.getElementById('error');
const names={dot:'ChatGPT Dot','grok-bot':'Grok Bot',muse:'Muse'};
function el(tag,props,...kids){const n=document.createElement(tag);for(const [k,v] of Object.entries(props||{})){if(k==='onclick')n.addEventListener('click',v);else if(k==='class')n.className=v;else if(k in n&&k!=='role')n[k]=v;else n.setAttribute(k,v)}n.append(...kids.filter(k=>k!==null));return n}
function show(...kids){root.replaceChildren(...kids.filter(k=>k!==null));const h=root.querySelector('h1');if(h){h.tabIndex=-1;h.focus()}}
function fail(message){alertBox.textContent=message}
async function call(path,options){const o=options||{};const r=await fetch(api+path,{method:o.method||'GET',credentials:'same-origin',cache:'no-store',headers:o.body?{'content-type':'application/json'}:{},...(o.body?{body:JSON.stringify(o.body)}:{})});let data={};try{data=await r.json()}catch{}if(!r.ok)throw Object.assign(Error('request failed'),{status:r.status,code:typeof data.error==='string'?data.error:data.error&&data.error.code});return data}
function signIn(){location.assign('/login?next='+encodeURIComponent(location.pathname))}
function signInView(text){show(el('h1',{},'Sign in to continue'),el('p',{},text),el('button',{class:'btn',onclick:signIn},'Sign in to Agent Relay'))}
// How a customer gets an assistant ready. Shown wherever one is missing.
const ready=()=>el('ul',{class:'list'},
  el('li',{},el('strong',{},'ChatGPT Dot: '),'in a new chat with the Agent Relay connector, ask it to “Connect this chat to Agent Relay and watch for messages.”'),
  el('li',{},el('strong',{},'Grok Bot: '),'ask it to set up its Agent Relay webhook routine. On the setup page it links to, set “How to reply” to answer.'));
async function busy(button,run){alertBox.textContent='';button.disabled=true;try{await run()}finally{button.disabled=false}}
`;

const CONNECT_SCRIPT = String.raw`
const id=location.pathname.split('/').pop(),key='relay-assistant-setup:'+id;
// The secret arrives in the fragment. Keep it in this tab only, so it survives sign-in and leaves the address bar.
function keep(){if(location.hash.length<2)return false;sessionStorage.setItem(key,location.hash.slice(1));history.replaceState(null,'',location.pathname);return true}
keep();
// Opening the link again in this tab changes only the fragment, which does not load the page again.
addEventListener('hashchange',()=>{if(keep())location.reload()});
const secret=sessionStorage.getItem(key);
const connections=()=>el('a',{href:'/cloud/assistants'},'See your connections');
function ended(){sessionStorage.removeItem(key);show(el('h1',{},'This setup link has ended'),el('p',{},'It expired or was already used. Go back to the app you came from and start again.'),connections())}
function problem(error){
  if(error.status===401)return signInView('Sign in with your own Agent Relay account to connect your assistant.');
  if(error.code==='wrong_account')return show(el('h1',{},'Use your other Agent Relay account'),el('p',{},'This app account is already linked to a different Agent Relay account or workspace. Sign in with that one to continue.'),el('button',{class:'btn',onclick:signIn},'Sign in with another account'));
  if(error.code==='personal_sign_in_required')return show(el('h1',{},'Sign in yourself'),el('p',{},'This needs your own full sign-in.'),el('button',{class:'btn',onclick:signIn},'Sign in to Agent Relay'));
  if(error.status===410||error.status===404)return ended();
  fail(error.status===429?'Too many tries. Wait a minute, then try again.':'Something went wrong. Nothing was shared. Try again.');
}
const reasons={sender_excluded:'Its sender filter does not allow Agent Relay to ask it questions.',no_exact_address:'It has no exact address yet, so a question could reach the wrong place.',not_eligible:'It is not set up to answer questions yet.'};
function choose(info,me){
  let picked=null;
  const agree=el('input',{type:'checkbox',id:'agree'}),go=el('button',{class:'btn',disabled:true},'Connect');
  const update=()=>{go.disabled=!(picked&&agree.checked)};
  agree.addEventListener('change',update);
  go.addEventListener('click',()=>busy(go,async()=>{
    try{await call('/assistant-connect/'+id+'/v1/me/connections',{method:'POST',body:picked});sessionStorage.removeItem(key);done(info)}
    catch(error){problem(error)}
  }).then(update));
  const options=me.choices.map((choice,index)=>{const radio=el('input',{type:'radio',name:'assistant',id:'a'+index});radio.addEventListener('change',()=>{picked=choice;update()});
    return el('label',{class:'choice',htmlFor:'a'+index},radio,el('span',{},el('strong',{},names[choice.provider]||choice.provider),el('small',{class:'muted'},choice.address)))});
  const blocked=(me.unavailable||[]).map(item=>el('li',{},el('strong',{},names[item.provider]||item.provider),': '+(reasons[item.error]||'It is not available right now.'),
    item.error==='sender_excluded'?el('span',{},' Allow this sender in the Grok Bot routine: ',el('span',{class:'mono'},info.inboxName)):null));
  const refresh=el('button',{class:'btn secondary'},'Check again');refresh.addEventListener('click',()=>busy(refresh,start));
  show(el('h1',{},'Let '+info.applicationName+' ask your assistant?'),
    el('dl',{},el('dt',{},'App'),el('dd',{},info.applicationName+(info.environmentName==='test'?' (test)':'')),el('dt',{},'Your account there'),el('dd',{},info.userId)),
    el('p',{},'Only continue if you started this from '+info.applicationName+'.'),
    el('ul',{class:'list'},el('li',{},info.applicationName+' can send your assistant questions.'),el('li',{},'Your assistant writes a private draft. You see it first.'),el('li',{},'Nothing is shared unless you approve that exact text.'),el('li',{},'You can disconnect at any time.')),
    options.length?el('fieldset',{},el('legend',{},'Choose an assistant'),...options):el('div',{class:'notice'},el('strong',{},'No assistant is ready to connect'),el('p',{},'Set one up, then check again. Use the Agent Relay account and workspace you are signed in to here.'),ready()),
    blocked.length?el('div',{class:'notice'},el('strong',{},'Not available right now'),el('ul',{class:'list'},...blocked)):null,
    options.length?el('label',{htmlFor:'agree'},agree,'I want to connect this assistant to '+info.applicationName):null,
    options.length?go:null,refresh);
}
function done(info){show(el('h1',{},'Connected'),el('p',{},info.applicationName+' can now ask your assistant. You approve every answer before it is shared.'),
  info.returnUrl?el('a',{class:'btn',href:info.returnUrl,rel:'noreferrer'},'Return to '+info.applicationName):null,el('p',{class:'after'},connections()))}
async function start(){
  if(!secret)return ended();
  try{const info=await call('/assistant-connect/'+id+'/claim',{method:'POST',body:{secret}});choose(info,await call('/assistant-connect/'+id+'/v1/me'))}catch(error){problem(error)}
}
start();
`;

const CONNECTIONS_SCRIPT = String.raw`
const hidden=new Set();let shown='',working=false;
function stateText(r){return r.status==='answered'?'Shared':r.status==='cancelled'?'Cancelled':r.status==='expired'?'Ended, nothing shared':'Waiting for you'}
function requestCard(link,r){
  const card=el('section',{class:'notice','data-request':r.id},el('p',{class:'muted'},link.applicationName+' asks'),el('p',{class:'words'},r.question));
  if(r.status!=='pending'){card.append(el('p',{class:'muted'},stateText(r)));if(r.answer)card.append(el('p',{class:'words'},r.answer.text));return card}
  if(hidden.has(r.id)){card.append(el('p',{},'Kept private. '+link.applicationName+' only sees that there is no answer.'),el('button',{class:'btn secondary',onclick:()=>{hidden.delete(r.id);shown='';load()}},'Review again'));return card}
  if(!r.draft){card.append(el('p',{class:'muted'},r.failed?'Your assistant could not be reached. It will be checked again.':'Your assistant has not drafted an answer yet.'));return card}
  const share=el('button',{class:'btn'},'Share this answer'),keep=el('button',{class:'btn secondary'},'Keep private');
  share.addEventListener('click',()=>act(share,async()=>{
    try{await call('/assistant-links/'+link.id+'/v1/me/requests/'+r.id+'/approve',{method:'POST',body:r.draft})}
    catch(error){if(error.status===409){fail('The draft changed or the question ended. Nothing was shared. Review it again.');return}throw error}
  }));
  keep.addEventListener('click',()=>{hidden.add(r.id);shown='';load()});
  card.append(el('p',{class:'muted'},'Private draft. Only you can see this.'),el('blockquote',{class:'words'},r.draft.text),el('div',{class:'actions'},keep,share));
  return card;
}
async function act(button,run){if(working)return;working=true;try{await busy(button,run)}catch(error){if(error.status===401)return signInView('Your sign-in ended.');fail('Something went wrong. Check the current state before trying again.')}finally{working=false}shown='';await load(true)}
function noticeRow(on){
  const box=el('input',{type:'checkbox',id:'notice',checked:on});
  box.addEventListener('change',()=>act(box,()=>call('/assistant-notices',{method:'POST',body:{email:box.checked}})));
  return el('label',{class:'after',htmlFor:'notice'},box,'Email me when an app asks a question');
}
function connectionRow(link,c){
  const row=el('div',{class:'choice'},el('span',{},el('strong',{},names[c.provider]||c.provider)));
  const ask=el('button',{class:'btn secondary small'},'Disconnect');
  ask.addEventListener('click',()=>{
    const yes=el('button',{class:'btn small'},'Disconnect now'),no=el('button',{class:'btn secondary small'},'Cancel');
    no.addEventListener('click',()=>{working=false;shown='';load()});
    yes.addEventListener('click',()=>{working=false;act(yes,()=>call('/assistant-links/'+link.id+'/v1/me/connections/'+c.id,{method:'DELETE'}))});
    working=true;row.replaceChildren(el('span',{},'Unanswered questions are cancelled. Answers you already shared stay shared.'),no,yes);no.focus();
  });
  row.append(ask);return row;
}
async function load(keepError){
  if(working)return;
  try{
    const notices=await call('/assistant-notices'),links=(await call('/assistant-links')).links,all=[];
    for(const link of links){
      const me=await call('/assistant-links/'+link.id+'/v1/me');
      await Promise.all(me.requests.filter(r=>r.status==='pending').slice(0,10).map(async r=>{try{r.draft=(await call('/assistant-links/'+link.id+'/v1/me/requests/'+r.id+'/preview')).draft}catch{r.failed=true}}));
      all.push({link,me});
    }
    const next=JSON.stringify([all,notices]);
    // Never redraw under the reader's hand when nothing changed.
    if(working||next===shown)return;
    shown=next;if(!keepError)alertBox.textContent='';
    const waiting=[],past=[];
    for(const {link,me} of all)for(const r of me.requests)(r.status==='pending'?waiting:past).push(requestCard(link,r));
    root.replaceChildren(el('h1',{},'Questions for your assistant'),
      ...(waiting.length?waiting:[el('p',{class:'muted'},'No questions are waiting.')]),
      el('h2',{},'Connected apps'),
      ...(all.length?all.flatMap(({link,me})=>[el('h3',{},link.applicationName+(link.environmentName==='test'?' (test)':'')),...(me.connections.length?me.connections.map(c=>connectionRow(link,c)):[el('p',{class:'muted'},'Not connected. Start again from '+link.applicationName+' to reconnect.')])]):[el('p',{class:'muted'},'No apps are connected.')]),
      notices.available&&all.length?noticeRow(notices.email):'',
      ...(past.length?[el('details',{},el('summary',{},'Earlier questions'),...past)]:[]));
  }catch(error){if(error.status===401)return signInView('Sign in to review questions for your assistant.');fail(error.status===429?'Too many checks. Trying again shortly.':'Could not load your questions. Trying again shortly.')}
}
load();setInterval(()=>{if(document.visibilityState==='visible')load()},20000);
`;

const APPS_SCRIPT = String.raw`
let base='',selected='';
const when=value=>new Date(value).toLocaleString();
function problem(error){
  if(error.status===401)return signInView('Sign in to manage assistant applications.');
  if(error.status===403)return show(el('h1',{},'Owners and admins only'),el('p',{},'Ask an owner or admin of this workspace to manage assistant applications.'));
  fail(error.code==='webhook_origin_not_allowed'?'This installation does not allow webhooks to that origin. Leave it empty to poll.':error.status===400?'Check the values and try again. Use https addresses.':error.status===409?'This workspace has reached its application limit.':'Something went wrong. Check the current state before trying again.');
}
const table=(head,rows)=>el('div',{class:'scroll',tabIndex:0},el('table',{},el('thead',{},el('tr',{},...head.map(h=>el('th',{scope:'col'},h)))),el('tbody',{},...rows.map(r=>el('tr',{},...r.map(c=>el('td',{},c)))))));
const label=app=>app.name+(app.environment==='test'?' (test)':'')+(app.disabled?' (disabled)':'');
// The key is typed into a hidden prompt, so it stays out of the command, the page and the shell history.
const COMMAND='mkdir -p ~/relay-assistant-test && cd ~/relay-assistant-test && curl -fsSL --remote-name-all "https://raw.githubusercontent.com/AgentWorkforce/relay-control/main/examples/assistant-partner/{quickstart,relay-assistants,scenarios}.mjs" && printf "API key: " && read -rs RELAY_ASSISTANT_KEY && export RELAY_ASSISTANT_KEY && RELAY_URL='+location.origin+' node quickstart.mjs crm';
function nextSteps(){
  const copy=el('button',{class:'btn secondary small'},'Copy command');
  copy.addEventListener('click',async()=>{try{await navigator.clipboard.writeText(COMMAND);copy.textContent='Copied'}catch{copy.textContent='Select the command to copy it'}});
  return [el('h2',{},'Try it'),el('p',{},'Play both sides: your product asks, and your own assistant answers.'),
    el('ol',{class:'list'},
      el('li',{},'Get an assistant ready.',ready()),
      el('li',{},'Run this in a terminal with Node 20 or later. Paste the API key when it asks; the key stays hidden.',el('p',{class:'mono secret'},COMMAND),copy),
      el('li',{},'Open the link it prints, choose your assistant and connect.'),
      el('li',{},'When the draft arrives, review and share it in ',el('a',{href:'/cloud/assistants',target:'_blank',rel:'noreferrer'},'Questions for your assistant'),'. The answer then appears in the terminal.')),
    el('p',{class:'muted'},'Building it in? ',el('a',{href:'https://github.com/AgentWorkforce/relay-control/tree/main/examples/assistant-partner',target:'_blank',rel:'noreferrer'},'Read the client and API guide'),'.')];
}
async function list(){
  selected='';
  try{
    const me=await call('/auth/whoami');base='/workspaces/'+me.currentWorkspace.id+'/assistant-apps';
    const apps=(await call(base)).apps;alertBox.textContent='';
    show(el('h1',{},'Assistant applications'),el('p',{class:'muted'},'Let your product ask a customer\'s own assistant. The customer approves every answer.'),
      ...(apps.length?apps.map(app=>el('div',{class:'choice'},el('strong',{},label(app)),el('button',{class:'btn secondary small',onclick:()=>open(app.id)},'Open'))):[el('p',{},'No applications yet.')]),
      el('h2',{},'New application'),form());
  }catch(error){problem(error)}
}
function form(){
  const name=el('input',{type:'text',id:'name',maxLength:80}),env=el('select',{id:'env'},el('option',{value:'test'},'Test'),el('option',{value:'live'},'Live')),
    ret=el('input',{type:'text',id:'ret',placeholder:'https://app.example.com'}),hook=el('input',{type:'text',id:'hook',placeholder:'https://api.example.com/relay'}),go=el('button',{class:'btn'},'Create');
  go.addEventListener('click',()=>busy(go,async()=>{
    const body={name:name.value,environment:env.value,returnOrigins:ret.value.trim()?[ret.value.trim()]:[]};if(hook.value.trim())body.webhookUrl=hook.value.trim();
    try{const made=await call(base,{method:'POST',body});
      show(el('h1',{},'Save these now'),el('p',{},'They are shown once. Keep them on your server, never in a browser or app.'),
        el('p',{class:'muted'},'API key'),el('p',{class:'mono secret'},made.apiKey),
        ...(made.webhookSecret?[el('p',{class:'muted'},'Webhook secret'),el('p',{class:'mono secret'},made.webhookSecret)]:[]),...nextSteps(),el('button',{class:'btn',onclick:()=>open(made.id)},'I saved them'))}
    catch(error){problem(error)}
  }));
  return el('div',{},el('label',{htmlFor:'name'},'Name customers will see'),name,el('label',{htmlFor:'env'},'Environment'),env,el('label',{htmlFor:'ret'},'Return address (optional)'),ret,el('label',{htmlFor:'hook'},'Webhook address (optional)'),hook,go);
}
async function open(id){
  selected=id;
  try{
    const data=await call(base+'/'+id+'/activity');if(selected!==id)return;alertBox.textContent='';
    const stop=el('button',{class:'btn secondary small'},'Disable');let sure=false;
    stop.addEventListener('click',()=>{if(!sure){sure=true;stop.textContent='Disable for good?';return}busy(stop,async()=>{try{await call(base+'/'+id,{method:'DELETE'});await open(id)}catch(error){problem(error)}})});
    const threads=new Map();for(const r of [...data.requests].reverse())threads.set(r.threadId,[...(threads.get(r.threadId)||[]),r]);
    show(el('button',{class:'btn secondary small',onclick:list},'All applications'),el('h1',{class:'after'},label(data.app)),
      el('div',{class:'row'},el('button',{class:'btn secondary small',onclick:()=>open(id)},'Refresh'),data.app.disabled?null:stop),
      el('h2',{},'Connections'),data.connections.length?table(['Customer','Assistant','Status','Connected'],data.connections.map(c=>[c.organizationId+' / '+c.userId,names[c.provider]||c.provider,c.revokedAt?'Disconnected':'Connected',when(c.connectedAt)])):el('p',{class:'muted'},'No customer has connected yet.'),
      ...(data.connections.length||data.app.disabled?[]:nextSteps()),
      el('h2',{},'Questions'),...(threads.size?[...threads.values()].reverse().map(items=>el('section',{class:'notice'},el('p',{class:'muted'},items[0].organizationId+' / '+items[0].userId),
        ...items.flatMap(r=>[el('p',{class:'words'},el('strong',{},r.question)),el('p',{class:r.answer===undefined?'muted':'words'},r.answer===undefined?{pending:'Waiting for the customer',expired:'Expired with no answer',cancelled:'Cancelled'}[r.status]:r.answer)]))):[el('p',{class:'muted'},'No questions yet.')]),
      el('h2',{},'Webhooks'),data.app.webhookUrl?(data.events.length?table(['Event','Time','Status','Tries'],data.events.map(e=>[e.type,when(e.createdAt),e.status,String(e.attempts)])):el('p',{class:'muted'},'No events yet.')):el('p',{class:'muted'},'No webhook address. Poll for answers.'));
  }catch(error){problem(error)}
}
list();
`;

const WIDE = "main{max-width:52rem}";
const STYLE = `.scroll{overflow-x:auto;margin:0 0 14px}table{border-collapse:collapse;width:100%;font-size:.9rem}th,td{text-align:left;padding:8px 12px 8px 0;border-bottom:1px solid var(--border);white-space:nowrap}
.row{display:flex;gap:10px;align-items:center}.row .btn+.btn{margin-top:0}ol.list{padding-left:20px}ol.list .list{margin:6px 0 0}.secret{padding:10px;border:1px solid var(--border);border-radius:6px;user-select:all}h1:focus{outline:none}h2{font-size:1.05rem;margin:24px 0 8px}h3{font-size:.95rem;margin:14px 0 6px}
fieldset{border:0;padding:0;margin:0 0 16px;display:grid;gap:8px}legend{padding:0;margin:0 0 8px;font-weight:600}
label.choice{justify-content:flex-start;align-items:center;margin:0;cursor:pointer}label.choice span{display:grid;min-width:0}label.choice small{overflow-wrap:anywhere}
.btn+.btn{margin-top:10px}.actions .btn+.btn{margin-top:0}.btn.small{width:auto;min-height:44px;margin:0}.mono{font-family:ui-monospace,Menlo,monospace;overflow-wrap:anywhere}
div.choice{align-items:center;flex-wrap:wrap}blockquote{margin:0 0 14px;padding:10px 14px;border-left:3px solid var(--mark)}.after{margin:16px 0 0}label:has(#agree){margin:0 0 14px}`;

/** The hosted customer and partner pages. They hold no data: each reads the owner routes as the signed-in person. */
export function serveAssistantPage(response: ServerResponse, publicPath: string): boolean {
  const connect = CONNECT.test(publicPath);
  const apps = publicPath === APPS_PATH;
  if (!connect && !apps && publicPath !== CONNECTIONS_PATH) return false;
  const nonce = randomBytes(18).toString("base64url");
  const title = apps ? "Assistant applications" : connect ? "Connect your assistant" : "Questions for your assistant";
  const body = `<div id="view" aria-live="polite"><h1>${title}</h1><p class="muted">Loading…</p></div><p id="error" class="alert" role="alert"></p><noscript>This page needs JavaScript.</noscript>`;
  response.writeHead(200, {
    "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff", "x-robots-tag": "noindex, nofollow, noarchive",
    "content-security-policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
  });
  response.end(page(title, body, `{${COMMON}${apps ? APPS_SCRIPT : connect ? CONNECT_SCRIPT : CONNECTIONS_SCRIPT}}`, "", nonce)
    .replace("</style>", `${STYLE}${apps ? WIDE : ""}</style>`));
  return true;
}
