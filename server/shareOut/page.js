'use strict';
// Share Out R1.0 — the single reusable external page (also used for PI preview).
// No portal navigation, no other files, no third-party scripts or trackers.

function esc(v) {
    return String(v === undefined || v === null ? '' : v).replace(/[&<>"'`]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' }[c]));
}

const CSP = (nonce) => [
    "default-src 'none'",
    `script-src 'nonce-${nonce}'`,
    `style-src 'nonce-${nonce}'`,
    "img-src 'self' data: https://*.r2.cloudflarestorage.com",
    "media-src https://*.r2.cloudflarestorage.com",
    "frame-src https://*.r2.cloudflarestorage.com",
    "connect-src 'self'",
    "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'",
].join('; ');

function securityHeaders(res, nonce) {
    res.set({
        'Content-Security-Policy': CSP(nonce),
        'X-Robots-Tag': 'noindex, nofollow, noarchive, nosnippet, noimageindex',
        'Referrer-Policy': 'no-referrer',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Cache-Control': 'no-store',
        'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), interest-cohort=()',
    });
}

// opts: { link, pageUrl, thumbUrl, mediaEndpoint, eventEndpoint|null, preview, nonce }
function renderPage(opts) {
    const { link, pageUrl, thumbUrl, mediaEndpoint, eventEndpoint, preview, nonce } = opts;
    const title = esc(link.title);
    const sub = link.subtitle ? esc(link.subtitle) : '';
    const isVideo = link.media_kind === 'mp4';
    const cfg = JSON.stringify({ media: mediaEndpoint, events: eventEndpoint || null, kind: link.media_kind, download: !!link.allow_download })
        .replace(/</g, '\\u003c');
    return `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex, nofollow, noarchive, nosnippet, noimageindex">
<meta name="referrer" content="no-referrer">
<title>${title} · Hernandez Lab</title>
<meta property="og:type" content="${isVideo ? 'video.other' : 'article'}">
<meta property="og:site_name" content="Hernandez Lab">
<meta property="og:title" content="${title}">
${sub ? `<meta property="og:description" content="${sub}"><meta name="description" content="${sub}">` : ''}
${pageUrl ? `<meta property="og:url" content="${esc(pageUrl)}">` : ''}
${thumbUrl ? `<meta property="og:image" content="${esc(thumbUrl)}"><meta name="twitter:card" content="summary_large_image">` : '<meta name="twitter:card" content="summary">'}
<style nonce="${nonce}">
:root{--ink:#111827;--muted:#6b7280;--line:#e5e7eb;--bg:#fafaf9;--accent:#065f46}
*{box-sizing:border-box}html,body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased}
.wrap{max-width:1200px;margin:0 auto;padding:max(20px,env(safe-area-inset-top)) 20px max(16px,env(safe-area-inset-bottom))}
header{display:flex;align-items:center;gap:10px;padding:4px 0 18px;border-bottom:1px solid var(--line);margin-bottom:22px}
.mark{width:28px;height:28px;border-radius:6px;background:var(--accent);color:#fff;display:grid;place-items:center;font-weight:700;font-size:13px;letter-spacing:.5px}
.brand{font-weight:600;letter-spacing:.2px}
h1{font-size:clamp(22px,3.2vw,34px);line-height:1.2;margin:0 0 6px;font-weight:650;letter-spacing:-.01em}
.sub{color:var(--muted);margin:0 0 20px;font-size:clamp(15px,1.8vw,18px)}
.viewer{background:#000;border-radius:12px;overflow:hidden;box-shadow:0 1px 2px rgba(0,0,0,.06),0 8px 30px rgba(0,0,0,.08)}
video{display:block;width:100%;max-height:78vh;background:#000}
.pdf{background:#fff}.pdf iframe{display:block;width:100%;height:min(82vh,1100px);border:0}
.actions{display:flex;gap:10px;justify-content:flex-end;margin-top:12px;flex-wrap:wrap}
button.btn{appearance:none;border:1px solid var(--line);background:#fff;color:var(--ink);border-radius:8px;padding:8px 14px;font:inherit;font-size:14px;cursor:pointer}
button.btn:hover{border-color:#9ca3af}
.msg{padding:60px 20px;text-align:center;color:#d1d5db}
footer{margin-top:36px;padding-top:14px;border-top:1px solid var(--line);color:#9ca3af;font-size:12px;text-align:center}
.pv{position:sticky;top:0;z-index:5;background:#fef3c7;color:#92400e;text-align:center;font-size:13px;padding:6px}
@media (max-width:640px){.wrap{padding-left:12px;padding-right:12px}.viewer{border-radius:8px}.pdf iframe{height:72vh}}
</style></head><body>
${preview ? '<div class="pv">PREVIEW — visible only to you. Not recorded in analytics.</div>' : ''}
<div class="wrap">
<header><div class="mark">HL</div><div class="brand">Hernandez Lab</div></header>
<main>
<h1>${title}</h1>${sub ? `<p class="sub">${sub}</p>` : ''}
<div class="viewer ${isVideo ? '' : 'pdf'}" id="viewer">${isVideo
        ? `<video id="v" controls playsinline preload="metadata" controlslist="${link.allow_download ? '' : 'nodownload'}"${thumbUrl ? ` poster="${esc(thumbUrl)}"` : ''}></video>`
        : '<iframe id="p" title="Document"></iframe>'}</div>
<div class="actions" id="actions"></div>
</main>
<footer>Powered by Share Out</footer>
</div>
<script nonce="${nonce}">
(function(){
var C=${cfg};
var sid='';try{sid=sessionStorage.getItem('so_sid')||'';if(!sid){var a=new Uint8Array(16);crypto.getRandomValues(a);sid=Array.from(a,function(b){return('0'+b.toString(16)).slice(-2)}).join('');sessionStorage.setItem('so_sid',sid)}}catch(e){sid=''}
function ev(t,v){if(!C.events||!sid)return;var b=JSON.stringify({type:t,sid:sid,value:v});try{if(navigator.sendBeacon&&navigator.sendBeacon(C.events,new Blob([b],{type:'application/json'})))return}catch(e){}try{fetch(C.events,{method:'POST',headers:{'Content-Type':'application/json'},body:b,keepalive:true,credentials:'omit'})}catch(e){}}
function auth(mode){return fetch(C.media,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mode:mode}),credentials:'same-origin'}).then(function(r){if(!r.ok)throw r.status;return r.json()})}
function fail(code){var m=code===410?'This link is no longer available.':'This content is currently unavailable.';document.getElementById('viewer').innerHTML='<div class="msg">'+m+'</div>';document.getElementById('actions').innerHTML=''}
var act=document.getElementById('actions');
if(C.download){var d=document.createElement('button');d.className='btn';d.textContent='Download';d.onclick=function(){auth('download').then(function(j){location.href=j.url}).catch(fail)};act.appendChild(d)}
ev('session_start');
if(C.kind==='mp4'){
 var v=document.getElementById('v'),started=false,maxPct=0,last=null,acc=0,resume=0,retries=0;
 function load(){auth('view').then(function(j){v.src=j.url;if(resume){v.addEventListener('loadedmetadata',function f(){v.currentTime=resume;v.removeEventListener('loadedmetadata',f);if(!v.paused||retries)v.play().catch(function(){})})}}).catch(fail)}
 v.addEventListener('error',function(){if(retries>=3)return fail();retries++;resume=v.currentTime||resume;load()});
 v.addEventListener('playing',function(){retries=0;if(!started){started=true;ev('video_start')}last=v.currentTime});
 v.addEventListener('timeupdate',function(){if(last!==null&&!v.paused&&!v.seeking){var dt=v.currentTime-last;if(dt>0&&dt<2)acc+=dt}last=v.currentTime;if(v.duration){var p=Math.floor(v.currentTime/v.duration*10)*10;if(p>maxPct){maxPct=p;ev('video_pct',p)}}});
 v.addEventListener('ended',function(){if(maxPct<100){maxPct=100;ev('video_pct',100)}});
 v.addEventListener('seeking',function(){last=null});
 function flush(){if(acc>=1){ev('video_watch',Math.min(acc,3600));acc=0}}
 document.addEventListener('visibilitychange',function(){if(document.visibilityState==='hidden')flush()});
 addEventListener('pagehide',flush);setInterval(flush,60000);
 load();
}else{
 var f=document.getElementById('p');
 auth('view').then(function(j){f.src=j.url+(C.download?'':'#toolbar=0');ev('pdf_view');var o=document.createElement('button');o.className='btn';o.textContent='Open full screen';o.onclick=function(){auth('view').then(function(k){window.open(k.url,'_blank','noopener')}).catch(fail)};act.insertBefore(o,act.firstChild)}).catch(fail);
}
})();
</script>
</body></html>`;
}

function renderMessage(res, status, message, nonce) {
    securityHeaders(res, nonce);
    res.status(status).type('html').send(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex, nofollow"><title>Hernandez Lab</title><style nonce="${nonce}">body{margin:0;font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#fafaf9;color:#374151;display:grid;place-items:center;min-height:100vh}div{text-align:center;padding:24px}small{display:block;margin-top:28px;color:#9ca3af;font-size:12px}</style></head><body><div><strong>Hernandez Lab</strong><p>${esc(message)}</p><small>Powered by Share Out</small></div></body></html>`);
}

module.exports = { renderPage, renderMessage, securityHeaders, esc, CSP };
