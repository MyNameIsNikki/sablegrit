use anyhow::Result;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;

use crate::models::{Kind, Record};
use crate::store::Store;

/// Web evidence already stored in `web.db` (fetched pages, hits, entities).
/// Missing database is not an error: dossiers work fully offline too.
pub fn web_evidence(web_db: Option<&Path>, selector: &str, limit: usize) -> Vec<Value> {
    let Some(p) = web_db else { return Vec::new() };
    if !p.exists() {
        return Vec::new();
    }
    crate::webindex::find_entity(p, selector, limit).unwrap_or_default()
}

fn web_md(rows: &[Value]) -> String {
    let mut md = String::new();
    md.push_str("\n## Открытый веб (web.db)\n\n");
    if rows.is_empty() {
        md.push_str("_Сохранённых упоминаний нет. Запусти `sablegrit web \"…\" --save`._\n");
        return md;
    }
    for r in rows {
        let url = r["url"].as_str().unwrap_or("");
        let title = r["title"].as_str().unwrap_or(url);
        let kind = r["kind"].as_str().unwrap_or("mention");
        let val = r["value"].as_str().unwrap_or("");
        md.push_str(&format!(
            "- **{}** `{}` — [{}]({}){}\n",
            kind,
            val.replace('`', "'"),
            title.replace(['[', ']'], " "),
            url,
            r["published"].as_str().map(|d| format!(" · {d}")).unwrap_or_default()
        ));
    }
    md.push('\n');
    md
}

fn graph_md(store: &Store, selector: &str) -> String {
    let Ok(res) = crate::resolve::resolve(store, selector, 2) else {
        return String::new();
    };
    let a = crate::graphx::analyze(&res);
    let mut md = String::new();
    md.push_str("\n## Графовая аналитика\n\n");
    md.push_str(&format!(
        "- Узлов: **{}**, связей: **{}**, плотность: {:.3}, компонент: {}, сообществ: {} (modularity {:.3})\n",
        a.nodes,
        a.edges,
        a.density,
        a.components.len(),
        a.communities.len(),
        a.modularity
    ));
    if !a.top_hubs.is_empty() {
        md.push_str(&format!("- Хабы: {}\n", a.top_hubs.iter().take(5).cloned().collect::<Vec<_>>().join(", ")));
    }
    if !a.pagerank.is_empty() {
        let top: Vec<String> = a.pagerank.iter().take(5).map(|(n, v)| format!("{n} ({v:.3})")).collect();
        md.push_str(&format!("- PageRank: {}\n", top.join(", ")));
    }
    if !a.betweenness.is_empty() {
        let top: Vec<String> = a.betweenness.iter().take(5).map(|(n, v)| format!("{n} ({v:.2})")).collect();
        md.push_str(&format!("- Betweenness: {}\n", top.join(", ")));
    }
    md.push('\n');
    md
}

fn cross_md(c: &Value) -> String {
    let mut md = String::new();
    let s = &c["stats"];
    md.push_str("\n## Кросс-резолв web ↔ локально\n\n");
    md.push_str(&format!(
        "- Подтверждено T1: **{}**, только локально: {}, только в вебе: {}, конфликтов: {}\n",
        s["confirmed"], s["local_only"], s["web_only"], s["conflicts"]
    ));
    for item in c["confirmed"].as_array().into_iter().flatten() {
        md.push_str(&format!(
            "- **T1** `{}:{}` — локальных записей {}, веб-документов {}",
            item["kind"].as_str().unwrap_or(""),
            item["value"].as_str().unwrap_or(""),
            item["local_records"],
            item["web_documents"]
        ));
        if let Some(url) = item["web_urls"].as_array().and_then(|a| a.first()).and_then(|x| x.as_str()) {
            md.push_str(&format!(" · <{url}>"));
        }
        md.push('\n');
    }
    for item in c["conflicts"].as_array().into_iter().flatten() {
        md.push_str(&format!(
            "- **Конфликт** `{}`: локально `{}` vs веб `{}`\n",
            item["kind"].as_str().unwrap_or(""),
            item["local_values"],
            item["web_values"]
        ));
    }
    let timeline = c["timeline"].as_array().cloned().unwrap_or_default();
    if !timeline.is_empty() {
        md.push_str("\n### Таймлайн\n\n");
        for t in timeline.iter().take(30) {
            md.push_str(&format!(
                "- `{}` · {} · {} {}\n",
                t["date"].as_str().unwrap_or(""),
                t["kind"].as_str().unwrap_or(""),
                t["title"].as_str().unwrap_or(""),
                t["url"].as_str().map(|u| format!("<{u}>")).unwrap_or_default()
            ));
        }
    }
    md.push('\n');
    md
}

/// Dossier v3: local records + open-web evidence + cross-resolution + graph analytics.
pub fn dossier_with(store: &Store, selector: &str, web_db: Option<&Path>) -> Result<String> {
    let mut md = dossier(store, selector)?;
    let rows = web_evidence(web_db, selector, 25);
    md.push_str(&web_md(&rows));
    if let Some(p) = web_db {
        if p.exists() {
            if let Ok(c) = crate::cross::cross(store, p, selector, 100) {
                md.push_str(&cross_md(&c));
            }
        }
    }
    md.push_str(&graph_md(store, selector));
    Ok(md)
}

/// Self-contained HTML dossier plus a web-evidence sidebar when available.
pub fn html_with(store: &Store, selector: &str, web_db: Option<&Path>) -> Result<String> {
    let mut h = html(store, selector)?;
    let rows = web_evidence(web_db, selector, 25);
    if !rows.is_empty() {
        let mut sec = String::from("<section><h2>Web evidence</h2><div class=\"dim\">");
        for r in rows.iter().take(25) {
            let url = escape_html(r["url"].as_str().unwrap_or(""));
            let title = escape_html(r["title"].as_str().unwrap_or(""));
            sec.push_str(&format!("<div><a href=\"{url}\" target=\"_blank\" rel=\"noreferrer\">{}</a></div>", if title.is_empty() { url.clone() } else { title }));
        }
        sec.push_str("</div></section>");
        if let Some(p) = web_db {
            if p.exists() {
                if let Ok(c) = crate::cross::cross(store, p, selector, 100) {
                    sec.push_str("<section><h2>Cross-resolution</h2><div class=\"dim\">");
                    for item in c["confirmed"].as_array().into_iter().flatten() {
                        sec.push_str(&format!(
                            "<div><b>T1</b> {}:{} · local {} · web {}</div>",
                            escape_html(item["kind"].as_str().unwrap_or("")),
                            escape_html(item["value"].as_str().unwrap_or("")),
                            item["local_records"],
                            item["web_documents"]
                        ));
                    }
                    for item in c["conflicts"].as_array().into_iter().flatten() {
                        sec.push_str(&format!(
                            "<div><b>Conflict</b> {}: {} vs {}</div>",
                            escape_html(item["kind"].as_str().unwrap_or("")),
                            escape_html(&item["local_values"].to_string()),
                            escape_html(&item["web_values"].to_string())
                        ));
                    }
                    sec.push_str("</div></section>");
                }
            }
        }
        if let Some(pos) = h.find("<section><h2>Node</h2>") {
            h.insert_str(pos, &sec);
        }
    }
    Ok(h)
}

/// Render a Markdown dossier for a selector.
pub fn dossier(store: &Store, selector: &str) -> Result<String> {
    let (kind, value) = Kind::parse(selector);
    let col = match kind.column() {
        Some(c) => c,
        None => return Ok(format!("# Sablegrit dossier\n\n`{selector}` — неизвестный селектор.\n")),
    };
    let recs = store.lookup(col, value)?;

    let sources: BTreeSet<String> = recs.iter().filter_map(|r| r.source.clone()).collect();
    let emails = collect(&recs, |r| r.email.clone());
    let phones = collect(&recs, |r| r.phone.clone());
    let users = collect(&recs, |r| r.username.clone());
    let names = collect(&recs, |r| r.name.clone());
    let hashes = collect(&recs, |r| r.password_hash.clone());

    let conf = match sources.len() {
        0 => "F6",
        1 => "C3",
        2 => "B2",
        _ => "A1",
    };

    let mut md = String::new();
    md.push_str(&format!("# Sablegrit dossier — `{value}`\n\n"));
    md.push_str(&format!("**Селектор:** `{selector}`  \n"));
    md.push_str(&format!("**Записей:** {}  \n", recs.len()));
    md.push_str(&format!("**Независимых источников:** {}  \n", sources.len()));
    md.push_str(&format!("**Достоверность (Admiralty):** {conf}\n\n"));
    let basis = crate::consent::label(store.subject_get(selector)?.as_ref());
    md.push_str(&format!("**Legal basis:** {basis}\n\n"));

    section(&mut md, "Источники", &sources.iter().cloned().collect::<Vec<_>>());
    section(&mut md, "Email", &emails);
    section(&mut md, "Телефон", &phones);
    section(&mut md, "Юзернеймы", &users);
    section(&mut md, "Имена", &names);

    if !hashes.is_empty() {
        md.push_str("## Хэши/пароли\n\n");
        for h in &hashes {
            let kind = classify(&h);
            md.push_str(&format!("- `{h}` — {kind}\n"));
        }
        md.push('\n');
    }

    md.push_str("## Сырые записи (первые 50)\n\n```\n");
    for r in recs.iter().take(50) {
        md.push_str(&format!(
            "[{}:{}] {}\n",
            r.source.clone().unwrap_or_default(),
            r.line_no,
            r.raw.chars().take(200).collect::<String>()
        ));
    }
    md.push_str("```\n");
    Ok(md)
}

fn collect<F: Fn(&Record) -> Option<String>>(recs: &[Record], f: F) -> Vec<String> {
    let mut set: BTreeSet<String> = BTreeSet::new();
    for r in recs {
        if let Some(v) = f(r) {
            set.insert(v);
        }
    }
    set.into_iter().collect()
}

fn section(md: &mut String, title: &str, items: &[String]) {
    if items.is_empty() {
        return;
    }
    md.push_str(&format!("## {title}\n\n"));
    for it in items {
        md.push_str(&format!("- {it}\n"));
    }
    md.push('\n');
}

fn classify(h: &str) -> &'static str {
    if h.starts_with("$2") {
        "bcrypt"
    } else if h.starts_with("plain:") {
        "plaintext"
    } else {
        match h.len() {
            32 => "md5",
            40 => "sha1",
            64 => "sha256",
            _ => "unknown",
        }
    }
}

/// Self-contained, offline HTML dossier with a hand-rolled canvas force graph.
/// No CDN, no remote fonts, no telemetry.
pub fn html(store: &Store, selector: &str) -> Result<String> {
    let res = crate::resolve::resolve(store, selector, 2)?;
    let data = crate::resolve::as_json(&res);
    let mut payload = serde_json::to_string(&data)?;
    payload = payload.replace("</", "<\\/");

    let title = escape_html(selector);
    let clusters = res.clusters.len();
    let records = res.records.len();

    let mut html = String::with_capacity(16 * 1024);
    html.push_str("<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\">");
    html.push_str(&format!("<title>Sablegrit — {title}</title>"));
    html.push_str(STYLE);
    html.push_str("</head><body><div id=\"scan\"></div>");
    html.push_str("<header><span class=\"logo\">SABLEGRIT</span>");
    html.push_str(&format!(
        "<span class=\"sel\">{title}</span><span class=\"meta\">{records} records · {clusters} clusters</span></header>"
    ));
    html.push_str("<main><aside>");
    html.push_str("<section><h2>Clusters</h2><div id=\"clusters\"></div></section>");
    html.push_str("<section><h2>Timeline</h2><div id=\"timeline\"></div></section>");
    html.push_str("<section><h2>Node</h2><div id=\"nodeinfo\" class=\"dim\">click a node</div></section>");
    html.push_str("</aside><div id=\"stage\"><canvas id=\"graph\"></canvas>");
    html.push_str("<div id=\"hud\"></div></div></main>");
    html.push_str(&format!("<script>const DATA={payload};</script>"));
    html.push_str(SCRIPT);
    html.push_str("</body></html>");
    Ok(html)
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// STIX 2.1 bundle: identity + indicators for every confirmed identifier +
/// notes carrying provenance and our cluster confidence. Plain JSON, so it can
/// be dropped into MISP/OpenCTI/Anomali without a converter.
pub fn stix(store: &Store, selector: &str) -> Result<serde_json::Value> {
    use serde_json::json;

    let res = crate::resolve::resolve(store, selector, 2)?;
    let now = now_iso8601();
    let mut objects: Vec<serde_json::Value> = Vec::new();

    let identity_id = format!("identity--{}", uuid_like(selector));
    objects.push(json!({
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": now,
        "modified": now,
        "name": selector,
        "identity_class": "unknown",
        "description": format!(
            "Sablegrit cluster for `{}`: {} records across {} sources",
            selector,
            res.records.len(),
            res.clusters.iter().map(|c| c.sources.len()).max().unwrap_or(0)
        ),
        "x_sablegrit_selector": selector,
    }));

    for cluster in &res.clusters {
        for id in &cluster.identifiers {
            let Some((kind, value)) = id.split_once(':') else {
                continue;
            };
            let pattern = match kind {
                "email" => format!("[email-addr:value = '{}']", css(value)),
                "phone" => format!("[phone-number:value = '{}']", css(value)),
                "username" => format!("[user-account:account_login = '{}']", css(value)),
                "hash" => format!("[x-sablegrit-password-hash:value = '{}']", css(value)),
                _ => continue,
            };
            let label = match kind {
                "email" => "sablegrit: email",
                "phone" => "sablegrit: phone",
                "username" => "sablegrit: username",
                _ => "sablegrit: password hash",
            };
            objects.push(json!({
                "type": "indicator",
                "spec_version": "2.1",
                "id": format!("indicator--{}", uuid_like(&format!("{selector}|{id}"))),
                "created": now,
                "modified": now,
                "name": format!("{label} {value}"),
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": now,
                "confidence": (cluster.score * 100.0).round() as i64,
                "indicator_types": ["attribution"],
                "x_sablegrit_cluster": cluster.key,
                "x_sablegrit_sources": cluster.sources,
                "x_sablegrit_admiralty": cluster.confidence,
                "created_by_ref": identity_id,
            }));
        }

        objects.push(json!({
            "type": "note",
            "spec_version": "2.1",
            "id": format!("note--{}", uuid_like(&format!("{selector}|{}|note", cluster.key))),
            "created": now,
            "modified": now,
            "content": format!(
                "cluster `{}`: {} records, {} sources [{}], score {}, identifiers: {}",
                cluster.key,
                cluster.records,
                cluster.sources.len(),
                cluster.confidence,
                cluster.score,
                cluster.identifiers.join(", ")
            ),
            "object_refs": [identity_id],
            "x_sablegrit_cluster": cluster.key,
            "x_sablegrit_score": cluster.score,
            "x_sablegrit_admiralty": cluster.confidence,
            "x_sablegrit_sources": cluster.sources,
        }));
    }

    Ok(json!({
        "type": "bundle",
        "id": format!("bundle--{}", uuid_like(&format!("{selector}|bundle"))),
        "objects": objects,
        "x_sablegrit": {
            "generated": now,
            "selector": selector,
            "records": res.records.len(),
            "clusters": res.clusters.len(),
            "tool": "sablegrit",
            "note": "local derivation; verify each indicator before sharing",
        },
    }))
}

fn css(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

pub fn uuid_like(seed: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(seed.as_bytes());
    let hex = hex::encode(h.finalize());
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

pub fn now_iso8601() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Howard Hinnant's days-to-civil conversion (proleptic Gregorian).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

const STYLE: &str = r#"<style>
:root{--bg:#070a07;--ph:#33ff66;--dim:#1d5c33;--amber:#ffb000;--red:#ff3b3b;--panel:#0a110b;}
*{box-sizing:border-box}html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--ph);font-family:"JetBrains Mono",ui-monospace,Consolas,monospace;font-size:13px;letter-spacing:.02em;overflow:hidden}
#scan{position:fixed;inset:0;pointer-events:none;z-index:9;background:repeating-linear-gradient(0deg,rgba(51,255,102,.035) 0 1px,transparent 1px 3px);mix-blend-mode:screen}
header{display:flex;gap:18px;align-items:center;padding:10px 16px;border-bottom:1px solid var(--dim);background:linear-gradient(180deg,#0b140d,#070a07)}
.logo{font-weight:700;letter-spacing:.35em;text-shadow:0 0 8px rgba(51,255,102,.55)}
.sel{color:#d6ffe2}.meta{margin-left:auto;color:var(--dim)}
main{display:grid;grid-template-columns:360px 1fr;height:calc(100% - 41px)}
aside{border-right:1px solid var(--dim);overflow:auto;background:var(--panel);padding:12px}
section{margin-bottom:18px}h2{font-size:11px;letter-spacing:.25em;color:var(--dim);margin:0 0 8px;text-transform:uppercase;border-bottom:1px dashed #143d22;padding-bottom:4px}
.card{border:1px solid #143d22;padding:8px;margin-bottom:7px;background:#08120a}
.card b{color:#d6ffe2;font-weight:600}
.row{display:flex;justify-content:space-between;gap:8px;font-size:12px;color:#9dfcba}
.dim{color:var(--dim)}
.badge{font-size:10px;border:1px solid currentColor;padding:0 5px;border-radius:2px}
.a1{color:var(--ph)}.b2{color:var(--amber)}.c3{color:#8aa39a}.f6{color:var(--red)}
#stage{position:relative}#graph{width:100%;height:100%;display:block;cursor:crosshair}
#hud{position:absolute;right:12px;bottom:10px;color:var(--dim);font-size:11px}
ul{margin:0;padding-left:16px}li{line-height:1.6;color:#9dfcba}
</style>"#;

const SCRIPT: &str = r#"<script>
(function(){
const canvas=document.getElementById('graph'),ctx=canvas.getContext('2d');
const stage=document.getElementById('stage');
let W=0,H=0,dpr=window.devicePixelRatio||1;
function resize(){const r=stage.getBoundingClientRect();W=r.width;H=r.height;canvas.width=W*dpr;canvas.height=H*dpr;ctx.setTransform(dpr,0,0,dpr,0,0);}
window.addEventListener('resize',resize);resize();
const color={selector:'#ffffff',record:'#33ff66',email:'#63f0ff',phone:'#ffe066',username:'#b388ff',hash:'#ff7bd5',name:'#9dfcba',source:'#2f8f52'};
const nodes=DATA.graph.nodes.map((n,i)=>{const a=i/(DATA.graph.nodes.length||1)*Math.PI*2;const rad=Math.min(W,H)*.22;return {...n,r:n.kind==='selector'?10:(n.kind==='record'?5:7),x:W/2+Math.cos(a)*rad,y:H/2+Math.sin(a)*rad,vx:0,vy:0};});
const index=new Map(nodes.map(n=>[n.id,n]));
const links=DATA.graph.edges.filter(e=>index.has(e.from)&&index.has(e.to));
let drag=null,hover=null,mouse={x:0,y:0};
canvas.addEventListener('mousemove',e=>{const r=canvas.getBoundingClientRect();mouse.x=e.clientX-r.left;mouse.y=e.clientY-r.top;if(drag){drag.x=mouse.x;drag.y=mouse.y;drag.vx=drag.vy=0;}hover=pick();});
canvas.addEventListener('mousedown',()=>{drag=pick();});
window.addEventListener('mouseup',()=>{drag=null;});
canvas.addEventListener('click',()=>{const n=pick();if(n)showNode(n);});
function pick(){let best=null,bd=18*18;for(const n of nodes){const d=(n.x-mouse.x)**2+(n.y-mouse.y)**2;if(d<bd){bd=d;best=n;}}return best;}
function showNode(n){const box=document.getElementById('nodeinfo');box.classList.remove('dim');box.innerHTML='<div class="card"><b>'+esc(n.label)+'</b><div class="dim">'+esc(n.kind)+' · '+esc(n.id)+'</div></div>';}
function esc(s){return String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
function tick(){
  const cx=W/2,cy=H/2;
  for(let i=0;i<nodes.length;i++){
    const a=nodes[i];
    for(let j=i+1;j<nodes.length;j++){
      const b=nodes[j];let dx=b.x-a.x,dy=b.y-a.y;let d2=dx*dx+dy*dy;if(d2<1)d2=1;if(d2>40000)continue;
      const f=(a.r*b.r*120)/d2;const d=Math.sqrt(d2);dx/=d;dy/=d;
      a.vx-=dx*f;a.vy-=dy*f;b.vx+=dx*f;b.vy+=dy*f;
    }
    a.vx+=(cx-a.x)*0.0026;a.vy+=(cy-a.y)*0.0026;
    a.vx*=0.82;a.vy*=0.82;
    a.x+=a.vx;a.y+=a.vy;
    const m=a.r+6;a.x=Math.max(m,Math.min(W-m,a.x));a.y=Math.max(m,Math.min(H-m,a.y));
  }
  for(const l of links){const a=index.get(l.from),b=index.get(l.to);let dx=b.x-a.x,dy=b.y-a.y;let d=Math.sqrt(dx*dx+dy*dy)||1;const f=(d-(a.r+b.r)*7)*0.0016;dx/=d;dy/=d;a.vx+=dx*f*20;a.vy+=dy*f*20;b.vx-=dx*f*20;b.vy-=dy*f*20;}
}
function draw(){
  ctx.clearRect(0,0,W,H);
  for(const l of links){const a=index.get(l.from),b=index.get(l.to);ctx.strokeStyle='rgba(51,255,102,.18)';ctx.lineWidth=1;ctx.beginPath();ctx.moveTo(a.x,a.y);ctx.lineTo(b.x,b.y);ctx.stroke();}
  for(const n of nodes){const c=color[n.kind]||'#33ff66';ctx.beginPath();ctx.arc(n.x,n.y,n.r,0,7);ctx.fillStyle=n===hover?'#ffffff':c;ctx.globalAlpha=n.kind==='record'?0.85:1;ctx.fill();ctx.globalAlpha=1;ctx.shadowBlur=n===hover?18:8;ctx.shadowColor=c;ctx.strokeStyle=c;ctx.stroke();ctx.shadowBlur=0;}
  document.getElementById('hud').textContent=nodes.length+' nodes · '+links.length+' edges';
}
function loop(){tick();draw();requestAnimationFrame(loop);}
loop();
const cl=document.getElementById('clusters');
for(const c of DATA.clusters){
  const d=document.createElement('div');d.className='card';
  const conf=(c.confidence||'').toLowerCase();
  d.innerHTML='<div class="row"><b>'+esc(c.key||'cluster')+'</b><span class="badge '+conf+'">'+esc(c.confidence)+'</span></div>'+
    '<div class="row"><span class="dim">'+c.records+' records · '+c.sources.length+' sources</span><span>'+Math.round(c.score*100)+'%</span></div>'+
    '<div class="dim">'+esc((c.identifiers||[]).slice(0,6).join(' · '))+'</div>';
  cl.appendChild(d);
}
const tl=document.getElementById('timeline');
const ul=document.createElement('ul');
for(const t of DATA.timeline.slice(0,60)){
  const li=document.createElement('li');
  li.innerHTML='<span class="dim">'+esc(t.source)+':'+t.line+'</span> '+esc(t.summary);
  ul.appendChild(li);
}
tl.appendChild(ul);
})();
</script>"#;

