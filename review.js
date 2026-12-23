"use strict";

const $ = id => document.getElementById(id);
const data = JSON.parse($("events").textContent);
const events = data.events;
const ruleNames = {
  "920273": "Строгая проверка символов",
  "920300": "Отсутствует Accept",
  "941100": "Признаки XSS",
  "932260": "Признаки команды ОС",
  "942100": "Признаки SQL-инъекции",
  "930100": "Выход за пределы каталога",
  "942110": "Признаки SQL-инъекции",
};
const app403 = e => e.action === "pass" && e.upstream === 403;
const blocked = rows => rows.filter(e => e.action === "block").length;
const missing = events.filter(e => !e.status).length;
const date = new Intl.DateTimeFormat("ru", {timeZone:"UTC", day:"numeric", month:"long", year:"numeric"});
const time = iso => iso.slice(11, 19);
let selected = null;
let interval = null;
let current = [];


function node(tag, value = "", style = "") {
  const el = document.createElement(tag);
  el.textContent = value;
  el.className = style;
  return el;
}

function overview() {
  const first = events[0].time, last = events.at(-1).time;
  const start = date.format(new Date(first)), end = date.format(new Date(last));
  $("period").textContent = (start === end ? start : start + " — " + end) +
    "   ·   " + time(first) + " – " + time(last) + " UTC";
  $("requests").textContent = events.length;
  $("blocks").textContent = blocked(events);
  $("upstream").textContent = data.hasNginx ? events.filter(app403).length : "—";
  $("missing").textContent = data.hasNginx ? missing : "—";
  $("quality").textContent = "Повторов в журналах: " + data.repeats + "  ·  " +
    (data.hasNginx ? "Строк nginx без события WAF: " + data.onlyNginx : "Журнал nginx не загружен") +
    "  ·  Время указано в UTC";
}

function chart() {
  const start = Date.parse(events[0].time);
  const end = Date.parse(events.at(-1).time);
  const minutes = [1, 5, 10, 15, 30, 60, 120, 240, 720, 1440].find(m => end-start < m*60000*24)
    || Math.ceil((end-start)/86400000/24)*1440;
  const span = minutes * 60000;
  const base = Math.floor(start/span)*span;
  const bins = Array.from({length:Math.floor((end-base)/span)+1}, () => []);
  for (const e of events) {
    e.bin = Math.floor((Date.parse(e.time)-base)/span);
    bins[e.bin].push(e);
  }
  $("step").textContent = "Интервал " + (minutes < 60 ? minutes+" мин" : minutes/60+" ч");
  const peak = Math.max(...bins.map(rows => rows.length));
  bins.forEach((rows, i) => {
    const button = node("button", "", "bin");
    const timestamp = new Date(base+i*span).toISOString();
    const label = timestamp.slice(5,10) + " " + timestamp.slice(11,16);
    const count = blocked(rows);
    button.title = label + " UTC · Блокировок " + count + " из " + rows.length;
    button.setAttribute("aria-label",button.title);
    button.setAttribute("aria-pressed","false");
    button.append(node("b",rows.length || ""));
    for (const [type,value] of [["passed",rows.length-count],["denied",count]]) {
      if (!value) continue;
      const bar = node("i","",type);
      bar.style.height = (75*value/peak) + "%";
      button.append(bar);
    }
    const tick = Math.ceil(bins.length/6);
    if (i%tick===0) button.append(node("span", minutes >= 720 ? label.slice(0,5) : label.slice(6)));
    button.onclick = () => {
      interval = interval === i ? null : i;
      refresh();
    };
    $("chart").append(button);
  });
}

// One transaction contributes to exactly one group, even when several rules match.
const groups = new Map();
for (const e of events) {
  const key = JSON.stringify([e.method,e.path,e.matches]);
  if (!groups.has(key)) groups.set(key,{key,route:e.method+" "+e.path,matches:e.matches,rows:[]});
  groups.get(key).rows.push(e);
}

function filtered() {
  const term = $("query").value.trim().toLowerCase();
  const mode = $("action").value;
  const list = [];
  for (const group of groups.values()) {
    const state = decisions[group.key]?.state || "new";
    if ($("review").value && $("review").value !== state) continue;

    const matchGroup = (group.route+" "+group.matches.flat().join(" ")).toLowerCase().includes(term);
    const rows = group.rows.filter(e => {
      if (!matchGroup && !e.id.toLowerCase().includes(term)) return false;
      if (interval !== null && interval !== e.bin) return false;
      if (mode === "app") return app403(e);
      if (mode === "none") return !e.status;
      return !mode || mode === e.action;
    });
    if (rows.length) list.push({...group, rows, blocks:blocked(rows), state});
  }
  return list.sort((a,b) => b.rows.length-a.rows.length);
}

function showRequest() {
  const row = current.find(g => g.key === selected).rows[Number($("request").value)];
  let message = row.action === "block" ? "WAF заблокировал" : "WAF пропустил";
  if (app403(row)) message += " · приложение вернуло 403";
  const detail = row.status ? "nginx " + row.status + "  ·  upstream " + (row.upstream || "—") :
    (data.hasNginx ? "Нет совпадения в nginx" : "Нет журнала nginx");
  $("detail").replaceChildren(node("strong",message),node("span",row.time.slice(0,10)+" "+time(row.time)+" UTC  ·  "+detail));
}

function showGroup(group) {
  $("panel").hidden = !group;
  if (!group) return;
  $("route").textContent = group.route;
  $("number").textContent = "В группе: "+groups.get(group.key).rows.length;
  $("matches").replaceChildren();
  for (const [id,field] of group.matches) {
    const line = node("div","","rule");
    const info = node("div",ruleNames[id] || "Правило "+id);
    info.append(node("small",field));
    line.append(node("code",id),info);
    $("matches").append(line);
  }
  $("request").replaceChildren();
  for (let i=group.rows.length-1;i>=0;i--) {
    const e=group.rows[i];
    $("request").add(new Option(time(e.time)+"   ·   "+e.id,i));
  }
  showRequest();
  loadReview(group);

}

function groupRow(group) {
  const button = node("button","","row");
  button.setAttribute("aria-pressed",group.key===selected);
  const left=node("div");
  const badge=node("small",states[group.state],group.state==="new"?"":"done");
  left.append(node("strong",group.route),badge);
  const rules=node("div");
  rules.append(node("code",[...new Set(group.matches.map(hit=>hit[0]))].join(", ")));
  rules.append(node("small",group.matches[0][1].replace("REQUEST_HEADERS:", "HTTP:")));
  const ratio=node("div",group.blocks+" / "+group.rows.length,"ratio");
  const track=node("div","","track");
  const bar=node("i");
  bar.style.width=100*group.blocks/group.rows.length+"%";
  track.append(bar);
  ratio.append(track);
  button.append(left,rules,ratio);
  button.onclick=()=>{
    selected=group.key;
    for (const row of $("groups").children) row.setAttribute("aria-pressed",row===button);
    showGroup(group);
    if (matchMedia("(max-width:890px)").matches) $("panel").scrollIntoView();
  };
  return button;
}

function refresh() {
  current=filtered();
  const active=current.find(g=>g.key===selected) || current[0];
  selected=active?.key;
  $("count").textContent="Групп: "+current.length+" · Запросов: "+current.reduce((n,g)=>n+g.rows.length,0);
  $("groups").replaceChildren(...current.map(groupRow));
  if (!active) $("groups").append(node("div","Совпадений нет. Измени фильтры или сбрось их.","empty"));
  for (const [i,bar] of Array.from($("chart").children).entries()) {
    bar.setAttribute("aria-pressed",interval===i);
  }
  $("window").hidden=interval===null;
  if (interval!==null) $("window").textContent=$("chart").children[interval].title;
  showGroup(active);
}

$("request").onchange=showRequest;
$("query").oninput=refresh;
$("action").onchange=refresh;

$("reset").onclick=()=>{
  $("query").value=$("action").value=$("review").value="";
  interval=null;
  selected=null;
  refresh();
};

const states = {
  new: "К разбору",
  check: "В работе",
  falseAlarm: "Ложное срабатывание",
  confirmed: "Угроза подтверждена",
  closed: "Проверено",
};
const storageKey = "waf-triage:" + $("events").dataset.key;
let decisions = {};
let persistent = true;
try {
  const saved = JSON.parse(localStorage.getItem(storageKey) || "{}");
  for (const [key, value] of Object.entries(saved)) {
    if (groups.has(key) && Object.hasOwn(states, value.state) && typeof value.note === "string") {
      decisions[key] = value;
    }
  }
} catch {
  persistent = false;
}

$("review").add(new Option("Все статусы",""));
for (const [id,label] of Object.entries(states)) {
  $("review").add(new Option(label,id));
  $("verdict").add(new Option(label,id));
}

function loadReview(group) {
  $("verdict").value = group.state;
  $("note").value = decisions[group.key]?.note || "";
  $("saved").textContent = persistent ? "Хранится в этом браузере" : "Только до закрытия страницы";
}

function saveReview() {
  const state = $("verdict").value;
  const note = $("note").value.trim();
  if (state === "new" && !note) delete decisions[selected];
  else decisions[selected] = {state, note};
  try {
    localStorage.setItem(storageKey,JSON.stringify(decisions));
  } catch {
    persistent = false;
  }
  const old = selected;
  refresh();
  if (selected === old) $("saved").textContent = persistent ? "Сохранено в браузере" : "Сохранено только до закрытия";
}

// Export the whole shift even if a time window or search filter is active.
function exportShift() {
  const lines = [
    "Разбор событий WAF",events[0].time+" — "+events.at(-1).time,
    "Запросов с совпадениями: "+events.length,
    "Заблокировано WAF: "+blocked(events),
    "403 от приложения: "+(data.hasNginx ? events.filter(app403).length : "нет данных"),
    "Без пары в nginx: "+(data.hasNginx ? missing : "нет данных"),
    "Все группы: "+groups.size,
  ];
  for (const group of groups.values()) {
    const {state,note}=decisions[group.key] || {state:"new"};
    lines.push("",group.route+" — "+states[state],
      "Правила: "+group.matches.map(([id,field])=>id+" ("+field+")").join(", "),
      "Блокировки WAF: "+blocked(group.rows)+" из "+group.rows.length,
      "Последний запрос: "+group.rows.at(-1).id+" · "+group.rows.at(-1).time);
    if (note) lines.push("Заметка: "+note);
  }
  const blob=new Blob(["\ufeff"+lines.join("\n")+"\n"],{type:"text/plain;charset=utf-8"});
  const link=node("a");
  link.download="waf-"+events[0].time.slice(0,10)+".txt";
  link.href=URL.createObjectURL(blob);
  link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),1000);
}
$("review").onchange=refresh;
$("save").onclick=saveReview;
$("export").onclick=exportShift;
overview();
chart();
refresh();
