"use strict";
/* Jarvis HUD - talks to Jarvis's private local server.
   Security: everything that came from the network (hostnames, domains, alert text) is
   inserted with textContent / SVG text nodes - never innerHTML - so it can't run as code. */

(function () {
  // Demo mode ONLY when explicitly asked (#demo) or when the file is opened directly - never by
  // accident, because a security console must not show made-up alerts as if they were real.
  const DEMO = location.hash === "#demo" || location.protocol === "file:";
  let TOKEN = "";
  if (!DEMO) {
    const fromUrl = location.hash.slice(1);
    try {
      if (fromUrl) sessionStorage.setItem("jarvis-token", fromUrl);   // survives a reload, dies with the window
      TOKEN = fromUrl || sessionStorage.getItem("jarvis-token") || "";
    } catch (e) { TOKEN = fromUrl; }
  }
  const $ = (id) => document.getElementById(id);
  const SVGNS = "http://www.w3.org/2000/svg";
  const SEV_WORD = { low: "Low", medium: "Medium", high: "High" };

  function h(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }
  function s(tag, attrs, text) {
    const e = document.createElementNS(SVGNS, tag);
    for (const k in attrs || {}) e.setAttribute(k, attrs[k]);
    if (text !== undefined) e.textContent = String(text);
    return e;
  }
  const hhmmss = (t) => new Date(t * 1000).toLocaleTimeString([], { hour12: false });
  const fmtTime = (iso) => {
    const d = new Date(iso);
    if (isNaN(d)) return "";
    const today = new Date().toDateString() === d.toDateString();
    return today ? d.toLocaleTimeString([], { hour12: false }) : d.toLocaleString([], { hour12: false });
  };

  /* ------------------------------------------------------------------ transport */
  let seq = 0;
  let state = null;
  const api = DEMO ? demoApi() : {
    poll: () => fetch(`/api/poll?since=${seq}`, { headers: { "X-Jarvis-Token": TOKEN }, cache: "no-store" })
      .then((r) => { if (!r.ok) throw new Error(r.status); return r.json(); }),
    act: (action, args) => fetch("/api/action", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Jarvis-Token": TOKEN },
      body: JSON.stringify({ action, args: args || {} }),
    }).then((r) => r.json()),
  };
  if (!DEMO) history.replaceState(null, "", location.pathname);   // keep the token out of view

  let offline = 0;
  async function tick() {
    try {
      const data = await api.poll();
      offline = 0;
      for (const ev of data.events) handleEvent(ev);
      if (data.events.length) seq = data.events[data.events.length - 1].seq;
      state = data.state;
      render();
    } catch (e) {
      offline += 1;
      if (offline > 3 || !TOKEN) $("headline").textContent = "Lost contact with Jarvis. Close this window and start Jarvis.bat again.";
    }
    setTimeout(tick, 700);
  }

  /* ------------------------------------------------------------------ events */
  const seenAlerts = new Set();
  let firstPoll = true;
  function handleEvent(ev) {
    if (ev.type === "log") addConsole(ev.time, ev.who, ev.text);
    else if (ev.type === "partial") $("console-note").textContent = ev.text ? `Hearing: ${ev.text}` : "";
  }
  function addConsole(t, who, text) {
    const list = $("console");
    const li = h("li", who);
    const names = { jarvis: "Jarvis", you: "You", alert: "Alert", system: "System" };
    li.append(h("span", "c-time", hhmmss(t)), h("span", "c-who", names[who] || who), h("span", "c-text", text));
    list.append(li);
    while (list.children.length > 300) list.firstChild.remove();
    list.scrollTop = list.scrollHeight;
  }

  /* ------------------------------------------------------------------ render */
  function render() {
    if (!state) return;
    renderTop();
    renderThreat();
    renderFeed();
    renderRadar();
    renderDevices();
    renderControls();
    renderMitre();
    pushTraffic();
    firstPoll = false;
  }

  function renderTop() {
    const t = state.threat, net = state.network.me || {}, g = state.guardian;
    const where = net.cidr || "your network";
    const an = state.analysis;
    const freshCapture = an && state.time - an.at < 900;
    let line, level = t.level;
    if (t.level === "red") line = `Under attack on ${where}`;
    else if (t.level === "amber") line = `Suspicious activity on ${where}`;
    else if (freshCapture && an.status !== "GREEN") {
      line = `Capture ${an.file}: ${an.alerts} alert${an.alerts === 1 ? "" : "s"}, status ${an.status.toLowerCase()}` +
        (g.running ? " · live network quiet" : "");
      level = an.status === "RED" ? "red" : "amber";
    }
    else if (g.running) line = `All quiet on ${where}`;
    else line = "Guardian is off. Start it to watch the network live.";
    const hl = $("headline");
    hl.textContent = line;
    hl.className = "headline " + (level === "green" ? "" : level);

    const chips = $("chips");
    chips.replaceChildren(
      chip("Guardian", g.starting ? "starting…" : g.running ? "active" : "off", g.running ? "green" : g.starting ? "accent" : ""),
      chip("Brain", state.brain.label, state.brain.level),
      chip("Ears", state.ears.label, state.ears.level),
      chip("SIEM", state.siem ? state.siem.short : "off", state.siem ? state.siem.level : ""),
      chip("Voice", state.voice.enabled ? (state.voice.speaking ? "speaking" : "on") : "off",
        state.voice.speaking ? "accent" : state.voice.enabled ? "green" : ""));
  }
  function chip(name, value, level) {
    const c = h("span", "chip " + (level || ""));
    c.append(h("b", null, name), h("span", null, value));
    return c;
  }

  function renderThreat() {
    const t = state.threat;
    const word = { green: "Calm", amber: "Elevated", red: "Under attack" }[t.level];
    const w = $("threat-word");
    w.textContent = word;
    w.className = "threat-word " + (t.level === "green" ? "" : t.level);
    const meter = $("threat-meter");
    if (meter.children.length !== 20) meter.replaceChildren(...Array.from({ length: 20 }, () => h("i")));
    const lit = Math.max(1, Math.round(t.score / 5));
    [...meter.children].forEach((cell, i) => {
      cell.className = i < lit ? "on " + (t.level === "green" ? "" : t.level) : "";
    });
    const counts = { high: 0, medium: 0, low: 0 };
    let fromCaptures = 0;
    for (const a of state.alerts) {
      if (a.source_file === "live") counts[a.severity] = (counts[a.severity] || 0) + 1;
      else fromCaptures += 1;
    }
    const stats = $("threat-stats");
    stats.replaceChildren(stat(counts.high, "high"), stat(counts.medium, "medium"), stat(counts.low, "low"),
      stat(state.network.online, "devices online"));
    if (fromCaptures) stats.append(stat(fromCaptures, "from captures"));
  }
  function stat(n, label) {
    const e = h("span");
    e.append(h("b", null, n), document.createTextNode(label));
    return e;
  }

  let feedKey = "";
  const openAlerts = new Set();
  function renderFeed() {
    const alerts = state.alerts;
    $("feed-note").textContent = alerts.length ? `${alerts.length} total` : "none";
    const key = alerts.map((a) => a.alert_id).join(",");
    if (key === feedKey) return;
    feedKey = key;
    const feed = $("feed");
    if (!alerts.length) {
      feed.replaceChildren(h("li", "empty", "No alerts. Start Guardian, or analyze a capture from the library."));
      feed.firstChild.style.border = "0";
      feed.firstChild.style.background = "none";
      return;
    }
    feed.replaceChildren(...alerts.map((a) => {
      const li = h("li", a.severity);
      if (!firstPoll && !seenAlerts.has(a.alert_id)) li.classList.add("fresh");
      seenAlerts.add(a.alert_id);
      if (openAlerts.has(a.alert_id)) li.classList.add("open");
      const top = h("div", "a-top");
      top.append(h("span", "a-rule", `${a.rule} · ${a.mitre_technique}`),
        h("span", "a-sev", SEV_WORD[a.severity] + (a.escalated ? " ↑" : "")));
      const route = a.dest_ip && a.dest_ip !== "-" ? `${a.src_ip} → ${a.dest_ip}` : a.src_ip;
      const where = a.source_file === "live" ? "live" : a.source_file;
      li.append(top, h("div", "a-meta", `${route}   ${fmtTime(a.time)}   ${where}`),
        h("p", "a-desc", a.description), h("p", "a-next", "Next step: " + a.recommendation));
      li.title = "Click for the recommended next step";
      li.addEventListener("click", () => {
        li.classList.toggle("open");
        openAlerts[li.classList.contains("open") ? "add" : "delete"](a.alert_id);
      });
      return li;
    }));
  }

  /* --- radar: this laptop in the centre, router on the inner ring, devices around --- */
  let radarKey = "";
  function renderRadar() {
    const svg = $("radar");
    svg.classList.toggle("live", state.guardian.running);
    const net = state.network;
    const key = JSON.stringify([net.devices.map((d) => [d.ip, d.online, d.threat, d.role, d.name]), net.me]);
    if (key === radarKey) return;
    radarKey = key;
    const C = 280, R1 = 92, R2 = 182, R3 = 252;
    const kids = [];
    const defs = s("defs");
    const grad = s("linearGradient", { id: "sweep-grad", x1: "0", y1: "0", x2: "1", y2: "0" });
    grad.append(s("stop", { offset: "0", "stop-color": "#4fe3c1", "stop-opacity": "0" }),
      s("stop", { offset: "1", "stop-color": "#4fe3c1", "stop-opacity": "0.32" }));
    defs.append(grad);
    kids.push(defs);
    for (const r of [R1, R2, R3]) kids.push(s("circle", { class: "ring", cx: C, cy: C, r }));
    for (let a = 0; a < 360; a += 45) {
      const rad = (a * Math.PI) / 180;
      kids.push(s("line", { class: "spoke", x1: C, y1: C, x2: C + R3 * Math.cos(rad), y2: C + R3 * Math.sin(rad) }));
    }
    // sweep wedge (rotated by CSS only while Guardian runs)
    const wedge = (deg) => [C + R3 * Math.cos((deg * Math.PI) / 180), C + R3 * Math.sin((deg * Math.PI) / 180)];
    const [x1, y1] = wedge(-38), [x2, y2] = wedge(0);
    kids.push(s("path", { class: "sweep", d: `M${C},${C} L${x1},${y1} A${R3},${R3} 0 0 1 ${x2},${y2} Z` }));
    kids.push(s("text", { class: "ring-label", x: C, y: C + R3 + 22, "text-anchor": "middle" }, "outer ring: unknown sources"));

    const me = net.devices.find((d) => d.role === "me");
    const router = net.devices.find((d) => d.role === "router");
    const others = net.devices.filter((d) => d.role === "device");
    const outside = net.devices.filter((d) => d.role === "external" || (d.role === "device" && !d.mac));
    const ring = others.filter((d) => d.mac);
    const pos = new Map();
    pos.set(me || { ip: net.me && net.me.ip }, [C, C]);
    if (router) pos.set(router, [C, C - R1]);
    ring.forEach((d, i) => {
      const ang = (-90 + 30 + (i * 300) / Math.max(ring.length, 1)) * Math.PI / 180;
      pos.set(d, [C + R2 * Math.cos(ang), C + R2 * Math.sin(ang)]);
    });
    outside.forEach((d, i) => {
      const ang = (200 + i * 28) * Math.PI / 180;
      pos.set(d, [C + R3 * Math.cos(ang), C + R3 * Math.sin(ang)]);
    });
    // links: me - router - devices; attackers get a red dashed line to this laptop
    if (router) kids.push(s("line", { class: "link", x1: C, y1: C, x2: C, y2: C - R1 }));
    for (const d of ring) {
      const [x, y] = pos.get(d);
      if (router) kids.push(s("line", { class: "link" + (d.threat ? " hot" : ""), x1: C, y1: C - R1, x2: x, y2: y }));
    }
    for (const d of outside) {
      const [x, y] = pos.get(d);
      kids.push(s("line", { class: "link hot", x1: C, y1: C, x2: x, y2: y }));
    }
    for (const [d, [x, y]] of pos) {
      const role = d.role || "me";
      const cls = ["blip", d.online ? "online" : "", role === "me" ? "me" : "", role === "router" ? "router" : "",
        d.threat || ""].join(" ");
      const r = role === "me" ? 17 : role === "router" ? 14 : 11;
      if (d.threat === "attacker") kids.push(s("circle", { class: "pulse", cx: x, cy: y, r }));
      const g = s("g");
      g.append(s("circle", { class: cls, cx: x, cy: y, r }));
      const label = role === "me" ? "This laptop" : role === "router" ? "Router" : shortName(d.name);
      const below = y > C - 20 || role === "me";
      const ty = below ? y + r + 21 : y - r - 24;
      const tx = Math.min(Math.max(x, 90), 470);         // keep labels inside the scope
      g.append(s("text", { class: "name" + (d.threat ? " threat" : ""), x: tx, y: ty, "text-anchor": "middle" }, label));
      g.append(s("text", { class: "ip", x: tx, y: ty + 18, "text-anchor": "middle" }, d.ip || ""));
      const title = s("title", {}, [d.name, d.ip, d.mac, d.vendor].filter(Boolean).join("  ·  "));
      g.append(title);
      kids.push(g);
    }
    svg.replaceChildren(...kids);
    $("net-note").textContent = net.known ? `${net.online} online · ${net.known} known` : "no scan yet";
    renderProfile(net.profile);
  }
  function renderProfile(p) {
    const box = $("net-profile");
    box.hidden = !p;
    if (!p) return;
    $("np-name").textContent = p.name;
    $("np-name").title = p.router_mac ? `router ${p.router_mac}` : "";
    const badge = $("np-badge");
    const learning = p.learning_seconds > 0;
    badge.textContent = learning ? `learning · ${Math.ceil(p.learning_seconds / 60)} min left`
      : p.trusted ? "trusted" : "not trusted";
    badge.className = "np-badge " + (learning ? "learning" : p.trusted ? "trusted" : "untrusted");
    $("btn-trust").hidden = p.trusted;
  }
  function shortName(name) {
    if (!name) return "unknown";
    if (name.startsWith("phone or tablet")) return "Phone/tablet";
    return name.length > 18 ? name.slice(0, 17) + "…" : name;
  }

  let devKey = "";
  function renderDevices() {
    const devs = state.network.devices;
    const key = JSON.stringify(devs.map((d) => [d.ip, d.online, d.threat, d.name]));
    if (key === devKey) return;
    devKey = key;
    $("devices").replaceChildren(...devs.map((d) => {
      const li = h("li");
      const tag = d.threat ? (d.threat === "attacker" ? "attacking" : "suspicious")
        : d.role === "me" ? "this laptop" : d.role === "router" ? "router" : d.private_mac ? "private MAC" : (d.vendor ? "" : "");
      li.append(h("span", "ip", d.ip || "-"), h("span", d.online ? "" : "off", d.name + (d.online ? "" : " (offline)")),
        h("span", "tag" + (d.threat ? " threat" : ""), tag));
      return li;
    }));
  }

  function renderControls() {
    const g = state.guardian, busy = state.busy;
    const btn = $("btn-guardian");
    btn.setAttribute("aria-pressed", g.running ? "true" : "false");
    btn.disabled = !!g.starting;
    $("g-title").textContent = g.starting ? "Starting Guardian…" : g.running ? "Guardian active" : "Start Guardian";
    $("g-sub").textContent = g.running ? `${fmtDuration(g.running_seconds)} · ${g.packets.toLocaleString()} packets inspected`
      : "watch live traffic";
    $("btn-scan").disabled = busy.scanning;
    $("btn-scan").textContent = busy.scanning ? "Scanning…" : "Scan my network";
    $("btn-analyze").disabled = busy.analyzing || !state.captures.length;
    $("btn-analyze").textContent = busy.analyzing ? "Analyzing…" : "Analyze";
    $("btn-report").disabled = !(state.analysis && state.analysis.report);
    fillSelect($("captures"), state.captures.map((c) => [c.name, `${c.name}  (${fmtSize(c.size)})`]), "No captures yet");
    fillSelect($("model"), state.brain.models.map((m) => [m.id, `${m.id} - ${m.label}`]), "", state.brain.model);
    $("tg-voice").checked = state.voice.enabled;
    $("tg-wake").checked = !!state.ears.wake;
    $("tg-wake").disabled = !state.ears.ready;
    const siem = state.siem || { state: "off", label: "off", level: "", detail: "" };
    const ss = $("siem-status");
    ss.textContent = siem.state === "off" ? "off - set JARVIS_HEC_TOKEN" : siem.label;
    ss.className = "siem-status " + (siem.level || "");
    ss.title = siem.state === "connected" ? `index=${siem.index} · ${siem.url}` : siem.detail || "";
    const talk = $("btn-talk");
    talk.classList.toggle("on", !!state.ears.listening);
    talk.textContent = state.ears.listening ? "Listening…" : "Talk";
    $("console-note").textContent ||= busy.thinking ? "Thinking…" : "";
  }
  function fillSelect(sel, options, emptyText, selected) {
    const key = JSON.stringify(options) + selected;
    if (sel.dataset.key === key) return;
    const keep = selected || sel.value;
    sel.dataset.key = key;
    if (!options.length) {
      sel.replaceChildren(h("option", null, emptyText));
      sel.disabled = true;
      return;
    }
    sel.disabled = false;
    sel.replaceChildren(...options.map(([v, label]) => { const o = h("option", null, label); o.value = v; return o; }));
    if (keep && options.some(([v]) => v === keep)) sel.value = keep;
  }
  const fmtSize = (b) => b > 1048576 ? (b / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(b / 1024)) + " KB";
  const fmtDuration = (sec) => sec < 60 ? `${sec} s` : sec < 3600 ? `${Math.floor(sec / 60)} min` : `${(sec / 3600).toFixed(1)} h`;

  function renderMitre() {
    $("mitre").replaceChildren(...state.mitre.map((t) => {
      const li = h("li", t.count ? "fired" : "");
      li.title = `${t.tactic} - rule: ${t.rule}`;
      const name = h("span", "t-name", t.name);
      li.append(h("span", "t-id", t.id), name, h("span", "t-count", t.count ? `${t.count} alert${t.count > 1 ? "s" : ""}` : "ready"));
      return li;
    }));
  }

  /* --- traffic: packets inspected per second by Guardian --- */
  const series = [];
  let lastPackets = null, lastTime = null;
  function pushTraffic() {
    const g = state.guardian;
    const now = state.time;
    if (g.running && lastPackets !== null && now > lastTime) {
      series.push(Math.max(0, (g.packets - lastPackets) / (now - lastTime)));
    } else if (!g.running) {
      series.push(0);
    }
    lastPackets = g.packets;
    lastTime = now;
    while (series.length > 160) series.shift();
    $("traffic-note").textContent = g.running ? `${(series[series.length - 1] || 0).toFixed(1)} packets/s inspected` : "Guardian off";
    drawTraffic();
  }
  function drawTraffic() {
    const cv = $("traffic");
    const w = cv.clientWidth, hgt = cv.clientHeight;
    if (!w || !hgt) return;
    const dpr = window.devicePixelRatio || 1;
    if (cv.width !== w * dpr) { cv.width = w * dpr; cv.height = hgt * dpr; }
    const ctx = cv.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, hgt);
    ctx.strokeStyle = "#17303d";
    ctx.lineWidth = 1;
    for (let i = 1; i < 4; i++) { const y = (hgt / 4) * i; ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke(); }
    if (series.length < 2) return;
    const max = Math.max(5, ...series) * 1.15;
    const step = w / 159;
    const x0 = w - (series.length - 1) * step;
    ctx.beginPath();
    series.forEach((v, i) => { const x = x0 + i * step, y = hgt - (v / max) * (hgt - 6) - 2; i ? ctx.lineTo(x, y) : ctx.moveTo(x, y); });
    ctx.strokeStyle = "#4fe3c1";
    ctx.lineWidth = 1.6;
    ctx.stroke();
    ctx.lineTo(w, hgt); ctx.lineTo(x0, hgt); ctx.closePath();
    ctx.fillStyle = "rgba(79,227,193,0.10)";
    ctx.fill();
    ctx.fillStyle = "#6f8a96";
    ctx.font = "11px Bahnschrift, sans-serif";
    ctx.fillText(`${Math.round(max)}/s`, 4, 12);
  }

  /* ------------------------------------------------------------------ controls */
  const act = (name, args) => api.act(name, args).catch(() => addConsole(Date.now() / 1000, "system", "Jarvis didn't respond."));
  $("btn-guardian").addEventListener("click", () => act("guardian", { on: !(state && state.guardian.running) }));
  $("btn-scan").addEventListener("click", () => act("scan"));
  $("btn-analyze").addEventListener("click", () => act("analyze", { name: $("captures").value }));
  $("btn-demo").addEventListener("click", () => act("demo"));
  $("btn-report").addEventListener("click", () => act("report"));
  $("btn-folder").addEventListener("click", () => act("folder"));
  $("btn-brain").addEventListener("click", () => act("check_brain"));
  $("btn-siem").addEventListener("click", () => act("siem_test"));
  $("btn-trust").addEventListener("click", () => act("trust_network"));
  $("model").addEventListener("change", (e) => act("model", { model: e.target.value }));
  $("tg-voice").addEventListener("change", (e) => act("voice", { on: e.target.checked }));
  $("tg-wake").addEventListener("change", (e) => act("wake", { on: e.target.checked }));
  $("btn-talk").addEventListener("click", () => act("talk"));
  $("btn-stop").addEventListener("click", () => act("stop"));
  $("ask").addEventListener("submit", (e) => {
    e.preventDefault();
    const input = $("ask-input");
    const text = input.value.trim();
    if (!text) return;
    input.value = "";
    act("send", { text });
  });
  window.addEventListener("resize", drawTraffic);
  setInterval(() => {
    const d = new Date();
    $("clock-local").textContent = d.toLocaleTimeString([], { hour12: false });
    $("clock-utc").textContent = "UTC " + d.toISOString().slice(11, 16);
  }, 1000);

  tick();

  /* ------------------------------------------------------------------ demo mode
     Opened without Jarvis (no token): a scripted scenario, for previews and screenshots. */
  function demoApi() {
    const t0 = Date.now() / 1000;
    const st = {
      seq: 0, version: "demo", user: "Ahmed", time: t0,
      threat: { score: 0, level: "green", recent: 0 },
      brain: { label: "qwen3.5:9b (local)", level: "green", ready: true, model: "qwen3.5:9b", cloud: false,
        models: [{ id: "qwen3.5:4b", label: "fast (3.3 GB)" }, { id: "qwen3.5:9b", label: "smarter (6.6 GB)" },
          { id: "claude-haiku-5-5", label: "Claude Haiku (cloud, fastest)" }] },
      ears: { label: "waiting for \"Jarvis\"", level: "accent", ready: true, listening: false, wake: true },
      voice: { enabled: true, name: "Alan", engine: "Piper (neural)", speaking: false },
      guardian: { running: true, starting: false, packets: 4210, alerts: 0, running_seconds: 1260, devices_online: 7 },
      busy: { scanning: false, analyzing: false, guardian_starting: false, thinking: false },
      network: { me: { ip: "192.168.1.2", gateway: "192.168.1.1", cidr: "192.168.1.0/24" }, online: 7, known: 8, devices: [
        { ip: "192.168.1.1", name: "your router (Huawei)", role: "router", online: true, vendor: "Huawei Technologies", mac: "aa:aa:aa:00:00:01" },
        { ip: "192.168.1.2", name: "this laptop", role: "me", online: true, vendor: "Liteon", mac: "aa:aa:aa:00:00:02" },
        { ip: "192.168.1.3", name: "phone or tablet (private MAC)", role: "device", online: true, private_mac: true, mac: "da:00:00:00:00:03" },
        { ip: "192.168.1.4", name: "phone or tablet (private MAC)", role: "device", online: true, private_mac: true, mac: "da:00:00:00:00:04" },
        { ip: "192.168.1.5", name: "phone or tablet (private MAC)", role: "device", online: false, private_mac: true, mac: "da:00:00:00:00:05" },
        { ip: "192.168.1.6", name: "phone or tablet (private MAC)", role: "device", online: true, private_mac: true, mac: "da:00:00:00:00:06" },
        { ip: "192.168.1.8", name: "AltoBeam (China) Inc.", role: "device", online: true, vendor: "AltoBeam", mac: "aa:aa:aa:00:00:08" },
        { ip: "192.168.1.66", name: "VMware, Inc.", role: "device", online: true, vendor: "VMware", mac: "aa:aa:aa:00:00:66" }],
        profile: { name: "Home Wi-Fi", ssid: "Home Wi-Fi", trusted: true, router_mac: "aa:aa:aa:00:00:01", learning_seconds: 0, known_networks: 2 } },
      alerts: [],
      mitre: [
        { id: "T1046", name: "Network Service Discovery", rule: "Port scan", tactic: "Discovery", count: 0 },
        { id: "T1018", name: "Remote System Discovery", rule: "Network sweep", tactic: "Discovery", count: 0 },
        { id: "T1110", name: "Brute Force", rule: "Brute force / password guessing", tactic: "Credential Access", count: 0 },
        { id: "T1557.002", name: "ARP Cache Poisoning", rule: "ARP spoofing", tactic: "Credential Access", count: 0 },
        { id: "T1200", name: "Hardware Additions", rule: "New device", tactic: "Initial Access", count: 0 },
        { id: "T1557.004", name: "Evil Twin", rule: "Known Wi-Fi name, unknown router", tactic: "Credential Access", count: 0 }],
      analysis: null,
      siem: { state: "connected", label: "Splunk · 0 sent", short: "0 sent", level: "green", detail: "ok", sent: 0, index: "jarvis", url: "https://127.0.0.1:8088" },
      captures: [{ name: "demo_bruteforce.pcap", size: 45000, modified: t0 }, { name: "demo_port_scan.pcap", size: 59000, modified: t0 },
        { name: "demo_clean.pcap", size: 9000, modified: t0 }],
    };
    const events = [];
    const log = (who, text) => events.push({ seq: ++st.seq, type: "log", who, text, time: Date.now() / 1000 });
    const iso = () => new Date().toISOString();
    const mk = (rule, tech, sev, src, dst, desc, rec, extra) => Object.assign({ alert_id: Math.random().toString(36).slice(2), time: iso(),
      rule, mitre_technique: tech, severity: sev, src_ip: src, dest_ip: dst, description: desc, recommendation: rec, source_file: "live" }, extra || {});
    const script = [
      [0, () => { log("jarvis", "Good evening, Ahmed. Jarvis online. All systems ready."); log("system", "Guardian active on Wi-Fi - 192.168.1.2 in 192.168.1.0/24, router 192.168.1.1. 7 devices online."); }],
      [1, () => addAlert(mk("Network sweep (host discovery)", "T1018", "low", "192.168.1.66", "-", "192.168.1.66 - VMware, Inc. - asked for 254 different IP addresses in under a second. It is mapping which devices are alive on your network - usually the first step before port-scanning the ones it finds.", "If it's your own tool this is expected. Otherwise identify it in your router's client list and watch for a port scan next."), "Heads up, sir. 192.168.1.66 is sweeping the network.")],
      [2, () => addAlert(mk("Port scan", "T1046", "low", "192.168.1.66", "192.168.1.2", "192.168.1.66 tried 20 different ports on 192.168.1.2 in 0.4 seconds. This pattern matches a port scan, usually the reconnaissance step before an attack.", "Check whether this host is authorised to scan. If not: identify the device, review what else it connected to, and consider isolating it."), "Alert, sir. Port scan detected from 192.168.1.66.")],
      [3, () => addAlert(mk("Port scan", "T1046", "high", "192.168.1.66", "192.168.1.2", "192.168.1.66 tried 612 different ports on 192.168.1.2 in 6.1 seconds. Escalated to HIGH: the scan keeps growing (612 ports in the last minute).", "Check whether this host is authorised to scan. If not: identify the device, review what else it connected to, and consider isolating it.", { escalated: true }), "The port scan from 192.168.1.66 is growing. Now high severity.")],
      [5, () => addAlert(mk("Brute force", "T1110", "medium", "192.168.1.66", "192.168.1.2", "192.168.1.66 made 14 login connection attempts to RDP (port 3389) on 192.168.1.2 in 4 seconds. That speed means an automated tool (like Hydra) is guessing passwords. Escalated to MEDIUM: the attack is getting faster or bigger.", "Check the login logs on 192.168.1.2 for failed logons from 192.168.1.66. On Windows, look for Security event 4625 (failed logon) with Logon Type 10. If it isn't you: block the IP and use a strong password.", { escalated: true, service: "RDP" }), "Warning, sir. Brute force attack on RDP from 192.168.1.66.")],
    ];
    function addAlert(a, spoken) {
      st.alerts.unshift(a);
      const m = st.mitre.find((x) => a.mitre_technique.startsWith(x.id));
      if (m) m.count += 1;
      const score = Math.min(100, st.alerts.reduce((n, x) => n + ({ high: 45, medium: 22, low: 8 })[x.severity], 0));
      st.threat = { score, level: score >= 45 ? "red" : score >= 8 ? "amber" : "green", recent: st.alerts.length };
      st.guardian.alerts = st.alerts.length;
      st.siem.sent += 1;
      st.siem.label = `Splunk · ${st.siem.sent} sent`;
      st.siem.short = `${st.siem.sent} sent`;
      const dev = st.network.devices.find((d) => d.ip === a.src_ip);
      if (dev) dev.threat = a.severity === "low" ? "suspect" : "attacker";
      log("alert", `ALERT [${a.severity.toUpperCase()}] ${a.rule}: ${a.description}`);
      log("jarvis", spoken);
    }
    const quick = location.hash === "#demo";
    let step = 0;
    return {
      poll: async () => {
        const elapsed = (Date.now() / 1000 - t0) * (quick ? 20 : 1);
        while (step < script.length && elapsed >= script[step][0] * 4) { script[step][1](); step++; }
        st.time = Date.now() / 1000;
        if (st.guardian.running) {
          st.guardian.packets += Math.round(6 + Math.random() * 14 + (st.alerts.length ? 40 + Math.random() * 60 : 0));
          st.guardian.running_seconds += 1;
        }
        const out = events.filter((e) => e.seq > seq);
        return { state: JSON.parse(JSON.stringify(st)), events: out };
      },
      act: async (name, args) => {
        if (name === "guardian") { st.guardian.running = !!args.on; log("system", args.on ? "Guardian started." : "Guardian stopped."); }
        else if (name === "send") { log("you", args.text); log("jarvis", "Demo mode: start Jarvis.bat to talk to the real Jarvis."); }
        else log("system", `Demo mode: '${name}' needs the real Jarvis.`);
        return { ok: true };
      },
    };
  }
})();
