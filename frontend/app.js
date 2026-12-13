/* Global Threat Intel dashboard. All untrusted data is inserted with textContent (never innerHTML). */
"use strict";
(function () {
  const $ = (id) => document.getElementById(id);
  const S = { csrf: null, setup: false, view: "map", sources: [], map: null, layer: null, markers: new Map(),
              selected: null, paused: false, ws: null, wsRetry: 1000, mapTimer: null, settings: null };
  const CAT = { botnet_c2: "Botnet C2 server", reported_attacker: "Reported attacker", compromised_host: "Compromised host",
                malware_host: "Malware download site", ssh_bruteforce: "SSH brute force (observed)", telnet_bruteforce: "Telnet brute force (observed)",
                blocked_connection: "Firewall block (observed)",
                honeypot_access: "Logged in to a honeypot (observed)", honeypot_command: "Ran commands on a honeypot (observed)",
                malware_download: "Downloaded malware to a honeypot (observed)", proxy_abuse: "Tried to tunnel through a honeypot (observed)",
                web_exploit: "Exploit attempt on a sensor (observed)", web_attack: "Web attack on a sensor (observed)",
                ai_agent: "Likely AI agent, took a decoy's bait (observed)" };
  // One colour per category, used for markers, pulses, arcs, legend and the ticker.
  const COLOR = { botnet_c2: "#ff4d6d", ssh_bruteforce: "#38d9ff", blocked_connection: "#69db7c",
                  compromised_host: "#c77dff", reported_attacker: "#ffa94d",
                  telnet_bruteforce: "#e8590c", honeypot_access: "#ffd43b", honeypot_command: "#748ffc", malware_download: "#ff6b6b", proxy_abuse: "#3bc9db",
                  web_exploit: "#e64980", web_attack: "#fd7e14", ai_agent: "#d0bfff",
                  malware_host: "#a9e34b" };
  // most serious first: this decides which colour a dot with several categories gets
  const CAT_PRIORITY = ["botnet_c2", "ai_agent", "malware_download", "malware_host", "web_exploit", "honeypot_command", "honeypot_access", "web_attack", "ssh_bruteforce", "telnet_bruteforce",
                        "proxy_abuse", "blocked_connection", "compromised_host", "reported_attacker"];
  const primaryCat = (cats) => CAT_PRIORITY.find((c) => cats.includes(c)) || cats[0];
  // MITRE ATT&CK tactic colours for sensor-network arcs (GreyNoise)
  const TACTIC = {
    "reconnaissance": ["Reconnaissance", "#74c0fc"], "resource-development": ["Resource development", "#91a7ff"],
    "initial-access": ["Initial access", "#ff6b6b"], "execution": ["Execution", "#f783ac"],
    "persistence": ["Persistence", "#da77f2"], "privilege-escalation": ["Privilege escalation", "#9775fa"],
    "defense-evasion": ["Defense evasion", "#ffd43b"], "credential-access": ["Credential access", "#ffa94d"],
    "discovery": ["Discovery (scanning)", "#4dabf7"], "lateral-movement": ["Lateral movement", "#63e6be"],
    "collection": ["Collection", "#a9e34b"], "command-and-control": ["Command & control", "#ff4d6d"],
    "exfiltration": ["Exfiltration", "#e64980"], "impact": ["Impact", "#fa5252"],
  };
  // Vendor threat-map attack types
  const CP_TYPE = { exploit: ["Exploit", "#ff6b6b"], malware: ["Malware", "#cc5de8"], phishing: ["Phishing", "#fcc419"] };
  const RW_TYPE = {
    scanners: ["Scanner", "#4dabf7"], botnets: ["Botnet", "#ff8787"], webAttackers: ["Web attacker", "#ffa94d"],
    dDosAttackers: ["DDoS attacker", "#f03e3e"], ioTBotnets: ["IoT botnet", "#20c997"], intruders: ["Intruder", "#e599f7"],
    anonymizers: ["Anonymizer", "#adb5bd"],
  };
  // arc sources: id -> [short label, palette, key field]
  const ARC_SRC = {
    greynoise_map: ["GreyNoise", TACTIC, "tactic"],
    checkpoint_map: ["Check Point", CP_TYPE, "attack_type"],
    radware_map: ["Radware (playback)", RW_TYPE, "attack_type"],
  };
  // sources that put IP dots on the map: not arc sources and not reference catalogs (CISA KEV)
  const isIpSrc = (s) => !ARC_SRC[s.id] && s.observation_type !== "reference_catalog";
  // a CVE id, marked when CISA lists it as exploited in the wild (KEV), with a ransomware flag
  const kevTip = (e) => "CISA KEV: exploited in the wild" + (e.name ? " \u00b7 " + e.name : "") + (e.date_added ? " (listed " + e.date_added + ")" : "") +
    (e.ransomware ? " \u00b7 known use in ransomware campaigns" : "");
  const kevBadges = (e) => [el("span", { class: "badge b-kev", title: kevTip(e) }, "exploited in the wild"),
    ...(e.ransomware ? [el("span", { class: "badge b-ransom", title: kevTip(e) }, "ransomware")] : [])];
  // compact: the CVE only (red when in KEV); the badges then go on a line of their own (kevLine), for narrow panels
  function cveChips(cves, kev, max, lead, compact) {
    const k = new Map((kev || []).map((e) => [e.cve, e]));
    return (cves || []).slice(0, max || cves.length).map((c) => {
      const e = k.get(c);
      if (!e) return el("span", { class: "ex-cve" }, (lead || "") + c);
      return el("span", { class: "ex-cve kev", title: kevTip(e) }, (lead || "") + c, ...(compact ? [] : kevBadges(e)));
    });
  }
  const kevLine = (kev) => ((kev || []).length ? el("div", { class: "ex-kev" }, ...kevBadges(kev[0])) : null);
  const flowStyle = (f) => {
    const [srcLabel, pal, field] = ARC_SRC[f.source] || ["?", {}, "attack_type"];
    const key = f[field] || f.attack_type || f.tactic;
    const [label, color] = pal[key] || [key || "Other", "#adb5bd"];
    return { srcLabel, key, label, color };
  };
  const MAX_ANIM = 60;   // concurrent animations; keeps Raspberry Pi / phone browsers smooth

  function el(tag, attrs, ...kids) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === "class") e.className = v; else if (k === "on") for (const [ev, fn] of Object.entries(v)) e.addEventListener(ev, fn);
      else e.setAttribute(k, v);
    }
    for (const k of kids) if (k != null) e.append(k instanceof Node ? k : String(k));
    return e;
  }
  const fmtTime = (t) => (t ? new Date(t * 1000).toLocaleString() : "never");
  const ago = (t) => { if (!t) return "never"; const s = Date.now() / 1000 - t;
    return s < 90 ? Math.round(s) + "s ago" : s < 5400 ? Math.round(s / 60) + "m ago" : s < 172800 ? Math.round(s / 3600) + "h ago" : Math.round(s / 86400) + "d ago"; };
  const scoreClass = (s) => (s >= 70 ? "s-high" : s >= 40 ? "s-med" : "s-low");
  const srcName = (id) => (S.sources.find((s) => s.id === id) || {}).name || id;

  async function api(path, opts = {}) {
    const o = { method: opts.method || "GET", headers: {}, credentials: "same-origin" };
    if (opts.body !== undefined) { o.body = JSON.stringify(opts.body); o.headers["Content-Type"] = "application/json"; }
    if (o.method !== "GET" && S.csrf) o.headers["X-CSRF-Token"] = S.csrf;
    const r = await fetch(path, o);
    let data = null;
    try { data = await r.json(); } catch (_) { /* non-JSON */ }
    if (r.status === 401 && !path.startsWith("/api/login")) { showAuth(false); throw new Error("Session expired"); }
    if (!r.ok) {
      const d = data && data.detail;
      throw new Error(typeof d === "string" ? d : Array.isArray(d) ? d.map((x) => x.msg).join("; ") : "Request failed (" + r.status + ")");
    }
    return data;
  }

  // ---------------- auth ----------------
  function showAuth(setup) {
    S.setup = setup;
    stopLive();
    $("main").classList.add("hidden"); $("auth").classList.remove("hidden");
    $("token-row").classList.toggle("hidden", !setup); $("pass2-row").classList.toggle("hidden", !setup);
    $("f-token").required = setup; $("f-pass2").required = setup;
    $("f-pass").autocomplete = setup ? "new-password" : "current-password";
    $("auth-btn").textContent = setup ? "Create administrator" : "Sign in";
    $("auth-intro").textContent = setup ? "First-time setup: create the administrator account. There are no default credentials." : "Sign in to continue.";
  }
  $("auth-form").addEventListener("submit", async (e) => {
    e.preventDefault(); $("auth-err").textContent = "";
    const body = { username: $("f-user").value.trim(), password: $("f-pass").value };
    try {
      if (S.setup) {
        if (body.password !== $("f-pass2").value) throw new Error("Passwords do not match");
        body.token = $("f-token").value.trim();
      }
      const r = await api(S.setup ? "/api/setup" : "/api/login", { method: "POST", body });
      S.csrf = r.csrf; $("f-pass").value = ""; $("f-pass2").value = "";
      start(S.setup);
    } catch (err) { $("auth-err").textContent = err.message; }
  });
  $("logout").addEventListener("click", async () => { try { await api("/api/logout", { method: "POST" }); } catch (_) {} S.csrf = null; showAuth(false); });

  // ---------------- navigation ----------------
  $("tabs").addEventListener("click", (e) => { const v = e.target.dataset && e.target.dataset.view; if (v) show(v); });
  function show(v) {
    S.view = v;
    for (const b of $("tabs").children) b.classList.toggle("active", b.dataset.view === v);
    for (const s of document.querySelectorAll(".view")) s.classList.toggle("hidden", s.id !== "view-" + v);
    if (v === "map") { S.map.invalidateSize(); loadMap(); }
    if (v === "feed") loadFeed();
    if (v === "analytics") loadAnalytics();
    if (v === "sources") loadSources();
    if (v === "settings") loadSettings();
  }

  function banner(unhealthy, geo) {
    const msgs = [];
    if (unhealthy && unhealthy.length) msgs.push("Not current: " + unhealthy.map(srcName).join(", ") + ". Their data may be out of date; see Sources.");
    if (geo === false) msgs.push("GeoIP database not installed: IPs cannot be placed on the map. Run sudo gti-update-geoip.");
    $("banner").textContent = msgs.join("  ");
    $("banner").classList.toggle("hidden", !msgs.length);
  }

  // ---------------- map ----------------
  function initMap() {
    S.map = L.map("map", { worldCopyJump: true, preferCanvas: true, minZoom: 1, maxZoom: 8, maxBounds: [[-85, -200], [85, 200]] }).setView([25, 10], 2);
    // Bundled Natural Earth basemap: no tile server, no API key, works offline.
    S.map.attributionControl.addAttribution("Basemap: Natural Earth | IP geolocation: DB-IP.com (approximate) | Sensor arcs: GreyNoise");
    // explicit stacking: basemap (bottom) < IP dots (overlayPane 400) < arcs < markers/pulses (600)
    S.map.createPane("basemap").style.zIndex = 200;
    S.map.createPane("arcs").style.zIndex = 450;
    S.map.getPane("arcs").style.pointerEvents = "none";
    fetch("vendor/world.geojson").then((r) => r.json()).then((g) => {
      S.world = g.features;
      L.geoJSON(g, { pane: "basemap", renderer: L.canvas({ pane: "basemap" }), interactive: false, style: { color: "#3a4656", weight: 0.7, fillColor: "#1b2330", fillOpacity: 1 } })
        .addTo(S.map).bringToBack();
    }).catch(() => { $("m-count").textContent = "Basemap failed to load"; });
    S.layer = L.layerGroup().addTo(S.map);
    // dots are small and often stacked (many IPs geolocate to one city): a generous hit area, and a click
    // picks every dot within PICK_PX so overlapping IPs can be chosen from a list
    S.dotRenderer = L.canvas({ tolerance: 7 });
    S.map.on("click", (e) => pickAt(e.containerPoint));
    S.fx = L.layerGroup().addTo(S.map);            // animations (pulses, arcs)
    S.svg = L.svg({ padding: 0.5, pane: "arcs" });               // arcs need SVG (dash animation); markers stay on canvas
    S.homeLayer = L.layerGroup().addTo(S.map);
    S.sensorLayer = L.layerGroup().addTo(S.map);
    S.sensors = new Map();
    S.mySensors = new Map();                    // your remote sensors: id -> {name, lat, lon}
    S.mySensorLayer = L.layerGroup().addTo(S.map);
    loadMapPrefs();
    S.arcTotals = {};
    S.anim = 0;
    buildLegend();
    $("detail-close").addEventListener("click", closeDetail);
    for (const id of ["m-source", "m-cat", "m-min"]) $(id).addEventListener("change", loadMap);
    let t; $("m-q").addEventListener("input", () => { clearTimeout(t); t = setTimeout(loadMap, 350); });
    $("m-full").addEventListener("click", () => {
      const w = $("map-wrap");
      if (document.fullscreenElement) document.exitFullscreen(); else if (w.requestFullscreen) w.requestFullscreen();
    });
    document.addEventListener("fullscreenchange", () => setTimeout(() => S.map.invalidateSize(), 100));
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDetail(); });
  }

  // ---------------- map layer controls (saved in this browser) ----------------
  const SHOW_DEFAULT = { ip: true, greynoise_map: true, checkpoint_map: true, radware_map: true,
    obsArcs: true, pulses: true, mySensors: true, ticker: true, top: true };
  function loadMapPrefs() {
    let p = {};
    try { p = JSON.parse(localStorage.getItem("gti.map.v1") || "{}") || {}; } catch (_) {}
    S.show = Object.assign({}, SHOW_DEFAULT);
    for (const k of Object.keys(SHOW_DEFAULT)) if (p.show && typeof p.show[k] === "boolean") S.show[k] = p.show[k];
    const strs = (a) => new Set(Array.isArray(a) ? a.filter((x) => typeof x === "string").slice(0, 100) : []);
    S.hideCat = strs(p.hideCat); S.hideSrc = strs(p.hideSrc);
  }
  function saveMapPrefs() {
    try { localStorage.setItem("gti.map.v1", JSON.stringify({ show: S.show, hideCat: [...S.hideCat], hideSrc: [...S.hideSrc] })); } catch (_) {}
  }
  const evHidden = (ev) => S.hideCat.has(ev.category) || S.hideSrc.has(ev.source);

  function drawPoints() {
    S.layer.clearLayers(); S.markers.clear();
    let shown = 0;
    for (const pt of S.points || []) {
      // a dot stays if at least one of its kinds AND one of its sources is switched on
      const cats = pt.categories.filter((c) => !S.hideCat.has(c));
      if (!cats.length || !pt.sources.some((s) => !S.hideSrc.has(s))) continue;
      const cat = primaryCat(cats);
      const color = COLOR[cat] || "#8b949e";
      const m = L.circleMarker([pt.lat, pt.lon], { renderer: S.dotRenderer, radius: 2.5 + pt.score / 30, color,
        weight: pt.observed ? 2 : 1, fillColor: color, fillOpacity: pt.observed ? 0.85 : 0.45, opacity: 0.9 });
      m.pt = pt; m.cat = cat;
      m.on("click", (e) => { L.DomEvent.stopPropagation(e); pickAt(e.containerPoint); });
      m.bindTooltip(pt.ip + " \u00b7 " + (CAT[cat] || cat) + " \u00b7 score " + pt.score);
      m.addTo(S.layer); S.markers.set(pt.ip, m); shown++;
    }
    const d = S.mapInfo || { returned: 0, total: 0 };
    $("m-count").textContent = shown + " of " + d.total + " located IPs" + (d.truncated ? " (highest scores shown, with a share for every source; raise the limit in Settings)" : "") +
      (shown < d.returned ? " \u00b7 " + (d.returned - shown) + " hidden by Layers" : "");
    if (S.selected) highlight(S.selected);
  }
  function layersChanged() { applyLayers(); drawPoints(); }

  function renderLayers() {
    const body = $("ly-body"); if (!body) return;
    const chk = (label, get, set, swatch, note) => {
      const cb = el("input", { type: "checkbox" }); cb.checked = get();
      cb.addEventListener("change", () => { set(cb.checked); saveMapPrefs(); layersChanged(); });
      return el("label", { class: "lg-row lg-toggle", title: note || "" }, cb, ...(swatch ? [el("i", { style: "background:" + swatch })] : []), label);
    };
    const flag = (key) => [() => S.show[key], (v) => { S.show[key] = v; }];
    const setIn = (set, id) => [() => !set.has(id), (v) => { if (v) set.delete(id); else set.add(id); }];
    const title = (t, sep) => el("div", { class: "lg-title" + (sep === false ? "" : " lg-sep") }, t);
    const note = (t) => el("div", { class: "lg-note" }, t);
    const rows = [title("IP dots (exact addresses)", false), chk("Show IP dots", ...flag("ip"))];
    const ipSources = (S.sources || []).filter(isIpSrc);
    if (ipSources.length) {
      rows.push(note("Sources"));
      for (const s of ipSources) rows.push(chk(s.name + (s.enabled ? "" : " (off in Sources)"), ...setIn(S.hideSrc, s.id)));
    }
    rows.push(note("Kinds"));
    for (const c of CAT_PRIORITY) rows.push(chk(CAT[c], ...setIn(S.hideCat, c), COLOR[c]));
    rows.push(title("Arcs"),
      chk("From my sensors (exact attacker IP)", ...flag("obsArcs"), null, "Arcs from your own sensors and honeypots to where they are"),
      note("Vendor maps: attacker area only, no IPs"),
      chk("GreyNoise", ...flag("greynoise_map")), chk("Check Point", ...flag("checkpoint_map")), chk("Radware", ...flag("radware_map")),
      title("Effects"), chk("Pulses on new events", ...flag("pulses")), chk("Sensor and home markers", ...flag("mySensors")),
      title("Panels"), chk("Live ticker", ...flag("ticker")), chk("Top activity", ...flag("top")));
    const all = el("button", { type: "button", class: "ghost small-btn" }, "Show everything");
    all.addEventListener("click", () => { S.show = Object.assign({}, SHOW_DEFAULT); S.hideCat.clear(); S.hideSrc.clear(); saveMapPrefs(); layersChanged(); renderLayers(); });
    const exact = el("button", { type: "button", class: "ghost small-btn", title: "Hide the vendor arcs that carry no IP addresses" }, "Exact IPs only");
    exact.addEventListener("click", () => { for (const k of ["greynoise_map", "checkpoint_map", "radware_map"]) S.show[k] = false; saveMapPrefs(); layersChanged(); renderLayers(); });
    rows.push(el("div", { class: "lg-sep ly-btns" }, all, exact));
    body.replaceChildren(...rows);
  }
  function buildLayersControl() {
    const ctl = L.control({ position: "topleft" });
    ctl.onAdd = () => {
      const box = el("details", { class: "legend layers" }, el("summary", {}, "Layers"), el("div", { id: "ly-body" }));
      // the legend sits below this panel on the same side: fold it away while Layers is open so they never overlap
      box.addEventListener("toggle", () => { if (box.open && S.legendBox) S.legendBox.open = false; });
      L.DomEvent.disableClickPropagation(box); L.DomEvent.disableScrollPropagation(box);
      return box;
    };
    ctl.addTo(S.map);
    renderLayers();
  }

  async function loadMap() {
    const p = new URLSearchParams();
    if ($("m-q").value.trim()) p.set("q", $("m-q").value.trim());
    if ($("m-source").value) p.set("source", $("m-source").value);
    if ($("m-cat").value) p.set("category", $("m-cat").value);
    const min = parseInt($("m-min").value, 10);
    if (min > 0) p.set("min_score", String(Math.min(100, min)));
    let d;
    try { d = await api("/api/map?" + p); } catch (e) { $("m-count").textContent = e.message; return; }
    banner(d.unhealthy_sources, d.geoip_available);
    S.points = d.points; S.mapInfo = { returned: d.returned, total: d.total, truncated: d.truncated };
    drawPoints();
  }

  const PORT_NAMES = { 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 123: "NTP",
    135: "RPC", 139: "NetBIOS", 143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1723: "PPTP", 1883: "MQTT", 2375: "Docker", 3306: "MySQL", 3389: "RDP",
    5060: "SIP", 5432: "PostgreSQL", 5555: "ADB", 5900: "VNC", 6379: "Redis", 7547: "TR-069", 8080: "HTTP-alt",
    8443: "HTTPS-alt", 9200: "Elasticsearch", 11434: "Ollama", 21115: "RustDesk", 21116: "RustDesk", 21117: "RustDesk",
    27017: "MongoDB" };
  const PICK_PX = 14;
  function pickAt(cp) {
    if (!S.show.ip || !cp) return;
    const hits = [];
    for (const m of S.markers.values()) {
      const d = S.map.latLngToContainerPoint(m.getLatLng()).distanceTo(cp);
      if (d <= PICK_PX + m.getRadius()) hits.push([d, m]);
    }
    if (!hits.length) return;
    hits.sort((a, b) => a[0] - b[0] || b[1].pt.score - a[1].pt.score);
    const near = hits.filter((h) => h[0] - hits[0][0] < 4);   // dots stacked on the same spot
    if (near.length === 1) { openDetail(near[0][1].pt.ip); return; }
    showPicker(hits.slice(0, 50).map((h) => h[1]), hits.length);
  }
  function showPicker(ms, total) {
    S.selected = null;
    if (S.hl) { S.hl.remove(); S.hl = null; }
    const list = el("ul", { class: "pick-list" });
    for (const m of ms.sort((a, b) => b.pt.score - a.pt.score)) {
      const b = el("button", { type: "button", class: "pick" }, el("i", { class: "dot", style: "background:" + (COLOR[m.cat] || "#8b949e") }),
        el("span", { class: "pick-ip" }, m.pt.ip), el("span", { class: "muted" }, (CAT[m.cat] || m.cat) + " · score " + m.pt.score));
      b.addEventListener("click", () => openDetail(m.pt.ip));
      list.append(el("li", {}, b));
    }
    $("detail-body").replaceChildren(el("h3", {}, total + " IPs near this spot"),
      el("p", { class: "muted small" }, "These dots overlap at this zoom level. Choose one" + (total > ms.length ? " (top " + ms.length + " by score shown; zoom in to separate them)" : "") + "."), list);
    $("detail").classList.remove("hidden");
  }

  function highlight(ip) {
    if (S.hl) { S.hl.remove(); S.hl = null; }
    const m = S.markers.get(ip);
    if (m) S.hl = L.circleMarker(m.getLatLng(), { radius: 11, color: "#ffffff", weight: 2, fill: false, interactive: false }).addTo(S.fx);
  }

  function closeDetail() { $("detail").classList.add("hidden"); S.selected = null; if (S.hl) { S.hl.remove(); S.hl = null; } }

  // ---------------- live animation: pulses, arcs, legend, ticker, replay ----------------
  function buildLegend() {
    const legend = L.control({ position: "bottomleft" });
    legend.onAdd = () => {
      const box = el("details", { class: "legend" }, el("summary", {}, "Legend"));
      S.legendBox = box;
      if (window.innerWidth >= 768) box.open = true;   // collapsed on phones so the map stays usable
      box.append(el("div", { class: "lg-title" }, "IP intelligence (dots)"));
      for (const c of CAT_PRIORITY) box.append(el("div", { class: "lg-row" }, el("i", { style: "background:" + COLOR[c] }), CAT[c]));
      box.append(el("div", { class: "lg-row" }, el("i", { class: "lg-pulse" }), "Pulse: new listing"),
        el("div", { class: "lg-row" }, el("i", { class: "lg-arc" }), "Arc to ◉ this host: observed here"),
        el("div", { id: "lg-home", class: "lg-note" }),
        el("div", { class: "lg-title lg-sep" }, "Attack arcs (attacker area → target), last hour"),
        el("div", { id: "lg-arcs" }, el("div", { class: "lg-note" }, "Waiting for data…")));
      box.append(el("div", { class: "lg-note lg-sep" }, "Switch layers on and off with the Layers button (top left)."));
      L.DomEvent.disableClickPropagation(box); L.DomEvent.disableScrollPropagation(box);
      return box;
    };
    legend.addTo(S.map);
    buildLayersControl();
    const tick = L.control({ position: "bottomright" });
    tick.onAdd = () => {
      const box = el("div", { class: "ticker" }, el("div", { class: "tk-head" }, el("span", { id: "tk-mode", class: "chip" }, "LIVE"),
        el("button", { id: "tk-replay", class: "ghost small-btn", type: "button" }, "Replay")), el("ol", { id: "tk-list" }),
        el("div", { id: "tk-note", class: "lg-note" }));
      L.DomEvent.disableClickPropagation(box); L.DomEvent.disableScrollPropagation(box);
      return box;
    };
    tick.addTo(S.map);
    const top = L.control({ position: "topright" });
    top.onAdd = () => {
      const box = el("details", { class: "legend top-panel" }, el("summary", {}, "Top activity"), el("div", { id: "top-body" }, el("div", { class: "lg-note" }, "Waiting for sensor data…")),
        el("div", { id: "top-ex" }), el("div", { id: "top-myex" }));
      if (window.innerWidth >= 1024) box.open = true;
      L.DomEvent.disableClickPropagation(box); L.DomEvent.disableScrollPropagation(box);
      return box;
    };
    top.addTo(S.map);
    $("tk-replay").addEventListener("click", () => setReplay(!S.replay));
    applyLayers();
  }

  function setHome(home) {
    S.home = home;
    S.homeLayer.clearLayers();
    if (home) {
      L.circleMarker([home.lat, home.lon], { radius: 6, color: "#ffffff", weight: 2, fillColor: "#0d1117", fillOpacity: 1 })
        .bindTooltip(home.label + " (this host)", { permanent: false }).addTo(S.homeLayer);
    }
    const note = $("lg-home");
    if (note) note.textContent = home ? "Arcs end at: " + home.label : "Set this host's location in Settings to draw arcs.";
  }

  function arcPoints(a, b) {
    // quadratic bezier bowed towards the pole. Arcs never cross the antimeridian: the basemap is drawn
    // once (-180..180), so a "shortest way" Pacific arc would leave the visible world.
    const lon2 = b[1];
    const dx = lon2 - a[1], dy = b[0] - a[0], dist = Math.hypot(dx, dy);
    const mid = [(a[0] + b[0]) / 2 + Math.min(30, dist * 0.25), (a[1] + lon2) / 2];
    const pts = [];
    for (let i = 0; i <= 32; i++) {
      const t = i / 32, u = 1 - t;
      pts.push([u * u * a[0] + 2 * u * t * mid[0] + t * t * b[0], u * u * a[1] + 2 * u * t * mid[1] + t * t * lon2]);
    }
    return pts;
  }

  function animate(ev) {
    if (!S.show.ip || evHidden(ev)) return;
    tickerAdd(ev);
    // drawing is skipped when nobody can see it (background tab / other view) to save CPU on a Pi
    if (ev.lat == null || ev.lon == null || S.anim >= MAX_ANIM || S.view !== "map" || document.hidden) return;
    const color = COLOR[ev.category] || "#8b949e";
    const mine = ev.sensor_id ? S.mySensors.get(ev.sensor_id) : null;
    const dest = ev.sensor_id ? (mine && mine.lat != null ? mine : null) : S.home;
    const wantArc = S.show.obsArcs && ev.observation_type === "direct_observation" && dest;
    if (!S.show.pulses && !wantArc) return;
    const done = (layer, ms) => setTimeout(() => { layer.remove(); S.anim--; }, ms);
    if (S.show.pulses) {
      S.anim++;
      const pulse = L.marker([ev.lat, ev.lon], { interactive: false, keyboard: false,
        icon: L.divIcon({ className: "pulse", html: "", iconSize: [22, 22] }) }).addTo(S.fx);
      const pe = pulse.getElement(); if (pe) pe.style.setProperty("--c", color);
      done(pulse, 2400);
    }
    if (wantArc) {
      const line = L.polyline(arcPoints([ev.lat, ev.lon], [dest.lat, dest.lon]),
        { renderer: S.svg, color, weight: 2, opacity: 0.95, interactive: false, className: "arc" }).addTo(S.fx);
      const p = line.getElement();
      if (p && p.getTotalLength) { const len = p.getTotalLength(); p.style.strokeDasharray = len; p.style.strokeDashoffset = len;
        p.style.setProperty("--len", len); p.style.color = color; }
      S.anim++; done(line, 4000);
    }
  }

  function applyLayers() {
    for (const [layer, on] of [[S.layer, S.show.ip], [S.sensorLayer, S.show.greynoise_map],
                               [S.homeLayer, S.show.mySensors], [S.mySensorLayer, S.show.mySensors]]) {
      if (on && !S.map.hasLayer(layer)) layer.addTo(S.map);
      if (!on && S.map.hasLayer(layer)) layer.remove();
    }
    for (const [sel, key] of [[".ticker", "ticker"], [".top-panel", "top"]]) {
      const e = document.querySelector(sel); if (e) e.classList.toggle("hidden", !S.show[key]);
    }
  }

  // point-in-polygon on the bundled country shapes: names the attacker's area for the ticker
  const countryCache = new Map();
  function countryAt(lat, lon) {
    if (!S.world) return null;
    const key = lat.toFixed(2) + "," + lon.toFixed(2);
    if (countryCache.has(key)) return countryCache.get(key);
    const name = countryAtRaw(lat, lon);
    if (countryCache.size > 5000) countryCache.clear();
    countryCache.set(key, name);
    return name;
  }
  function countryAtRaw(lat, lon) {
    const inRing = (r) => { let ins = false;
      for (let i = 0, j = r.length - 1; i < r.length; j = i++) {
        const [xi, yi] = r[i], [xj, yj] = r[j];
        if ((yi > lat) !== (yj > lat) && lon < ((xj - xi) * (lat - yi)) / (yj - yi) + xi) ins = !ins;
      } return ins; };
    for (const f of S.world) {
      const g = f.geometry, polys = g.type === "Polygon" ? [g.coordinates] : g.coordinates;
      for (const p of polys) if (inRing(p[0]) && !p.slice(1).some(inRing)) return f.properties.n;
    }
    return null;
  }

  function addSensor(f) {
    const k = f.dst_lat.toFixed(2) + "," + f.dst_lon.toFixed(2);
    if (S.sensors.has(k)) return;
    const m = L.marker([f.dst_lat, f.dst_lon], { keyboard: false,
      icon: L.divIcon({ className: "sensor", html: "", iconSize: [9, 9] }) })
      .bindTooltip("GreyNoise sensor: " + (f.dst_name || "unnamed"));
    m.addTo(S.sensorLayer); S.sensors.set(k, m);
  }

  // legend: per arc source, the attack types seen in the last hour with totals
  function renderArcLegend() {
    const box = $("lg-arcs"); if (!box) return;
    const parts = [];
    for (const [sid, [label, pal]] of Object.entries(ARC_SRC)) {
      const t = S.arcTotals[sid];
      if (!t || !Object.keys(t).length) continue;
      parts.push(el("div", { class: "lg-src" }, label + (sid === "checkpoint_map" && S.cpToday ? " · " + S.cpToday.toLocaleString() + " attacks reported today" : "")));
      for (const [k, v] of Object.entries(t).sort((a, b) => b[1] - a[1]).slice(0, 8)) {
        const [l, c] = pal[k] || [k, "#adb5bd"];
        parts.push(el("div", { class: "lg-row" }, el("i", { style: "background:" + c }), l, el("span", { class: "lg-count" }, v.toLocaleString())));
      }
    }
    box.replaceChildren(...(parts.length ? parts : [el("div", { class: "lg-note" }, "No arcs in the last hour (sources disabled or not yet collected).")]));
  }
  function noteArc(f) {
    const { key } = flowStyle(f);
    const t = (S.arcTotals[f.source] = S.arcTotals[f.source] || {});
    t[key] = (t[key] || 0) + f.count;
    clearTimeout(S.lgTimer); S.lgTimer = setTimeout(renderArcLegend, 1000);
  }

  // a glowing head that travels along the arc (one shared rAF loop for all heads)
  S.heads = [];
  function projectile(pts, color, ms) {
    const head = L.circleMarker(pts[0], { renderer: S.svg, radius: 3.5, color: "#fff", weight: 1.5, fillColor: color,
      fillOpacity: 1, interactive: false, className: "head" }).addTo(S.fx);
    S.heads.push({ head, pts, t0: performance.now(), ms });
    if (S.heads.length === 1) requestAnimationFrame(stepHeads);
  }
  function stepHeads(now) {
    S.heads = S.heads.filter((h) => {
      // clamp at 0: the rAF timestamp can be slightly older than the head's start time (performance.now()),
      // and a negative progress indexed past the start of the point list and stopped the animation loop
      const k = Math.max(0, Math.min(1, (now - h.t0) / h.ms));
      const e = 1 - Math.pow(1 - k, 2);              // ease-out
      const pos = e * (h.pts.length - 1), i = Math.floor(pos), fr = pos - i;
      const a = h.pts[i], b = h.pts[Math.min(i + 1, h.pts.length - 1)];
      h.head.setLatLng([a.lat + (b.lat - a.lat) * fr, a.lng + (b.lng - a.lng) * fr]);
      if (k >= 1) { h.head.remove(); return false; }
      return true;
    });
    if (S.heads.length) requestAnimationFrame(stepHeads);
  }

  // "Top origins / targets" panel from the last hour of sensor arcs
  function updateTop(flows) {
    const box = $("top-body"); if (!box) return;
    const orig = {}, tgt = {};
    for (const f of flows) {
      if (!S.show[f.source]) continue;
      const c = f.src_name || countryAt(f.src_lat, f.src_lon) || "Unknown";
      orig[c] = (orig[c] || 0) + f.count;
      const unknownTarget = f.dst_lat === f.src_lat && f.dst_lon === f.src_lon && !f.dst_name;
      if (!unknownTarget) { const t = f.dst_name || countryAt(f.dst_lat, f.dst_lon) || "Unknown"; tgt[t] = (tgt[t] || 0) + f.count; }
    }
    const list = (o) => Object.entries(o).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([k, v]) =>
      el("div", { class: "lg-row" }, el("span", { class: "top-name" }, k), el("span", { class: "lg-count" }, v.toLocaleString())));
    box.replaceChildren(el("div", { class: "lg-title" }, "Top attack origins"), ...list(orig),
      el("div", { class: "lg-title lg-sep" }, "Most-targeted"), ...list(tgt),
      el("div", { class: "lg-note" }, "Shown arc sources, recent hour. Sources count differently, so totals mix scales."));
  }

  // exploits that hit YOUR sensors: exact attacker IPs, so unlike the vendor list these can be investigated
  async function loadMyExploits() {
    const box = $("top-myex"); if (!box) return;
    let d; try { d = await api("/api/exploits?minutes=60"); } catch (_) { return; }
    if (!d.exploits.length) { box.replaceChildren(); return; }
    const row = (e) => [el("div", { class: "ex-row", title: e.name + " \u00b7 " + e.ips + " attacker IP" + (e.ips === 1 ? "" : "s") },
      el("span", { class: "ex-name" }, e.name.replace(/^CVE-\d{4}-\d+\s*/, "")), ...cveChips(e.cves, e.kev, 1, "", true),
      el("span", { class: "lg-count" }, e.count.toLocaleString() + (e.ips > 1 ? " \u00b7 " + e.ips + " IPs" : ""))), kevLine(e.kev)];
    box.replaceChildren(el("div", { class: "lg-title lg-sep" }, "Exploits on your sensors, last hour"), ...d.exploits.slice(0, 6).flatMap(row).filter(Boolean),
      el("div", { class: "lg-note" }, "Real requests to your own servers, with the attacker's IP: click one in the live feed to investigate."));
  }

  // most-detected exploits (Check Point names them, often with a CVE) and attacks aimed at AI software
  function renderExploits(top, ai) {
    const box = $("top-ex"); if (!box) return;
    if (!top.length) { box.replaceChildren(); return; }
    const row = (e) => [el("div", { class: "ex-row", title: e.name },
      el("span", { class: "ex-name" }, e.name.replace(/\s*\((?:CVE|MS)[^)]*\)\s*$/, "")),
      ...cveChips(e.cves, e.kev, 1, "", true), el("span", { class: "lg-count" }, e.count.toLocaleString())), kevLine(e.kev)];
    const parts = [el("div", { class: "lg-title lg-sep" }, "Top exploits (Check Point)"), ...top.slice(0, 6).flatMap(row).filter(Boolean)];
    parts.push(el("div", { class: "lg-title lg-sep" }, "Attacks on AI software"));
    if (ai.length) parts.push(...ai.slice(0, 5).map((e) => el("div", { class: "ex-row", title: e.name },
      el("span", { class: "badge b-ai" }, e.ai_target), el("span", { class: "ex-name" }, e.name), el("span", { class: "lg-count" }, e.count.toLocaleString()))));
    else parts.push(el("div", { class: "lg-note" }, "None detected in the last hour."));
    parts.push(el("div", { class: "lg-note" }, "Exploits aimed at AI/ML products (LangChain, Langflow, MLflow, Ollama…). No source reports whether an attacker used AI."));
    if (top.some((e) => (e.kev || []).length)) parts.push(el("div", { class: "lg-note" }, "\u201cExploited in the wild\u201d: on CISA\u2019s Known Exploited Vulnerabilities list; \u201cransomware\u201d: known use in ransomware campaigns."));
    box.replaceChildren(...parts);
  }

  // what is known about one attack arc (vendor maps publish no attacker IP)
  function showArcDetail(f) {
    S.selected = null;
    if (S.hl) { S.hl.remove(); S.hl = null; }
    const { srcLabel, label, color } = flowStyle(f);
    const from = f.src_name || countryAt(f.src_lat, f.src_lon) || "Unknown area";
    const same = f.dst_lat === f.src_lat && f.dst_lon === f.src_lon;
    const to = f.dst_name || (same ? null : countryAt(f.dst_lat, f.dst_lon));
    const dl = el("dl", {});
    const row = (k, v) => { if (v != null && v !== "" && !(Array.isArray(v) && !v.length)) dl.append(el("dt", {}, k), el("dd", {}, ...(Array.isArray(v) ? v : [String(v)]))); };
    row("Type", [el("i", { class: "dot", style: "background:" + color }), " " + label]);
    row("Attack / exploit", f.attack_name);
    row("CVE", (f.cves || []).length ? cveChips(f.cves, f.kev).flatMap((x, i) => (i ? [" ", x] : [x])) : null);
    if (f.ai_target) row("Aimed at AI software", el("span", { class: "badge b-ai" }, f.ai_target));
    row("From (attacker area)", from + (f.source === "greynoise_map" ? " (city level)" : f.source === "checkpoint_map" ? " (region level)" : " (country level)"));
    row("To (target)", to || "not disclosed by the source");
    if (f.source === "greynoise_map") row("Target sensor", f.dst_name ? "GreyNoise honeypot in " + f.dst_name : null);
    row("Other tactics in this session", (f.also_seen || []).join(", "));
    row("Count", f.count != null ? f.count.toLocaleString() + (f.count > 1 ? " events" : " event") : null);
    row("Time", new Date(f.ts * 1000).toLocaleString() + (f.source === "radware_map" ? " (Radware playback time)" : ""));
    row("Source", srcLabel + " · " + (f.observation_type === "sensor_network_observation" || f.source === "greynoise_map" ? "sensor network observation" : "vendor telemetry"));
    const why = f.source === "greynoise_map"
      ? "GreyNoise saw this session hit one of its honeypot sensors. It publishes the attacker's city, not its IP address, so this attack cannot be investigated per IP here."
      : f.source === "checkpoint_map"
        ? "Check Point detected this attack at one of its customers or sensors. Its public map publishes the attacker's region, not the IP address."
        : "Radware publishes attack types by country only, with no IP addresses.";
    $("detail-body").replaceChildren(el("h3", {}, from + " \u2192 " + (to || "target not disclosed")),
      el("span", { class: "score" }, label), dl, el("p", { class: "note" }, why + " Dots near an arc are unrelated IPs from the reputation lists."));
    $("detail").classList.remove("hidden");
  }

  function animateFlow(f, fromReplay) {
    if (!S.show[f.source]) return;
    const { srcLabel, label, color } = flowStyle(f);
    if (f.source === "greynoise_map") addSensor(f);
    if (!fromReplay) noteArc(f);
    const from = f.src_name || countryAt(f.src_lat, f.src_lon) || "Unknown area";
    const samePoint = f.dst_lat === f.src_lat && f.dst_lon === f.src_lon;   // unknown target, or same-country (one label point)
    const known = !samePoint;
    const to = f.dst_name || (known ? countryAt(f.dst_lat, f.dst_lon) : null);
    const detail = f.attack_name ? ": " + f.attack_name : "";
    tickerAdd({ ts: f.ts, color, ip: from + " → " + (to || f.dst_name || "target not disclosed"), ai: f.ai_target, flow: f,
      what: label + detail + (f.count > 1 ? " ×" + f.count : "") + " · " + srcLabel });
    if (S.view !== "map" || document.hidden || S.anim >= MAX_ANIM) return;
    if (!known) {   // no target published, or source and target share one point: pulse (never invent a destination)
      S.anim++;
      const p = L.marker([f.src_lat, f.src_lon], { interactive: false, keyboard: false,
        icon: L.divIcon({ className: "pulse", html: "", iconSize: [22, 22] }) }).addTo(S.fx);
      const pe = p.getElement(); if (pe) pe.style.setProperty("--c", color);
      setTimeout(() => { p.remove(); S.anim--; }, 2400);
      return;
    }
    S.anim += 2;
    const w = Math.min(5, 2 + Math.log10(f.count + 1));
    const line = L.polyline(arcPoints([f.src_lat, f.src_lon], [f.dst_lat, f.dst_lon]),
      { renderer: S.svg, color, weight: w, opacity: 1, interactive: false, className: "arc" }).addTo(S.fx);
    // invisible wide twin so the thin arc is easy to click while it is on screen
    const hitLine = L.polyline(line.getLatLngs(), { renderer: S.svg, weight: 14, opacity: 0, interactive: true, className: "arc-hit" }).addTo(S.fx);
    hitLine.on("click", (e) => { L.DomEvent.stopPropagation(e); showArcDetail(f); });
    hitLine.bindTooltip(label + (f.attack_name ? ": " + f.attack_name : "") + " (click for details)", { sticky: true });
    setTimeout(() => hitLine.remove(), 4000);
    const p = line.getElement();
    if (p && p.getTotalLength) { const len = p.getTotalLength(); p.style.strokeDasharray = len; p.style.strokeDashoffset = len;
      p.style.setProperty("--len", len); p.style.color = color; }
    projectile(line.getLatLngs(), color, 1400);
    const hit = L.marker([f.dst_lat, f.dst_lon], { interactive: false, keyboard: false,
      icon: L.divIcon({ className: "pulse pulse-late", html: "", iconSize: [22, 22] }) }).addTo(S.fx);
    const he = hit.getElement(); if (he) he.style.setProperty("--c", color);
    setTimeout(() => { line.remove(); S.anim--; }, 4000);
    setTimeout(() => { hit.remove(); S.anim--; }, 3800);
  }

  async function loadFlows() {
    try {
      const d = await api("/api/flows?minutes=60&limit=1500");
      S.arcTotals = d.types || {};
      S.cpToday = d.checkpoint_today;
      renderArcLegend();
      renderExploits(d.exploits || [], d.ai_attacks || []);
      loadMyExploits();
      for (const f of d.flows) if (f.source === "greynoise_map") addSensor(f);
      S.recentFlows = d.flows;
      updateTop(d.flows);
      return d.flows;
    } catch (_) { return []; }
  }

  function tickerAdd(ev) {
    if (ev.what) {   // pre-formatted (sensor flows)
      const list = $("tk-list"); if (!list) return;
      const li = el("li", { title: "Click for details" }, el("i", { style: "background:" + ev.color }),
        el("span", { class: "tk-t" }, new Date(ev.ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false })),
        el("span", { class: "tk-ip" }, ev.ip), el("span", { class: "tk-what" }, ...(ev.ai ? [el("span", { class: "badge b-ai" }, "AI target: " + ev.ai)] : []), ev.what));
      if (ev.flow) li.addEventListener("click", () => showArcDetail(ev.flow));
      list.prepend(li);
      while (list.children.length > 6) list.lastChild.remove();
      return;
    }
    const list = $("tk-list"); if (!list) return;
    const where = ev.country ? " (" + ev.country + ")" : "";
    const what = ev.doing || ((CAT[ev.category] || ev.category) + (ev.port ? " :" + ev.port : "") + (ev.malware ? " · " + ev.malware : ""));
    const how = ev.observation_type === "direct_observation" ? "observed" : "reported by " + srcName(ev.source);
    const li = el("li", {}, el("i", { style: "background:" + (COLOR[ev.category] || "#8b949e") }),
      el("span", { class: "tk-t" }, new Date(ev.ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false })),
      el("span", { class: "tk-ip" }, ev.ip + where), el("span", { class: "tk-what" }, what + " · " + how));
    li.addEventListener("click", () => openDetail(ev.ip));
    list.prepend(li);
    while (list.children.length > 6) list.lastChild.remove();
  }

  async function setReplay(on) {
    S.replay = on;
    try { localStorage.setItem("gti.replay2", on ? "1" : "0"); } catch (_) {}
    clearTimeout(S.replayTimer); clearTimeout(S.flowTimer);
    $("tk-mode").textContent = on ? "REPLAY · looping recent history" : "LIVE";
    $("tk-mode").classList.toggle("chip-replay", on);
    $("tk-replay").textContent = on ? "Back to live" : "Replay";
    $("tk-note").textContent = on ? "Replay loops real stored data at ~1 item/s: IP listings from the last 24 h and attack arcs from the last hour. Times shown are when each item was recorded." : "";
    if (!on) return;
    let evs = [];
    try { evs = (await api("/api/events?limit=500")).events.filter((e) => e.ts > Date.now() / 1000 - 86400 && e.lat != null); }
    catch (_) { return; }
    let flows = await loadFlows();
    if (!evs.length && !flows.length) { $("tk-mode").textContent = "REPLAY · nothing in the last 24h"; return; }
    // Items from one fetch share a timestamp and arrive in the provider's (often numeric) order.
    // Their relative order carries no meaning, so shuffle within equal timestamps; chronology is kept.
    const order = (a) => a.map((e) => [e.ts, Math.random(), e]).sort((x, y) => x[0] - y[0] || x[1] - y[1]).map((x) => x[2]);
    evs = order(evs); flows = order(flows);
    // Two independent loops so the (few, high-value) sensor arcs are not drowned out by many IP listings.
    let i = 0, j = 0, refreshAt = Date.now() + 60000;
    const nextIp = () => {
      if (!S.replay) return;
      if (evs.length && S.show.ip) animate(evs[i++ % evs.length]);
      S.replayTimer = setTimeout(nextIp, 700 + Math.random() * 600);
    };
    const nextFlow = async () => {
      if (!S.replay) return;
      if (Date.now() > refreshAt) { refreshAt = Date.now() + 60000; const f = await loadFlows(); if (f.length) flows = order(f); }
      if (flows.length) animateFlow(flows[j++ % flows.length], true);
      S.flowTimer = setTimeout(nextFlow, 450 + Math.random() * 400);
    };
    nextIp(); nextFlow();
  }

  async function openDetail(ip) {
    S.selected = ip;
    const body = $("detail-body"); body.replaceChildren(el("p", { class: "muted" }, "Loading " + ip + "…"));
    $("detail").classList.remove("hidden");
    let d;
    try { d = await api("/api/ip/" + encodeURIComponent(ip)); } catch (e) { body.replaceChildren(el("p", { class: "err" }, e.message)); return; }
    if (S.selected !== ip) return; // a newer selection won
    const g = d.geo || {}, sc = d.score;
    const m = S.markers.get(ip);
    if (m) { highlight(ip); S.map.panTo(m.getLatLng()); }
    const dl = el("dl", {});
    const row = (k, v) => dl.append(el("dt", {}, k), el("dd", {}, v == null || v === "" ? "unknown" : v));
    row("Location", [g.city, g.country].filter(Boolean).join(", ") || null);
    row("ASN", g.asn ? "AS" + g.asn : null); row("Network", g.org);
    row("Ports", d.ports.length ? d.ports.join(", ") : "none reported");
    row("Malware", d.malware.length ? d.malware.join(", ") : "none reported");
    const nInd = sc.independent != null ? sc.independent : sc.breakdown.length;
    row("Confidence", sc.confidence + " (" + nInd + " independent source" + (nInd === 1 ? "" : "s") + ")");
    const ind = el("table", { class: "tbl small" }, el("thead", {}, el("tr", {}, el("th", {}, "Source"), el("th", {}, "Category"), el("th", {}, "Last listed"), el("th", {}, "Status"))));
    const tb = el("tbody", {});
    for (const r of d.indicators) {
      const obs = r.observation_type === "direct_observation";
      tb.append(el("tr", {}, el("td", {}, r.source_name + (obs ? " (observed)" : " (reported)")),
        el("td", {}, el("i", { class: "dot", style: "background:" + (COLOR[r.category] || "#8b949e") }), " ", CAT[r.category] || r.category),
        el("td", {}, ago(r.last_seen)),
        el("td", {}, obs ? r.hits + " hit" + (r.hits === 1 ? "" : "s") : r.active ? "listed" : "no longer listed")));
    }
    ind.append(tb);
    const how = el("p", { class: "muted small" }, "Score = combined source weights (" +
      sc.breakdown.map((b) => srcName(b.source) + (b.category && /^(local|remote)_sensor/.test(b.source) ? " \u00b7 " + (CAT[b.category] || b.category) : "") + " " + b.weight +
        (b.bonus ? " (+" + b.bonus + " for repeats)" : "") + (b.counted_at && b.counted_at !== "full" ? " (counted at " + b.counted_at + ": overlaps another source)" : "")).join(", ") +
      ") \u00d7 recency " + sc.recency_factor + ". See docs/SCORING.md.");
    // what the evidence says this IP does: each line names its source and whether it was observed or reported
    const act = el("ul", { class: "act-list" });
    for (const a of d.activity) {
      act.append(el("li", {}, el("span", { class: "badge " + (a.kind === "observed" ? "b-obs" : "b-rep") }, a.kind === "observed" ? "Observed here" : "Reported"),
        " ", a.what, el("span", { class: "muted small" }, " (" + srcName(a.source) + ")")));
    }
    if (!d.activity.length) act.append(el("li", { class: "muted" }, "The listing gives no detail beyond its category."));
    const ports = d.port_info.filter((p) => p.service);
    const portBox = ports.length ? [el("h4", {}, "Ports involved"), el("ul", { class: "act-list" }, ...ports.map((p) =>
      el("li", {}, el("b", {}, p.port + " " + p.service), ": attempts on this port usually aim at " + p.usual_aim + ".")))] : [];
    const abBox = el("div", { id: "ab-box" });
    const lkBoxes = ["internetdb", "greynoise", "rdap"].map((id) => [id, el("div", { class: "lk-box" })]);
    const hostBox = el("div", { id: "host-box" }, el("p", { class: "muted small" }, "Looking up host details…"));
    body.replaceChildren(
      el("h3", {}, d.ip), el("span", { class: "score " + scoreClass(sc.score) }, "Score " + sc.score),
      dl, hostBox, el("h4", {}, "What this IP is doing"), act, ...portBox, ...lkBoxes.map((x) => x[1]), abBox,
      el("p", { class: "note" }, d.evidence_note), el("h4", {}, "Intelligence sources"), el("div", { style: "overflow-x:auto" }, ind), how);
    loadHost(ip, hostBox);
    for (const [id, box] of lkBoxes) loadLookup(ip, id, box);
    loadAbuse(ip, abBox, d.abuseipdb_lookup);
  }

  // free per-IP lookups (Shodan InternetDB, GreyNoise Community, RDAP), each labelled with its source
  async function loadLookup(ip, id, box) {
    const TITLE = { internetdb: "Exposed services (Shodan InternetDB)", greynoise: "Internet scanning (GreyNoise)", rdap: "Registry record (RDAP / WHOIS)" };
    box.replaceChildren(el("h4", {}, TITLE[id]), el("p", { class: "muted small" }, "Looking up…"));
    let d;
    try { d = await api("/api/ip/" + encodeURIComponent(ip) + "/lookup/" + id); }
    catch (e) { if (S.selected === ip) box.replaceChildren(el("h4", {}, TITLE[id]), el("p", { class: "err small" }, e.message)); return; }
    if (S.selected !== ip) return;
    if (!d.available) { box.replaceChildren(el("h4", {}, TITLE[id]), el("p", { class: "muted small" }, d.reason)); return; }
    const parts = [el("h4", {}, TITLE[id])];
    if (d.error) parts.push(el("p", { class: "err small" }, d.error + " (showing the saved result)"));
    const dl = el("dl", {});
    const row = (k, v) => { if (v != null && v !== "" && !(Array.isArray(v) && !v.length)) dl.append(el("dt", {}, k), el("dd", {}, ...(Array.isArray(v) ? v : [String(v)]))); };
    const chips = (xs, cls) => xs.map((x) => el("span", { class: "badge" + (cls ? " " + cls : "") }, x));
    if (id === "internetdb") {
      if (!d.found) parts.push(el("p", { class: "muted small" }, "Shodan has no record of open services on this IP (nothing exposed, or not scanned recently)."));
      else {
        row("Open ports", chips(d.ports.map((p) => { const s = (PORT_NAMES[p] || ""); return p + (s ? " " + s : ""); })));
        row("Software", chips(d.cpes.map((c) => c.replace(/^cpe:\/[aho]:/, "").replace(/:/g, " "))));
        const kevIds = new Set((d.kev || []).map((e) => e.cve));
        row("Known CVEs", d.vulns.length ? [el("span", { class: "ex-cve" }, d.vulns.length + ": "), d.vulns.filter((v) => !kevIds.has(v)).slice(0, 25).join(", ") + (d.vulns.length - kevIds.size > 25 ? " …" : "")] : null);
        if (kevIds.size) row("Exploited in the wild", cveChips([...kevIds], d.kev).flatMap((x, i) => (i ? [" ", x] : [x])));
        row("Tags", chips(d.tags)); row("Hostnames", d.hostnames.join(", "));
        parts.push(dl, el("p", { class: "muted small" }, "What Shodan's own scans found listening on this host. Known CVEs are matched from software versions, not confirmed exploits." +
          (kevIds.size ? " \u201cExploited in the wild\u201d lists those of them on CISA\u2019s Known Exploited Vulnerabilities catalog: attackers use them, so patch these first." : "")));
      }
    } else if (id === "greynoise") {
      if (!d.found) parts.push(el("p", { class: "muted small" }, (d.message || "Not seen scanning the internet") + ". It is not a known mass scanner, so its activity is more targeted or low-volume."));
      else {
        row("Classification", el("span", { class: "badge " + (d.classification === "malicious" ? "b-obs" : d.classification === "benign" ? "b-rep" : "") }, d.classification || "unknown"));
        row("Name / actor", d.name && d.name !== "unknown" ? d.name : null);
        row("Mass-scanning the internet", d.noise ? "yes" : "no");
        row("Known business service", d.riot ? "yes (common service, e.g. a CDN or cloud provider)" : null);
        row("Last seen", d.last_seen);
        parts.push(dl);
      }
    } else if (id === "rdap") {
      if (!d.found) parts.push(el("p", { class: "muted small" }, "No registry record returned."));
      else {
        row("Network", [d.name, d.handle && d.handle !== d.name ? "(" + d.handle + ")" : ""].filter(Boolean).join(" "));
        row("Range", (d.cidrs.length ? d.cidrs.join(", ") : d.range));
        row("Organisation", d.org ? d.org.name : null); row("Address", d.org ? d.org.address : null);
        row("Country", d.country); row("Registry", d.registry); row("Type", d.type);
        row("Registered", d.registered ? new Date(d.registered).toLocaleDateString() : null);
        row("Last changed", d.last_changed ? new Date(d.last_changed).toLocaleDateString() : null);
        row("Abuse contact", d.abuse ? d.abuse.email : null);
        parts.push(dl);
        if (d.remarks.length) parts.push(el("p", { class: "muted small" }, d.remarks.join(" · ")));
      }
    }
    parts.push(el("p", { class: "muted small" }, (d.cached ? "Saved lookup from " + new Date(d.fetched_at * 1000).toLocaleString() : "Fetched just now") + " · " + d.provider_name));
    box.replaceChildren(...parts);
  }

  async function loadHost(ip, box) {
    let h;
    try { h = await api("/api/ip/" + encodeURIComponent(ip) + "/host"); }
    catch (e) { if (S.selected === ip) box.replaceChildren(el("p", { class: "err small" }, e.message)); return; }
    if (S.selected !== ip) return;
    const dl = el("dl", {});
    const row = (k, v, note) => { if (v == null || v === "") return;
      dl.append(el("dt", {}, k), el("dd", {}, String(v), ...(note ? [" ", el("span", { class: "muted small" }, note)] : []))); };
    const rd = h.reverse_dns || {};
    if (rd.hostname) row("Hostname", rd.hostname, rd.confirmed ? "(verified: resolves back to this IP)" : "(not verified: set by the network owner, may be misleading)");
    else row("Hostname", rd.timeout ? "lookup timed out" : "none (no reverse DNS)");
    row("Region", [h.region, h.country_name || h.country, h.continent].filter(Boolean).join(", "));
    row("Network block", h.asn_block, "(announced route, per DB-IP)");
    if (h.city_block && h.city_block !== h.asn_block) row("Location block", h.city_block);
    row("Network type", h.network_kind === "hosting" ? "Hosting / cloud provider" : null, "(guessed from the operator's name: likely a rented server, not a home connection)");
    row("IP version", "IPv" + h.version);
    row("In this database", "first " + new Date(h.first_seen * 1000).toLocaleString() + ", last " + new Date(h.last_seen * 1000).toLocaleString());
    if (h.listed_in_same_24 != null) row("Same /24", h.listed_in_same_24 + " other listed IP" + (h.listed_in_same_24 === 1 ? "" : "s"));
    if (h.listed_in_same_asn != null) row("Same network (AS" + h.asn + ")", h.listed_in_same_asn.toLocaleString() + " other listed IP" + (h.listed_in_same_asn === 1 ? "" : "s"));
    box.replaceChildren(el("h4", {}, "Host"), dl);
  }

  async function loadAbuse(ip, box, enabled) {
    if (!enabled) {
      box.replaceChildren(el("p", { class: "muted small" }, "For what other users reported this IP doing (brute-force, port scans, web attacks, with their notes), add an AbuseIPDB key on the Sources page."));
      return;
    }
    box.replaceChildren(el("h4", {}, "AbuseIPDB reports"), el("p", { class: "muted small" }, "Looking up…"));
    let a;
    try { a = await api("/api/ip/" + encodeURIComponent(ip) + "/abuseipdb"); }
    catch (e) { if (S.selected === ip) box.replaceChildren(el("h4", {}, "AbuseIPDB reports"), el("p", { class: "err small" }, e.message)); return; }
    if (S.selected !== ip) return;
    if (!a.available) { box.replaceChildren(el("p", { class: "muted small" }, a.reason)); return; }
    const parts = [el("h4", {}, "AbuseIPDB reports (last 90 days)")];
    if (a.error) parts.push(el("p", { class: "err small" }, a.error + " (showing the saved result)"));
    const dl = el("dl", {});
    const row = (k, v) => { if (v != null && v !== "") dl.append(el("dt", {}, k), el("dd", {}, String(v))); };
    row("Reports", a.total_reports != null ? a.total_reports + " from " + a.distinct_reporters + " reporters" : null);
    row("Confidence", a.confidence != null ? a.confidence + "%" : null);
    row("Last reported", a.last_reported ? new Date(a.last_reported).toLocaleString() : null);
    row("Network type", a.usage_type); row("ISP", a.isp); row("Domain", a.domain);
    if (a.is_tor) row("Tor", "Tor exit node");
    parts.push(dl);
    if (a.categories.length) {
      parts.push(el("div", { class: "muted small" }, "Reported for:"),
        el("div", { class: "badges" }, ...a.categories.map((c) => el("span", { class: "badge" }, c.label + " ×" + c.reports))));
    }
    if (a.recent_comments.length) {
      parts.push(el("div", { class: "muted small" }, "Recent reporter notes (written by other users, unverified):"));
      const ul = el("ul", { class: "act-list comments" });
      for (const c of a.recent_comments) ul.append(el("li", {}, el("span", { class: "muted small" }, (c.at ? new Date(c.at).toLocaleDateString() + " · " : "") + c.categories.join(", ")), el("div", { class: "cmt" }, c.text)));
      parts.push(ul);
    }
    parts.push(el("p", { class: "muted small" }, (a.cached ? "Saved lookup from " + new Date(a.fetched_at * 1000).toLocaleString() : "Fetched just now") + ". Reports are claims by AbuseIPDB users, not proof."));
    box.replaceChildren(...parts);
  }

  // ---------------- live feed ----------------
  // Two streams: IP listings (each IP can be investigated) and attacks from the threat maps (no IPs published,
  // but named: exploit + CVE, botnet, scanner, MITRE tactic). Same wording as the map ticker.
  const FEED_HEAD = {
    ips: ["Time", "IP", "Country", "Category", "What it's doing", "Source"],
    attacks: ["Time", "From \u2192 to", "Type", "Attack / exploit", "Count", "Source"],
  };
  const FEED_NOTE = {
    ips: "New listings from IP reputation feeds and this machine's own logs. Reported listings are a source's claim, not an attack observed by this system. Click a row to investigate the IP.",
    attacks: "Attacks from the GreyNoise, Check Point and Radware sensor networks (attacker area \u2192 target; these vendors publish no attacker IP addresses, so those rows cannot be investigated) and attacks on this machine seen by its own sensor (with the attacker's IP: click to investigate). Radware times are playback times.",
  };
  const feedKind = () => $("f-kind").value;
  function feedRow(ev, fresh) {
    const obs = ev.observation_type === "direct_observation";
    const tr = el("tr", { class: "click" + (fresh ? " new" : "") },
      el("td", {}, new Date(ev.ts * 1000).toLocaleTimeString()), el("td", { class: "mono" }, ev.ip), el("td", {}, ev.country || "?"),
      el("td", {}, el("i", { class: "dot", style: "background:" + (COLOR[ev.category] || "#8b949e") }), " ", CAT[ev.category] || ev.category),
      el("td", {}, el("span", { class: "badge " + (obs ? "b-obs" : "b-rep") }, obs ? "Observed" : "Reported"), ev.doing || ev.malware || ""),
      el("td", {}, srcName(ev.source)));
    tr.addEventListener("click", () => { show("map"); openDetail(ev.ip); });
    return tr;
  }
  function attackRow(f, fresh) {
    const { srcLabel, label, color } = flowStyle(f);
    const from = f.src_name || countryAt(f.src_lat, f.src_lon) || "Unknown area";
    const same = f.dst_lat === f.src_lat && f.dst_lon === f.src_lon;
    const to = f.dst_name || (same ? null : countryAt(f.dst_lat, f.dst_lon));
    const name = f.attack_name || (f.also_seen && f.also_seen.length ? "Also seen: " + f.also_seen.join(", ") : "");
    const tr = el("tr", { class: "click" + (fresh ? " new" : ""), title: "Click for details" },
      el("td", {}, new Date(f.ts * 1000).toLocaleTimeString()),
      el("td", {}, from + " \u2192 " + (to || "target not disclosed")),
      el("td", {}, el("i", { class: "dot", style: "background:" + color }), " ", label),
      el("td", {}, ...(f.ai_target ? [el("span", { class: "badge b-ai" }, "AI target: " + f.ai_target)] : []),
        name, ...cveChips((f.cves || []).filter((c) => !name.includes(c)), f.kev, 0, " "),
        ...((f.cves || []).filter((c) => name.includes(c)).some((c) => (f.kev || []).some((e) => e.cve === c)) ? [" ", ...kevBadges(f.kev[0])] : [])),
      el("td", {}, f.count.toLocaleString()), el("td", {}, srcLabel));
    tr.addEventListener("click", () => { show("map"); showArcDetail(f); });
    return tr;
  }
  function feedEmpty(text) { $("feed-body").replaceChildren(el("tr", {}, el("td", { colspan: "6", class: "muted" }, text))); }
  const ATTACK_ROWS = 5000;   // the whole last hour in normal conditions (the API returns at most 5,000)
  // attacks view: the threat-map sources (no IPs published) plus this machine's own sensor (real attacker IPs)
  const OBS_SRC = ["local_sensor", "remote_sensors"];     // sources that observe attacks themselves (real attacker IPs)
  const inAttacks = (id) => !!ARC_SRC[id] || OBS_SRC.includes(id);
  function observedAttackRow(ev, fresh) {
    const tr = el("tr", { class: "click" + (fresh ? " new" : "") },
      el("td", {}, new Date(ev.ts * 1000).toLocaleTimeString()),
      el("td", {}, el("span", { class: "mono ip-link" }, ev.ip), (ev.country ? " (" + ev.country + ")" : "") + " \u2192 " + (ev.sensor_id && S.mySensors.get(ev.sensor_id) ? S.mySensors.get(ev.sensor_id).name : ev.sensor_id ? "a sensor" : "this machine")),
      el("td", {}, el("i", { class: "dot", style: "background:" + (COLOR[ev.category] || "#8b949e") }), " ", CAT[ev.category] || ev.category),
      el("td", {}, el("span", { class: "badge b-obs" }, "Observed here"), ev.doing || ""),
      el("td", {}, "1"), el("td", {}, srcName(ev.source)));
    tr.title = "Click to investigate " + ev.ip;
    tr.addEventListener("click", () => { show("map"); openDetail(ev.ip); });
    return tr;
  }
  // One attacker on one of your sensors produces a burst of events (a Mirai bot runs 20+ commands in two seconds).
  // The feed shows such a burst as ONE session row: events from the same IP on the same sensor, less than
  // SESSION_GAP seconds apart. The row summarises the session and expands to every event in order.
  const SESSION_GAP = 300;
  const sessKey = (e) => e.source + "|" + (e.sensor_id || "") + "|" + e.ip;
  const isObserved = (e) => e.observation_type === "direct_observation" || OBS_SRC.includes(e.source);
  function groupSessions(evs) {          // -> groups, each a list of events oldest first
    const open = new Map(), out = [];
    for (const e of [...evs].sort((a, b) => a.ts - b.ts || (a.id || 0) - (b.id || 0))) {
      const k = sessKey(e), g = open.get(k);
      if (g && e.ts - g[g.length - 1].ts <= SESSION_GAP) g.push(e);
      else { const ng = [e]; open.set(k, ng); out.push(ng); }
    }
    return out;
  }
  const plural = (n, word) => n + " " + word + (n > 1 ? "s" : "");
  function sessionSummary(evs) {
    const n = {}, first = {};
    for (const e of evs) { n[e.category] = (n[e.category] || 0) + 1; if (!(e.category in first)) first[e.category] = e; }
    const parts = [];
    const tried = (n.ssh_bruteforce || 0) + (n.telnet_bruteforce || 0);
    if (tried) parts.push(plural(tried, "failed login"));
    if (n.honeypot_access) parts.push("logged in" + (first.honeypot_access.detail ? " as " + first.honeypot_access.detail : ""));
    if (n.honeypot_command) parts.push("ran " + plural(n.honeypot_command, "command"));
    if (n.malware_download) parts.push(plural(n.malware_download, "download"));
    if (n.proxy_abuse) parts.push(plural(n.proxy_abuse, "tunnel attempt"));
    if (n.web_exploit) parts.push(plural(n.web_exploit, "exploit attempt"));
    if (n.web_attack) parts.push(plural(n.web_attack, "web attack"));
    if (n.ai_agent) parts.push("took the AI-agent bait" + (n.ai_agent > 1 ? " " + n.ai_agent + " times" : ""));
    if (n.blocked_connection) parts.push(plural(n.blocked_connection, "blocked connection"));
    const svc = n.ai_agent ? "AI-agent decoy" : n.web_exploit || n.web_attack ? "Web attacks"
      : evs.some((e) => e.port === 23) ? "Telnet session" : evs.some((e) => e.port === 22) ? "SSH session" : "Session";
    return svc + ": " + parts.join(", ");
  }
  function sessionRow(evs, kind, fresh, open) {
    if (evs.length === 1) return kind === "ips" ? feedRow(evs[0], fresh) : observedAttackRow(evs[0], fresh);
    const last = evs[evs.length - 1], cats = [...new Set(evs.map((e) => e.category))], cat = primaryCat(cats);
    const t = (e) => new Date(e.ts * 1000).toLocaleTimeString();
    const list = el("ol", { class: "sess-list" }, ...evs.slice(-300).map((e) =>
      el("li", {}, el("span", { class: "muted" }, t(e) + " "), e.doing || CAT[e.category] || e.category)));
    const det = el("details", { class: "sess" }, el("summary", {}, "Show all " + evs.length + " events"), list);
    if (open) det.open = true;
    det.addEventListener("click", (ev) => ev.stopPropagation());   // expanding is not "investigate this IP"
    const what = el("td", {}, el("span", { class: "badge b-obs" }, kind === "ips" ? "Observed" : "Observed here"), sessionSummary(evs), det);
    const type = el("td", {}, el("i", { class: "dot", style: "background:" + (COLOR[cat] || "#8b949e") }), " ", CAT[cat] || cat,
      cats.length > 1 ? el("span", { class: "muted" }, " +" + (cats.length - 1) + " more") : "");
    const when = el("td", {}, t(last), el("div", { class: "muted small" }, "since " + t(evs[0])));
    const target = last.sensor_id && S.mySensors.get(last.sensor_id) ? S.mySensors.get(last.sensor_id).name : last.sensor_id ? "a sensor" : "this machine";
    const tr = kind === "ips"
      ? el("tr", { class: "click" + (fresh ? " new" : "") }, when, el("td", { class: "mono" }, last.ip), el("td", {}, last.country || "?"),
          type, what, el("td", {}, srcName(last.source)))
      : el("tr", { class: "click" + (fresh ? " new" : "") }, when,
          el("td", {}, el("span", { class: "mono ip-link" }, last.ip), (last.country ? " (" + last.country + ")" : "") + " \u2192 " + target),
          type, what, el("td", {}, String(evs.length)), el("td", {}, srcName(last.source)));
    tr.title = "Click to investigate " + last.ip;
    tr.addEventListener("click", () => { show("map"); openDetail(last.ip); });
    return tr;
  }
  function trackSessions(groups, kind) {   // remember the newest row of each attacker so live events can join it
    S.feedSessions = new Map();
    for (const g of groups) if (g.tr) S.feedSessions.set(sessKey(g[0]), g);
    S.feedSessionKind = kind;
  }
  function pushObserved(ev, kind) {
    if (!S.feedSessions || S.feedSessionKind !== kind) trackSessions([], kind);
    const k = sessKey(ev), g = S.feedSessions.get(k);
    if (g && g.tr && g.tr.isConnected && ev.ts - g[g.length - 1].ts <= SESSION_GAP) {
      g.push(ev);
      const wasOpen = !!(g.tr.querySelector("details.sess") || {}).open;
      g.tr.remove();
      g.tr = sessionRow(g, kind, true, wasOpen);
      feedPush(g.tr);
      return;
    }
    const ng = [ev];
    ng.tr = sessionRow(ng, kind, true);
    S.feedSessions.set(k, ng);
    feedPush(ng.tr);
  }
  function fillSourceSelect() {
    const sel = $("f-source"), cur = sel.value, arcs = feedKind() === "attacks";
    const list = (S.sources || []).filter((s) => (arcs ? inAttacks(s.id) : isIpSrc(s)));
    sel.replaceChildren(el("option", { value: "" }, "All sources"), ...list.map((s) => el("option", { value: s.id }, s.name)));
    sel.value = list.some((s) => s.id === cur) ? cur : "";
  }
  async function loadFeed() {
    const kind = feedKind();
    $("feed-head").replaceChildren(el("tr", {}, ...FEED_HEAD[kind].map((h) => el("th", {}, h))));
    $("feed-head").parentElement.className = "tbl feed-tbl feed-" + kind;
    $("f-note").textContent = FEED_NOTE[kind];
    $("f-next").textContent = "";
    const src = $("f-source").value;
    try {
      if (kind === "ips") {
        showNextUpdates(src);
        // List entries and your sensors' events are loaded separately: a busy honeypot produces hundreds of events a
        // minute and would otherwise push every list entry out of the newest-N window.
        const q = (extra) => { const p = new URLSearchParams(extra); if (src) p.set("source", src); return api("/api/events?" + p); };
        const [rep, obs] = await Promise.all([q({ limit: "200", observed: "false" }), q({ limit: "500", observed: "true" })]);
        if (feedKind() !== kind) return;
        const d = { events: rep.events.concat(obs.events), unhealthy_sources: rep.unhealthy_sources || obs.unhealthy_sources };
        // observed events are grouped per attacker session; reported listings stay one row each; newest first
        const groups = groupSessions(obs.events);
        const items = rep.events.map((e) => ({ ts: e.ts, id: e.id || 0, tr: feedRow(e, false) }))
          .concat(groups.map((g) => { const last = g[g.length - 1]; g.tr = sessionRow(g, "ips", false); return { ts: last.ts, id: last.id || 0, tr: g.tr }; }))
          .sort((a, b) => b.ts - a.ts || b.id - a.id);
        trackSessions(groups, "ips");
        $("feed-body").replaceChildren(...items.map((x) => x.tr));
        if (!d.events.length) feedEmpty("No events yet. Feeds are collected on a schedule; check Sources for status.");
        banner(d.unhealthy_sources);
      } else {
        const since = Date.now() / 1000 - 3600;
        const wantArcs = !src || !!ARC_SRC[src], obsSrc = !src ? OBS_SRC : OBS_SRC.includes(src) ? [src] : [];
        const p = new URLSearchParams({ minutes: "60", limit: "5000" }); if (src && ARC_SRC[src]) p.set("source", src);
        const [d, ...obsRes] = await Promise.all([
          wantArcs ? api("/api/flows?" + p) : Promise.resolve({ flows: [] }),
          ...obsSrc.map((o) => api("/api/events?source=" + o + "&limit=500").catch(() => ({ events: [] })))]);
        const obs = { events: obsRes.flatMap((r) => r.events) };
        if (feedKind() !== kind) return;
        // interleave sources, newest first within each: Radware's per-minute batches would otherwise
        // fill the whole list and hide the other sources. Observed attacks (with IPs) count as one source.
        const per = {};
        for (const f of d.flows) (per[f.source] = per[f.source] || []).push({ f });
        const obsEvents = obs.events.filter((e) => e.ts >= since), groups = groupSessions(obsEvents);
        per.local_sensor = groups.map((g) => ({ g, ts: g[g.length - 1].ts }));
        for (const k in per) per[k].sort((a, b) => (b.ts || b.f.ts) - (a.ts || a.f.ts) || ((b.f || {}).count || 0) - ((a.f || {}).count || 0));
        const lists = Object.values(per), rows = [];
        for (let i = 0; rows.length < ATTACK_ROWS && lists.some((l) => i < l.length); i++)
          for (const l of lists) if (i < l.length && rows.length < ATTACK_ROWS) rows.push(l[i]);
        $("feed-body").replaceChildren(...rows.map((r) => (r.g ? (r.g.tr = sessionRow(r.g, "attacks", false)) : attackRow(r.f, false))));
        trackSessions(groups, "attacks");
        if (!rows.length) feedEmpty("No attacks in the last hour. The sources may be disabled or not yet collected; check Sources.");
        $("f-note").textContent = FEED_NOTE.attacks + " Showing " + rows.length.toLocaleString() + " of " +
          (d.flows.length + per.local_sensor.length).toLocaleString() + " from the last hour" +
          (obsEvents.length > groups.length ? " (your sensors' " + obsEvents.length.toLocaleString() + " events grouped into " +
            plural(groups.length, "attacker session") + ")." : ".");
        banner(d.unhealthy_sources || []);
      }
    } catch (e) { $("f-status").textContent = e.message; }
  }
  // IP listings arrive in bursts when a list is downloaded again: say when each list is next fetched
  async function showNextUpdates(src) {
    let list;
    try { list = (await api("/api/sources")).sources; S.sources = list; } catch (_) { return; }
    if (feedKind() !== "ips") return;
    const t = (s) => new Date(s * 1000).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
    const day = (s) => new Date(s * 1000).toDateString() !== new Date().toDateString() ? " tomorrow" : "";
    const parts = [];
    for (const s of list) {
      if (!isIpSrc(s) || !s.enabled || (src && s.id !== src)) continue;
      if (s.id === "local_sensor") { if (s.status !== "unavailable") parts.push(s.name + ": continuous (checked every minute)"); continue; }
      if (s.next_run == null) continue;
      parts.push(s.name + ": " + (s.next_run <= Date.now() / 1000 + 30 ? "due now" : t(s.next_run) + day(s.next_run)) +
        " (every " + Math.round(s.interval_seconds / 3600) + " h)");
    }
    $("f-next").textContent = parts.length ? "Next list downloads, which bring new listings: " + parts.join(" · ") +
      ". Between downloads this list stays the same." : "";
  }
  function feedPush(row) {
    const body = $("feed-body");
    if (body.firstChild && body.firstChild.children.length === 1) body.replaceChildren();
    body.prepend(row);
    while (body.children.length > (feedKind() === "attacks" ? ATTACK_ROWS : 200)) body.lastChild.remove();
  }
  $("f-source").addEventListener("change", loadFeed);
  $("f-kind").addEventListener("change", () => {
    try { localStorage.setItem("gti.feedKind", feedKind()); } catch (_) {}
    fillSourceSelect(); loadFeed();
  });
  try { const k = localStorage.getItem("gti.feedKind"); if (k && FEED_HEAD[k]) $("f-kind").value = k; } catch (_) {}
  $("f-pause").addEventListener("click", () => {
    S.paused = !S.paused; $("f-pause").textContent = S.paused ? "Resume" : "Pause";
    if (!S.paused) loadFeed();   // catch up on what arrived while paused
    wsStatus();
  });
  function wsStatus(state) {
    if (state) S.wsState = state;
    $("f-status").textContent = (S.paused ? "Paused. " : "") + (S.wsState === "open" ? "Live" : "Disconnected, reconnecting…");
  }
  function connectWS() {
    const ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws");
    S.ws = ws;
    ws.onopen = () => { S.wsRetry = 1000; wsStatus("open"); };
    ws.onmessage = (m) => {
      let msg; try { msg = JSON.parse(m.data); } catch (_) { return; }
      if (msg.type === "flow") {
        // batches are paced over their window (like the providers' own maps) instead of arriving all at once
        const f = msg.flow;
        const arrive = () => {
          animateFlow(f, false);
          if (S.view === "feed" && !S.paused && feedKind() === "attacks" &&
              (!$("f-source").value || $("f-source").value === f.source)) feedPush(attackRow(f, true));
        };
        if (f.delay_ms > 0) setTimeout(arrive, Math.min(f.delay_ms, 60000)); else arrive();
        S.recentFlows = [msg.flow].concat(S.recentFlows || []).filter((f) => f.ts > Date.now() / 1000 - 3600).slice(0, 2000);
        clearTimeout(S.topTimer); S.topTimer = setTimeout(() => updateTop(S.recentFlows), 2000);
        return;
      }
      if (msg.type !== "event") return;
      const ev = msg.event;
      if (S.view === "feed" && !S.paused && (!$("f-source").value || $("f-source").value === ev.source)) {
        if (feedKind() === "ips") { if (isObserved(ev)) pushObserved(ev, "ips"); else feedPush(feedRow(ev, true)); }
        else if (OBS_SRC.includes(ev.source)) pushObserved(ev, "attacks");
      }
      animate(ev);   // live events always animate, also during replay
      if (ev.category === "web_exploit" || ev.category === "web_attack") { clearTimeout(S.myexTimer); S.myexTimer = setTimeout(loadMyExploits, 3000); }
      if (S.view === "map") { clearTimeout(S.mapTimer); S.mapTimer = setTimeout(loadMap, 5000); } // coalesce bursts
    };
    ws.onclose = (e) => {
      wsStatus("closed");
      if (S.ws !== ws || !S.csrf) return;
      if (e.code === 4401) { showAuth(false); return; }
      setTimeout(() => { if (S.csrf) connectWS(); }, S.wsRetry);
      S.wsRetry = Math.min(S.wsRetry * 2, 30000);
    };
  }
  function stopLive() { if (S.ws) { const w = S.ws; S.ws = null; w.close(); } }

  // ---------------- analytics ----------------
  function bars(title, entries, label) {
    const max = Math.max(1, ...entries.map((e) => e[1]));
    const c = el("div", { class: "card wide" }, el("h3", {}, title));
    if (!entries.length) c.append(el("p", { class: "muted" }, "No data yet."));
    for (const [k, v] of entries) c.append(el("div", { class: "bar" }, el("span", { title: label(k) }, label(k)),
      el("div", { class: "fill", style: "width:" + (100 * v / max).toFixed(1) + "%" }), el("span", {}, v.toLocaleString())));
    return c;
  }
  async function loadAnalytics() {
    const box = $("analytics");
    try {
      const d = await api("/api/stats");
      box.replaceChildren(
        el("div", { class: "grid" },
          el("div", { class: "card wide" }, el("div", { class: "muted" }, "Unique listed IPs"), el("div", { class: "stat" }, d.unique_ips.toLocaleString())),
          el("div", { class: "card wide" }, el("div", { class: "muted" }, "New listings, last 24h (capped per run)"), el("div", { class: "stat" }, d.events_24h.toLocaleString()))),
        el("p", { class: "muted small" }, d.note),
        el("div", { class: "grid" },
          bars("By source", Object.entries(d.by_source).sort((a, b) => b[1] - a[1]), srcName),
          bars("By category", Object.entries(d.by_category).sort((a, b) => b[1] - a[1]), (k) => CAT[k] || k),
          bars("Top countries", d.top_countries.map((x) => [x.country, x.count]), (k) => (k === "??" ? "Unknown" : k))));
    } catch (e) { box.replaceChildren(el("p", { class: "err" }, e.message)); }
  }

  // ---------------- sources ----------------
  async function refreshSourceList() {
    const d = await api("/api/sources"); S.sources = d.sources;
    {   // the map's filter applies to IP dots only: arc sources have their own legend toggles
      const sel = $("m-source"), cur = sel.value;
      sel.replaceChildren(el("option", { value: "" }, "All sources"), ...d.sources.filter(isIpSrc).map((s) => el("option", { value: s.id }, s.name)));
      sel.value = cur;
    }
    fillSourceSelect();
    renderLayers();
    return d.sources;
  }
  async function loadSources() {
    const box = $("sources");
    let list;
    try { list = await refreshSourceList(); } catch (e) { box.replaceChildren(el("p", { class: "err" }, e.message)); return; }
    box.replaceChildren(el("p", { class: "muted small" }, "All sources are third-party reputation lists. Weights feed the threat score (docs/SCORING.md)."));
    for (const s of list) {
      const msg = el("p", { class: "small", role: "status" });
      const toggle = el("button", {}, s.enabled ? "Disable" : "Enable");
      toggle.addEventListener("click", async () => {
        try { await api("/api/sources/" + s.id, { method: "PUT", body: { enabled: !s.enabled } }); loadSources(); }
        catch (e) { msg.textContent = e.message; msg.className = "small err"; }
      });
      const refresh = el("button", { class: "ghost" }, "Fetch now");
      refresh.addEventListener("click", async () => {
        refresh.disabled = true; msg.textContent = "Fetching…"; msg.className = "small";
        try { const r = await api("/api/sources/" + s.id + "/refresh", { method: "POST" });
          msg.textContent = r.ok ? "Fetched " + r.count + " records, " + r.new_events + " new." : "Failed: " + r.error; if (r.ok) setTimeout(loadSources, 800); }
        catch (e) { msg.textContent = e.message; msg.className = "small err"; }
        refresh.disabled = false;
      });
      if (!s.enabled) refresh.disabled = true;
      const card = el("div", { class: "card wide src" },
        el("div", { class: "row" }, el("strong", {}, s.name), el("span", { class: "pill st-" + s.status }, s.status.replace("_", " ")),
          s.requires_key ? el("span", { class: "pill" }, s.key_from ? "Uses the " + s.key_from + " key" : "API key required") : el("span", { class: "pill" }, "No key needed")),
        el("p", { class: "muted small" }, s.description),
        el("p", { class: "small" }, "Last success: " + fmtTime(s.last_success) + " (" + ago(s.last_success) + ") · records: " + s.record_count +
          " · every " + Math.round(s.interval_seconds / 3600) + "h · weight " + s.weight),
        s.last_error ? el("p", { class: "small err" }, "Last error: " + s.last_error) : null,
        s.note ? el("p", { class: "small muted" }, "Note: " + s.note) : null,
        el("div", { class: "row" }, toggle, refresh), msg);
      if (s.requires_key) {
        const inp = el("input", { type: "password", autocomplete: "off", placeholder: s.has_key ? "Key saved (hidden). Enter a new key to replace" : "Paste API key" });
        const save = el("button", {}, "Save key");
        const clear = el("button", { class: "ghost" }, "Remove key");
        save.addEventListener("click", async () => {
          if (!inp.value.trim()) { msg.textContent = "Enter a key first"; return; }
          try { await api("/api/sources/" + s.id, { method: "PUT", body: { api_key: inp.value.trim() } }); inp.value = ""; loadSources(); }
          catch (e) { msg.textContent = e.message; msg.className = "small err"; }
        });
        clear.addEventListener("click", async () => { try { await api("/api/sources/" + s.id, { method: "PUT", body: { api_key: "" } }); loadSources(); } catch (e) { msg.textContent = e.message; } });
        card.append(el("div", { class: "row" }, inp, save, s.has_key ? clear : null));
      }
      box.append(card);
    }
  }

  // ---------------- settings ----------------
  // ---------------- updates (performed by the root updater on the server) ----------------
  const UPD_UPLOAD = /^global-threat-intel-(\d+\.\d+\.\d+)(-offline)?\.tar\.gz(\.sha256)?$/;
  function updBox(cls, ico, head, sub) {
    const box = $("u-box"); if (!box) return;
    box.className = "upd-box " + cls;
    $("u-ico").textContent = ico; $("u-head").textContent = head; $("u-sub").textContent = sub || "";
  }
  function renderUpdate(u) {
    S.update = u;
    const st = u.status || {};
    const when = st.checked_at ? " Checked " + new Date(st.checked_at * 1000).toLocaleString() + "." : "";
    const avail = u.supported && st.state === "available" && st.latest;
    if ($("u-ver")) {
      $("u-ver").textContent = "v" + u.installed;
      if (!u.supported) updBox("upd-grey", "i", "Updates run on the installed server", u.note);
      else if (u.request_pending || st.state === "checking") updBox("upd-blue", "", "Working…", st.state === "checking" ? st.message : "Request sent to the updater.");
      else if (st.state === "installing") updBox("upd-blue", "", "Installing v" + (st.latest || "") + "…", st.message);
      else if (st.state === "up_to_date") updBox("upd-green", "✓", "You're up to date", st.message + when);
      else if (st.state === "available") updBox("upd-amber", "↑", "Update available: v" + st.latest, st.message + when);
      else if (st.state === "installed") updBox("upd-green", "✓", "Updated", st.message + when);
      else if (st.state === "failed") updBox("upd-red", "✕", "Update failed", st.message + when);
      else if (st.state === "error") updBox("upd-red", "!", "Couldn't check for updates", st.message + when);
      else if (st.state === "off") updBox("upd-grey", "–", "Automatic checks are off", "Press Check again to check now." + when);
      else updBox("upd-grey", "?", "Not checked yet", "Press Check again to look for a newer release.");
      const busy = !u.supported || u.request_pending || st.state === "installing" || st.state === "checking";
      $("u-check").disabled = busy; $("u-drop").classList.toggle("disabled", busy);
      $("u-install").classList.toggle("hidden", !avail);
      if (avail) $("u-install").textContent = "Update now to v" + st.latest;
      const notes = $("u-notes");
      notes.classList.toggle("hidden", !(st.release_url && st.latest));
      if (st.release_url) { notes.href = st.release_url; notes.textContent = "Release notes for v" + st.latest; }
      if (document.activeElement !== $("s-au")) $("s-au").value = String(u.mode);
    }
    const note = $("upd-note");
    note.classList.toggle("hidden", !avail);
    if (avail) note.textContent = "Update available: v" + st.latest;
  }
  async function loadUpdate() {
    try { renderUpdate(await api("/api/update")); } catch (_) {}
  }
  async function loadUpdateLog() {
    try { const d = await api("/api/update/log"); $("u-log").textContent = d.log || "No update has run yet."; } catch (_) {}
  }
  // follow the updater until it reports back (the dashboard restarts during an install)
  async function followUpdate(kind) {
    const m = $("u-msg"); m.className = "small";
    const started = Date.now(), before = (S.update && S.update.status && S.update.status.checked_at) || 0;
    const limit = kind === "check" ? 90000 : 15 * 60000;
    while (Date.now() - started < limit) {
      await new Promise((r) => setTimeout(r, 2500));
      let u;
      try { u = await api("/api/update"); } catch (_) {
        updBox("upd-blue", "", "Installing…", "The dashboard is restarting on the new version…");
        continue;
      }
      if (u.installed !== S.version) {
        updBox("upd-green", "✓", "Updated to v" + u.installed, "Reloading…");
        setTimeout(() => location.reload(), 2500); return;
      }
      renderUpdate(u);
      if ($("u-logbox").open) loadUpdateLog();
      const st = u.status || {};
      if (u.request_pending || st.state === "installing" || st.state === "checking") continue;
      if ((st.checked_at || 0) > before) { m.textContent = ""; loadUpdateLog(); return; }
    }
    m.textContent = "No answer from the updater yet. On the server: sudo gti auto-update --check"; m.className = "small err";
  }
  async function requestUpdate(action, msg) {
    const m = $("u-msg"); m.className = "small"; m.textContent = msg;
    try { renderUpdate(await api("/api/update/" + action, { method: "POST", body: {} })); m.textContent = ""; followUpdate(action); }
    catch (e) { m.textContent = e.message; m.className = "small err"; }
  }
  $("u-check").addEventListener("click", () => requestUpdate("check", "Checking GitHub…"));
  $("u-install").addEventListener("click", () => {
    const v = S.update && S.update.status && S.update.status.latest;
    if (confirm("Install v" + v + " now?\n\nThe database is backed up first. The dashboard restarts for a few seconds, and the previous version is restored automatically if anything fails."))
      requestUpdate("install", "Update requested…");
  });
  $("s-au").addEventListener("change", async () => {
    const m = $("u-msg"); m.className = "small";
    try { await api("/api/settings", { method: "PUT", body: { auto_update: parseInt($("s-au").value, 10) } }); m.textContent = "Saved: " + $("s-au").selectedOptions[0].textContent + "."; loadUpdate(); }
    catch (e) { m.textContent = e.message; m.className = "small err"; }
  });
  $("u-logbox").addEventListener("toggle", () => { if ($("u-logbox").open) loadUpdateLog(); });
  // manual update file: the release package (+ optional .sha256), uploaded to the server, verified by the root updater
  async function uploadUpdate(files) {
    const m = $("u-msg"); m.className = "small";
    if (!S.update || !S.update.supported) { m.textContent = "Updates run on the installed server."; m.className = "small err"; return; }
    const list = [...files];
    const pkg = list.find((f) => UPD_UPLOAD.test(f.name) && !f.name.endsWith(".sha256"));
    const sum = list.find((f) => UPD_UPLOAD.test(f.name) && f.name.endsWith(".sha256"));
    const bad = list.filter((f) => !UPD_UPLOAD.test(f.name));
    if (!pkg) { m.textContent = (bad.length ? "Not a release package: " + bad.map((f) => f.name).join(", ") + ". " : "") + "Choose global-threat-intel-<version>.tar.gz (and optionally its .sha256)."; m.className = "small err"; return; }
    const ver = pkg.name.match(UPD_UPLOAD)[1];
    if (!confirm("Install v" + ver + " from " + pkg.name + (sum ? " (with " + sum.name + ")" : "") + "?\n\nThe server checks it against the checksum published on GitHub for v" + ver + (sum ? ", or against your .sha256 if that version is not on GitHub" : "") + ". The database is backed up first, and the previous version is restored automatically if anything fails.")) return;
    const put = async (f) => {
      const r = await fetch("/api/update/upload/" + encodeURIComponent(f.name), { method: "PUT", body: f, credentials: "same-origin",
        headers: { "x-csrf-token": S.csrf, "content-type": "application/octet-stream" } });
      if (!r.ok) { let d = r.statusText; try { d = (await r.json()).detail || d; } catch (_) {} throw new Error(d); }
    };
    try {
      m.textContent = "Uploading " + pkg.name + " (" + (pkg.size / 1048576).toFixed(1) + " MB)…";
      await put(pkg);
      if (sum) await put(sum);
      await requestUpdate("upload", "Uploaded. The updater is verifying the package…");
    } catch (e) { m.textContent = "Upload failed: " + e.message; m.className = "small err"; }
  }
  $("u-file").addEventListener("change", (e) => { uploadUpdate(e.target.files); e.target.value = ""; });
  $("u-drop").addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); $("u-file").click(); } });
  for (const ev of ["dragenter", "dragover"]) $("u-drop").addEventListener(ev, (e) => { e.preventDefault(); $("u-drop").classList.add("over"); });
  for (const ev of ["dragleave", "drop"]) $("u-drop").addEventListener(ev, () => $("u-drop").classList.remove("over"));
  $("u-drop").addEventListener("drop", (e) => { e.preventDefault(); if (e.dataTransfer && e.dataTransfer.files.length) uploadUpdate(e.dataTransfer.files); });
  $("upd-note").addEventListener("click", () => { S.stab = "updates"; show("settings"); });

  // ---- settings sub-tabs ----
  function showSettingsTab(t) {
    S.stab = t;
    for (const b of $("s-tabs").children) { const on = b.dataset.stab === t; b.classList.toggle("active", on); b.setAttribute("aria-selected", on); }
    for (const e of document.querySelectorAll("#view-settings [data-stab]")) {
      if (e.parentElement === $("s-tabs")) continue;
      e.classList.toggle("hidden", !e.dataset.stab.split(" ").includes(t));
    }
    if (t === "sensors") { $("sn-ca").classList.toggle("hidden", location.protocol !== "https:"); loadSensors(); }
    if (t === "updates") { loadUpdate(); if ($("u-logbox").open) loadUpdateLog(); }
    try { sessionStorage.setItem("gti.stab", t); } catch (_) {}
  }
  $("s-tabs").addEventListener("click", (e) => { const b = e.target.closest("button[data-stab]"); if (b) showSettingsTab(b.dataset.stab); });

  // ---- remote sensors ----
  const fmtAgo = (t) => (t ? ago(t) : "never");
  async function loadSensors() {
    try {
      const d = await api("/api/sensors");
      S.mySensors = new Map(d.sensors.map((s) => [s.id, s]));
      S.sensorLimit = d.limit;
      drawMySensors();
      renderSensors(d);
    } catch (e) { const m = $("sn-msg"); if (m) { m.textContent = e.message; m.className = "small err"; } }
  }
  function drawMySensors() {
    S.mySensorLayer.clearLayers();
    for (const s of S.mySensors.values()) {
      if (s.lat == null || !s.enabled) continue;
      L.circleMarker([s.lat, s.lon], { radius: 6, color: "#58a6ff", weight: 2, fillColor: "#0d1117", fillOpacity: 1 })
        .bindTooltip(s.name + " (sensor)", { permanent: false }).addTo(S.mySensorLayer);
    }
  }
  function renderSensors(d) {
    const body = $("sn-body"); body.replaceChildren();
    $("sn-empty").classList.toggle("hidden", d.sensors.length > 0);
    $("sn-tbl").classList.toggle("hidden", d.sensors.length === 0);
    const names = { online: "Online", offline: "Offline", never: "Never connected", disabled: "Disabled" };
    for (const s of d.sensors) {
      const act = (label, fn, cls) => { const b = el("button", { type: "button", class: "ghost " + (cls || "") }, label); b.addEventListener("click", fn); return b; };
      body.append(el("tr", {},
        el("td", {}, s.name), el("td", {}, el("span", { class: "sn-st " + s.status }), names[s.status] || s.status),
        el("td", { title: s.last_ip ? "from " + s.last_ip + (s.last_version ? ", agent " + s.last_version : "") : "" }, fmtAgo(s.last_seen)),
        el("td", {}, String(s.events_total)), el("td", {}, s.lat == null ? "not set" : s.lat + ", " + s.lon),
        el("td", { class: "sn-acts" },
          act(s.enabled ? "Disable" : "Enable", () => patchSensor(s.id, { enabled: !s.enabled })),
          act("Edit", () => editSensor(s)),
          act("New token", () => rotateSensor(s)),
          act("Delete", () => deleteSensor(s)))));
    }
    if (d.sensors.length >= d.limit) $("sn-msg").textContent = "Limit of " + d.limit + " sensors reached.";
    if (!d.source_enabled) { $("sn-msg").textContent = "The Remote sensors source is disabled on the Sources page: sensors cannot deliver data until it is enabled."; $("sn-msg").className = "small err"; }
  }
  async function patchSensor(id, body) {
    const m = $("sn-msg"); m.className = "small"; m.textContent = "";
    try { await api("/api/sensors/" + id, { method: "PUT", body }); await loadSensors(); }
    catch (e) { m.textContent = e.message; m.className = "small err"; }
  }
  function editSensor(s) {
    const name = prompt("Sensor name:", s.name); if (name === null) return;
    const loc = prompt("Location as \"latitude, longitude\" (leave empty for none):", s.lat == null ? "" : s.lat + ", " + s.lon); if (loc === null) return;
    const body = { name };
    if (loc.trim() === "") { body.lat = null; body.lon = null; }
    else {
      const p = loc.split(/[,\s]+/).filter(Boolean).map(Number);
      if (p.length !== 2 || p.some(Number.isNaN)) { $("sn-msg").textContent = "Location must be two numbers: latitude, longitude."; $("sn-msg").className = "small err"; return; }
      body.lat = p[0]; body.lon = p[1];
    }
    patchSensor(s.id, body);
  }
  function showNewToken(s, verb) {
    const origin = location.origin;
    $("sn-new-title").textContent = verb + ": " + s.name;
    $("sn-token").value = s.token;
    const https = origin.startsWith("https:");
    $("sn-cmd").textContent = https
      ? ["curl -fsSk -o global-threat-intel-ca.crt " + origin + "/gti-ca.crt",
         "openssl x509 -in global-threat-intel-ca.crt -noout -fingerprint -sha256   # must match: sudo gti https cert (on the server)",
         "curl -fsS --cacert global-threat-intel-ca.crt -O " + origin + "/gti-sensor-agent.py",
         "python3 gti-sensor-agent.py --url " + origin + " --token " + s.token + " --cafile global-threat-intel-ca.crt"].join("\n")
      : "curl -fsSO " + origin + "/gti-sensor-agent.py\npython3 gti-sensor-agent.py --url " + origin + " --token " + s.token;
    $("sn-hint").textContent = https
      ? "The first command fetches this dashboard's own CA certificate without checking it, so compare the fingerprint it prints with \"sudo gti https cert\" on the server before using it. Everything after that is verified. Run the agent under systemd or tmux so it keeps running (see docs/INSTALL.md)."
      : "This dashboard address is plain HTTP, so the token travels unencrypted. Fine on a trusted LAN; enable HTTPS (sudo gti https enable) otherwise. Run the agent under systemd or tmux so it keeps running (see docs/INSTALL.md).";
    $("sn-new").classList.remove("hidden"); $("sn-token").select();
  }
  async function rotateSensor(s) {
    if (!confirm("Create a new token for \"" + s.name + "\"? The old token stops working immediately.")) return;
    const m = $("sn-msg"); m.className = "small"; m.textContent = "";
    try { const r = await api("/api/sensors/" + s.id + "/rotate", { method: "POST", body: {} }); showNewToken(r, "New token"); await loadSensors(); }
    catch (e) { m.textContent = e.message; m.className = "small err"; }
  }
  async function deleteSensor(s) {
    if (!confirm("Delete sensor \"" + s.name + "\"? Its token stops working. Events it already sent stay in the history.")) return;
    const m = $("sn-msg"); m.className = "small"; m.textContent = "";
    try { await api("/api/sensors/" + s.id, { method: "DELETE" }); $("sn-new").classList.add("hidden"); await loadSensors(); }
    catch (e) { m.textContent = e.message; m.className = "small err"; }
  }
  $("sn-form").addEventListener("submit", async (e) => {
    e.preventDefault(); const m = $("sn-msg"); m.className = "small"; m.textContent = "";
    try {
      const lat = $("sn-lat").value.trim(), lon = $("sn-lon").value.trim();
      if ((lat === "") !== (lon === "")) throw new Error("Enter both latitude and longitude, or leave both empty.");
      const body = { name: $("sn-name").value.trim() };
      if (lat !== "") { body.lat = parseFloat(lat); body.lon = parseFloat(lon); }
      const r = await api("/api/sensors", { method: "POST", body });
      $("sn-name").value = ""; $("sn-lat").value = ""; $("sn-lon").value = "";
      showNewToken(r, "Sensor added"); await loadSensors();
    } catch (err) { m.textContent = err.message; m.className = "small err"; }
  });
  $("sn-copy").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText($("sn-cmd").textContent); $("sn-msg").textContent = "Command copied."; }
    catch (_) { $("sn-msg").textContent = "Select the command above and copy it."; }
  });
  $("sn-done").addEventListener("click", () => { $("sn-new").classList.add("hidden"); $("sn-token").value = ""; $("sn-cmd").textContent = ""; });

  async function loadSettings() {
    let t = S.stab || "general";
    try { t = S.stab || sessionStorage.getItem("gti.stab") || "general"; } catch (_) {}
    showSettingsTab(["general", "sensors", "lookups", "updates", "account"].includes(t) ? t : "general");
    try {
      const s = await api("/api/settings"); S.settings = s;
      $("s-au").value = String(s.auto_update);
      for (const [id, k] of [["s-ret", "retention_days"], ["s-pts", "map_max_points"], ["s-min", "min_score_default"]]) {
        $(id).value = s[k]; $(id).min = s.limits[k].min; $(id).max = s.limits[k].max;
      }
      $("s-lat").value = s.home ? s.home.lat : ""; $("s-lon").value = s.home ? s.home.lon : "";
      $("s-label").value = s.home ? s.home.label : "";
      const lk = $("s-lookups"); lk.replaceChildren();
      for (const [id, v] of Object.entries(s.lookups || {})) {
        const cb = el("input", { type: "checkbox", id: "s-lk-" + id }); cb.checked = v.enabled;
        lk.append(el("label", { class: "lg-toggle" }, cb, " " + v.name), el("p", { class: "muted small", style: "margin:0 0 8px 24px" }, v.about));
      }
      const gn = (s.lookups || {}).greynoise || {};
      $("s-gnkey").value = ""; $("s-gnkey").placeholder = gn.has_key ? "Key saved (hidden). Enter a new key to replace" : "Not set";
      $("s-ingest").textContent ="Ingestion limits (set at install time for this hardware, in /etc/global-threat-intel/gti.env): " +
        s.ingest.max_indicators_per_source.toLocaleString() + " IPs per source, " + s.ingest.max_events_per_run + " live-feed events per fetch.";
    } catch (e) { $("s-msg").textContent = e.message; }
  }
  $("settings-form").addEventListener("submit", async (e) => {
    e.preventDefault(); const m = $("s-msg"); m.className = "";
    m.textContent = "";
    try {
      const lat = $("s-lat").value.trim(), lon = $("s-lon").value.trim();
      if ((lat === "") !== (lon === "")) throw new Error("Enter both latitude and longitude, or leave both empty.");
      const home = lat === "" ? null : { lat: parseFloat(lat), lon: parseFloat(lon), label: $("s-label").value.trim() || "This host" };
      const body = { retention_days: parseInt($("s-ret").value, 10),
        map_max_points: parseInt($("s-pts").value, 10), min_score_default: parseInt($("s-min").value, 10), home };
      for (const id of Object.keys((S.settings || {}).lookups || {})) { const cb = $("s-lk-" + id); if (cb) body["lookup_" + id] = cb.checked ? 1 : 0; }
      if ($("s-gnkey").value.trim()) body.greynoise_key = $("s-gnkey").value.trim();
      const s = await api("/api/settings", { method: "PUT", body });
      S.settings = Object.assign(S.settings || {}, s); $("s-gnkey").value = "";
      $("s-gnkey").placeholder = s.lookups && s.lookups.greynoise && s.lookups.greynoise.has_key ? "Key saved (hidden). Enter a new key to replace" : "Not set";
      m.textContent = "Saved."; $("m-min").value = $("s-min").value; setHome(s.home);
    } catch (err) { m.textContent = err.message; m.className = "err"; }
  });
  $("s-locate").addEventListener("click", async () => {
    const m = $("s-msg"); m.className = "";
    try {
      const r = await api("/api/locate-me");
      if (!r.found) { m.textContent = r.reason; return; }
      $("s-lat").value = r.lat; $("s-lon").value = r.lon; $("s-label").value = r.label;
      m.textContent = "Suggested from GeoIP (approximate, city level). Press Save to use it.";
    } catch (err) { m.textContent = err.message; m.className = "err"; }
  });
  $("s-gnkey-clear").addEventListener("click", async () => {
    const m = $("s-msg"); m.className = "";
    try { await api("/api/settings", { method: "PUT", body: { greynoise_key: "" } }); $("s-gnkey").value = "";
      $("s-gnkey").placeholder = "Not set"; m.textContent = "GreyNoise key removed."; }
    catch (err) { m.textContent = err.message; m.className = "err"; }
  });
  $("s-clear").addEventListener("click", () => { $("s-lat").value = ""; $("s-lon").value = ""; $("s-label").value = ""; $("s-msg").textContent = "Press Save to remove the location."; });
  $("pw-form").addEventListener("submit", async (e) => {
    e.preventDefault(); const m = $("p-msg"); m.className = "";
    try { await api("/api/password", { method: "POST", body: { current: $("p-cur").value, new: $("p-new").value } });
      m.textContent = "Password changed. Other sessions were signed out."; $("p-cur").value = ""; $("p-new").value = ""; }
    catch (err) { m.textContent = err.message; m.className = "err"; }
  });

  // ---------------- boot ----------------
  async function start(firstRun) {
    $("auth").classList.add("hidden"); $("main").classList.remove("hidden");
    if (!S.map) initMap();
    try { await refreshSourceList(); } catch (_) {}
    try { await loadSensors(); } catch (_) {}
    try { const s = await api("/api/settings"); $("m-min").value = s.min_score_default; setHome(s.home); } catch (_) {}
    connectWS();
    show(firstRun ? "sources" : "map");
    // live by default (live sources now arrive every few seconds); replay is opt-in and remembered
    let rp = "0"; try { rp = localStorage.getItem("gti.replay2") || "0"; } catch (_) {}
    setReplay(rp === "1");
    // legend totals, top origins/targets and top exploits: loaded now and refreshed each minute
    // (replay refreshes them itself)
    loadUpdate();
    if (!S.updPoll) S.updPoll = setInterval(() => { if (!document.hidden && S.csrf) loadUpdate(); }, 30 * 60000);
    loadFlows();
    if (!S.flowPoll) S.flowPoll = setInterval(() => { if (!S.replay && !document.hidden && S.csrf) loadFlows(); }, 60000);
  }
  (async function boot() {
    try {
      const h = await (await fetch("/api/health")).json();
      S.version = h.version; $("app-ver").textContent = "v" + h.version;
      if (h.setup_required) return showAuth(true);
      const me = await fetch("/api/me", { credentials: "same-origin" });
      if (me.ok) { S.csrf = (await me.json()).csrf; return start(false); }
      showAuth(false);
    } catch (e) { showAuth(false); $("auth-err").textContent = "Cannot reach the server: " + e.message; }
  })();
})();
