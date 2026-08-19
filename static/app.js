"use strict";

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

async function api(path, opts) {
  const r = await fetch(path, opts);
  return r.json();
}

function fmtBytes(n) {
  if (n == null) return "—";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let v = Number(n);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return v.toFixed(v >= 100 ? 0 : 1) + " " + u[i];
}

function fmtTime(epoch) {
  if (!epoch) return "";
  const d = new Date(epoch * 1000);
  return d.toLocaleTimeString("es-ES", { hour12: false }) + "." + String(d.getMilliseconds()).padStart(3, "0");
}

// ---------- tabs ----------

function initTabs() {
  document.querySelectorAll(".tab").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((x) => x.classList.remove("active"));
      document.querySelectorAll(".panel").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      $("tab-" + b.dataset.tab).classList.add("active");
    });
  });
}

// ---------- status ----------

async function loadStatus() {
  try {
    const s = await api("/api/status");
    $("chip-iface").textContent = "iface " + s.iface;
    $("chip-subnet").textContent = s.subnet;
    $("chip-nmap").textContent = "nmap " + (s.nmap_ok ? "✓" : "✗");
    $("chip-nmap").className = "chip " + (s.nmap_ok ? "ok" : "bad");
    $("chip-tshark").textContent = "tshark " + (s.tshark_ok ? "✓" : "✗");
    $("chip-tshark").className = "chip " + (s.tshark_ok ? "ok" : "bad");
    if (!s.can_capture) {
      $("capture-status").textContent = "⚠ captura sin permisos (falta setcap)";
    }
    // interfaces
    const stats = await api("/api/stats");
    const sel = $("cap-iface");
    const cur = sel.value;
    sel.innerHTML = "";
    (stats || []).forEach((st) => {
      if (st.name === "lo") return;
      const o = document.createElement("option");
      o.value = st.name;
      o.textContent = st.name;
      sel.appendChild(o);
    });
    if (cur) sel.value = cur;
    else if (s.iface) sel.value = s.iface;
  } catch (e) { /* ignore */ }
}

// ---------- devices / scan ----------

async function startScan(mode) {
  $("btn-scan-full").disabled = true;
  $("btn-scan-quick").disabled = true;
  $("scan-status").innerHTML = '<span class="spinner"></span> escaneando…';
  await api("/api/scan/start?mode=" + mode);
  pollScan();
}

async function pollScan() {
  const r = await api("/api/scan");
  if (r.running) {
    $("scan-status").innerHTML = '<span class="spinner"></span> escaneando… ' + r.mode;
    setTimeout(pollScan, 1500);
    return;
  }
  $("btn-scan-full").disabled = false;
  $("btn-scan-quick").disabled = false;
  if (r.error) {
    $("scan-status").textContent = "error";
    $("devices-body").innerHTML = '<div class="empty">Error: ' + esc(r.error) + "</div>";
    return;
  }
  const hosts = r.hosts || [];
  $("scan-status").textContent = hosts.length + " dispositivos · " + (r.duration_s || 0).toFixed(1) + "s";
  renderDevices(hosts);
}

function renderDevices(hosts) {
  if (!hosts.length) {
    $("devices-body").innerHTML = '<div class="empty">Sin dispositivos detectados.</div>';
    return;
  }
  $("devices-body").innerHTML = hosts.map((h) => {
    const ports = (h.ports || []).map((p) =>
      '<span class="port">' + p.port + "/" + p.protocol + ' <span class="svc">' + esc(p.service) + "</span>" +
      (p.product ? ' <span class="prod">' + esc(p.product + (p.version ? " " + p.version : "")) + "</span>" : "") + "</span>"
    ).join("");
    return (
      '<div class="card">' +
      '<div class="card-row">' +
      '<span class="state ' + (h.state === "up" ? "up" : "down") + '">' + esc(h.state || "?") + "</span>" +
      '<span class="ip">' + esc(h.ip) + "</span>" +
      (h.hostname ? '<span class="hostname">' + esc(h.hostname) + "</span>" : "") +
      (h.mac ? '<span class="mac">' + esc(h.mac) + "</span>" : "") +
      (h.vendor ? '<span class="vendor">' + esc(h.vendor) + "</span>" : "") +
      "</div>" +
      (ports ? '<div class="ports">' + ports + "</div>" : "") +
      "</div>"
    );
  }).join("");
}

// ---------- traffic / capture ----------

async function startCapture() {
  const iface = $("cap-iface").value;
  const dur = $("cap-duration").value;
  $("btn-capture").disabled = true;
  $("capture-status").innerHTML = '<span class="spinner"></span> capturando en ' + esc(iface) + "…";
  $("traffic-body").innerHTML = "";
  await api("/api/capture/start?iface=" + encodeURIComponent(iface) + "&duration=" + dur);
  pollCapture();
}

async function pollCapture() {
  const r = await api("/api/capture");
  if (r.running) {
    $("capture-status").innerHTML = '<span class="spinner"></span> capturando en ' + esc(r.iface) + "…";
    setTimeout(pollCapture, 1000);
    return;
  }
  $("btn-capture").disabled = false;
  if (r.error) {
    $("capture-status").textContent = "error";
    $("traffic-body").innerHTML = '<div class="empty">' + esc(r.error) + "</div>";
    $("domains-wrap").classList.add("hidden");
    return;
  }
  const events = r.events || [];
  $("capture-status").textContent = events.length + " eventos · " + esc(r.iface) + " · " + r.duration_s + "s";
  renderDomains(r.domains || []);
  renderEvents(events);
}

function renderDomains(domains) {
  if (!domains.length) {
    $("domains-wrap").classList.add("hidden");
    return;
  }
  $("domains-wrap").classList.remove("hidden");
  $("domains-body").innerHTML = domains.map((d) =>
    '<span class="domain"><span class="badge ' + d.kind + '">' + d.kind + "</span> " + esc(d.host) +
    '<span class="count">×' + d.count + "</span></span>"
  ).join("");
}

function renderEvents(events) {
  if (!events.length) {
    $("traffic-body").innerHTML = '<div class="empty">Sin tráfico capturado en la interfaz seleccionada.</div>';
    return;
  }
  const filtered = events.filter((e) => e.kind === "dns" || e.kind === "tls" || e.kind === "http");
  const list = filtered.length ? filtered : events;
  $("traffic-body").innerHTML = list.slice(0, 400).map((e) =>
    '<div class="ev">' +
    '<span class="badge ' + e.kind + '">' + e.kind + "</span>" +
    '<span class="host">' + esc(e.host || e.dst) + "</span>" +
    '<span class="detail">' + esc(e.detail) + "</span>" +
    '<span class="dir">' + esc(e.src || "?") + " → " + esc(e.dst || "?") + "</span>" +
    '<span class="time">' + fmtTime(e.time) + "</span>" +
    "</div>"
  ).join("");
}

// ---------- neighbors ----------

async function loadNeighbors() {
  const n = await api("/api/neighbors");
  if (!n || !n.length) {
    $("neighbors-body").innerHTML = '<div class="empty">Tabla ARP vacía.</div>';
    return;
  }
  $("neighbors-body").innerHTML =
    '<div class="tablewrap"><table><thead><tr><th>IP</th><th>MAC</th><th>Fabricante</th><th>Estado</th></tr></thead><tbody>' +
    n.map((x) =>
      "<tr><td>" + esc(x.ip) + "</td><td>" + esc(x.mac) + "</td><td>" + esc(x.vendor) + "</td><td>" + esc(x.state) + "</td></tr>"
    ).join("") +
    "</tbody></table></div>";
}

// ---------- connections ----------

async function loadConnections() {
  const c = await api("/api/connections");
  if (!c || !c.length) {
    $("connections-body").innerHTML = '<div class="empty">Sin conexiones activas.</div>';
    return;
  }
  const est = c.filter((x) => x.state === "ESTAB");
  $("connections-body").innerHTML =
    '<div class="tablewrap"><table><thead><tr><th>Proto</th><th>Estado</th><th>Local</th><th>Remoto</th><th>Proceso</th></tr></thead><tbody>' +
    est.map((x) =>
      "<tr><td>" + esc(x.proto) + "</td><td>" + esc(x.state) + "</td><td>" + esc(x.local) + "</td><td>" + esc(x.peer) + "</td><td>" + esc(x.process) + "</td></tr>"
    ).join("") +
    "</tbody></table></div>";
}

// ---------- interfaces ----------

async function loadStats() {
  const s = await api("/api/stats");
  if (!s || !s.length) {
    $("stats-body").innerHTML = '<div class="empty">Sin datos.</div>';
    return;
  }
  $("stats-body").innerHTML =
    '<div class="tablewrap"><table><thead><tr><th>Interfaz</th><th>RX bytes</th><th>TX bytes</th><th>RX paquetes</th><th>TX paquetes</th></tr></thead><tbody>' +
    s.filter((x) => x.name !== "lo").map((x) =>
      "<tr><td>" + esc(x.name) + "</td><td class='down'>" + fmtBytes(x.rx_bytes) + "</td><td class='up'>" + fmtBytes(x.tx_bytes) + "</td><td>" + x.rx_pkts.toLocaleString() + "</td><td>" + x.tx_pkts.toLocaleString() + "</td></tr>"
    ).join("") +
    "</tbody></table></div>";
}

// ---------- init ----------

function init() {
  initTabs();
  loadStatus();
  loadNeighbors();
  loadConnections();
  loadStats();

  $("btn-scan-full").addEventListener("click", () => startScan("full"));
  $("btn-scan-quick").addEventListener("click", () => startScan("quick"));
  $("btn-capture").addEventListener("click", startCapture);
  $("btn-refresh-neighbors").addEventListener("click", loadNeighbors);
  $("btn-refresh-connections").addEventListener("click", loadConnections);
  $("btn-refresh-stats").addEventListener("click", loadStats);

  setInterval(() => {
    if ($("tab-neighbors").classList.contains("active")) loadNeighbors();
    if ($("tab-connections").classList.contains("active")) loadConnections();
    if ($("tab-interfaces").classList.contains("active")) loadStats();
  }, 5000);
}

document.addEventListener("DOMContentLoaded", init);
