package com.packetanalyzer.web;

/**
 * Embedded HTML dashboard served on GET /.
 * Chart.js loaded from CDN — browser needs internet access.
 */
public final class DashboardHtml {

  private DashboardHtml() {
  }

  public static final String HTML = """
                  <!DOCTYPE html>
                  <html lang="en">
                  <head>
                  <meta charset="UTF-8">
                  <meta name="viewport" content="width=device-width, initial-scale=1.0">
                  <title>DPI Engine — Network Analysis Dashboard</title>
                  <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
                  <style>
                  *{box-sizing:border-box;margin:0;padding:0}
                  :root{
                    --bg:#060b18;--surface:rgba(255,255,255,.04);--border:rgba(255,255,255,.08);
                    --accent:#00d4ff;--accent2:#7c3aed;--text:#e2e8f0;--dim:#94a3b8;
                    --ok:#22c55e;--err:#ef4444;--warn:#f59e0b;
                  }
                  body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Arial,sans-serif;background:var(--bg);color:var(--text);min-height:100vh}
                  body::before{content:'';position:fixed;inset:0;background:radial-gradient(ellipse 80% 60% at 20% 0%,rgba(0,212,255,.08) 0%,transparent 50%),radial-gradient(ellipse 60% 80% at 80% 100%,rgba(124,58,237,.08) 0%,transparent 50%);pointer-events:none;z-index:0}

                  /* Header */
                  .hdr{position:sticky;top:0;z-index:100;background:rgba(6,11,24,.92);backdrop-filter:blur(20px);border-bottom:1px solid var(--border);padding:0 2rem;height:60px;display:flex;align-items:center;gap:1rem}
                  .hdr-logo{width:34px;height:34px;background:linear-gradient(135deg,var(--accent),var(--accent2));border-radius:8px;display:grid;place-items:center;font-size:17px}
                  .hdr h1{font-size:1.1rem;font-weight:700;background:linear-gradient(90deg,var(--accent),#fff);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
                  .status-badge{margin-left:auto;padding:4px 14px;border-radius:20px;font-size:.75rem;font-weight:700;background:rgba(0,212,255,.1);color:var(--accent);border:1px solid rgba(0,212,255,.25);transition:all .3s}
                  .status-badge.busy{background:rgba(245,158,11,.1);color:var(--warn);border-color:rgba(245,158,11,.3)}
                  .status-badge.error{background:rgba(239,68,68,.1);color:var(--err);border-color:rgba(239,68,68,.3)}
                  .btn-reset{padding:4px 14px;border-radius:20px;font-size:.75rem;font-weight:700;background:rgba(239,68,68,.1);color:#fca5a5;border:1px solid rgba(239,68,68,.25);cursor:pointer;transition:all .3s;margin-left:.5rem}
                  .btn-reset:hover{background:rgba(239,68,68,.22)}

                  /* Layout */
                  .layout{display:grid;grid-template-columns:270px 1fr;min-height:calc(100vh - 60px);position:relative;z-index:1}

                  /* Sidebar */
                  .sidebar{border-right:1px solid var(--border);padding:1.25rem;overflow-y:auto;position:sticky;top:60px;height:calc(100vh - 60px)}
                  .sec-title{font-size:.68rem;font-weight:700;letter-spacing:.1em;text-transform:uppercase;color:var(--dim);margin-bottom:.6rem;margin-top:1.1rem}
                  .sec-title:first-child{margin-top:0}
                  .rule-row{display:flex;gap:.4rem;margin-bottom:.4rem}
                  .rule-row input,.rule-row select{flex:1;background:var(--surface);border:1px solid var(--border);border-radius:6px;padding:6px 10px;color:var(--text);font-size:.8rem;outline:none;transition:border-color .2s}
                  .rule-row input:focus,.rule-row select:focus{border-color:var(--accent)}
      select option{background:#0d1724;color:var(--text)}
                  .btn-add{background:rgba(0,212,255,.15);border:1px solid rgba(0,212,255,.3);color:var(--accent);border-radius:6px;padding:6px 10px;cursor:pointer;font-size:.8rem;font-weight:700;white-space:nowrap;transition:all .2s}
                  .btn-add:hover{background:rgba(0,212,255,.28)}
                  .tags{min-height:28px;padding:3px;background:var(--surface);border-radius:6px;border:1px solid var(--border);display:flex;flex-wrap:wrap;gap:3px}
                  .tag{display:inline-flex;align-items:center;gap:5px;background:rgba(239,68,68,.12);border:1px solid rgba(239,68,68,.22);color:#fca5a5;border-radius:4px;padding:2px 7px;font-size:.72rem}
                  .tag button{background:none;border:none;color:#ef4444;cursor:pointer;font-size:1rem;line-height:1;padding:0}
                  .btn-clear{width:100%;margin-top:1rem;padding:8px;background:rgba(239,68,68,.08);border:1px solid rgba(239,68,68,.2);color:#fca5a5;border-radius:7px;cursor:pointer;font-size:.8rem;font-weight:700;transition:all .2s}
                  .btn-clear:hover{background:rgba(239,68,68,.2)}

                  /* Main */
                  .main{padding:1.5rem;display:flex;flex-direction:column;gap:1.4rem}

                  /* Upload */
                  .upload-zone{border:2px dashed var(--border);border-radius:16px;padding:2.5rem 2rem;text-align:center;cursor:pointer;transition:all .3s;background:var(--surface);position:relative;overflow:hidden}
                  .upload-zone:hover,.upload-zone.over{border-color:var(--accent);background:rgba(0,212,255,.05)}
                  .upload-icon{font-size:2.8rem;margin-bottom:.75rem;display:block;filter:drop-shadow(0 0 16px var(--accent))}
                  .upload-text{font-size:1.05rem;font-weight:600;margin-bottom:.4rem}
                  .upload-sub{font-size:.83rem;color:var(--dim)}
                  .upload-file{position:absolute;inset:0;opacity:0;cursor:pointer}

                  /* Progress */
                  .prog{display:none;background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:1.25rem}
                  .prog.show{display:block}
                  .prog-label{font-size:.85rem;margin-bottom:.6rem;display:flex;justify-content:space-between}
                  .prog-track{height:5px;background:rgba(255,255,255,.07);border-radius:10px;overflow:hidden}
                  .prog-fill{height:100%;background:linear-gradient(90deg,var(--accent),var(--accent2));border-radius:10px;animation:pulse 1.5s infinite}
                  @keyframes pulse{0%,100%{filter:brightness(1)}50%{filter:brightness(1.4)}}

                  /* Stats */
                  .stats-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:1rem}
                  .stat{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:1rem 1.25rem;transition:transform .2s}
                  .stat:hover{transform:translateY(-2px)}
                  .stat-lbl{font-size:.72rem;color:var(--dim);text-transform:uppercase;letter-spacing:.06em;margin-bottom:.4rem}
                  .stat-val{font-size:1.75rem;font-weight:800;background:linear-gradient(135deg,var(--accent),#fff);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
                  .stat-val.green{background:linear-gradient(135deg,var(--ok),#86efac);-webkit-background-clip:text}
                  .stat-val.red{background:linear-gradient(135deg,var(--err),#fca5a5);-webkit-background-clip:text}
                  .stat-sub{font-size:.72rem;color:var(--dim);margin-top:2px}

                  /* Charts */
                  .charts-grid{display:grid;grid-template-columns:1fr 1.6fr;gap:1.4rem}
                  .card{background:var(--surface);border:1px solid var(--border);border-radius:16px;padding:1.4rem}
                  .card-title{font-size:.75rem;font-weight:700;text-transform:uppercase;letter-spacing:.08em;color:var(--dim);margin-bottom:1.1rem}

                  /* Tables */
                  .tbl-wrap{overflow-x:auto}
                  table{width:100%;border-collapse:collapse;font-size:.81rem}
                  th{text-align:left;padding:9px 11px;background:rgba(255,255,255,.025);color:var(--dim);font-weight:700;font-size:.72rem;text-transform:uppercase;letter-spacing:.05em;border-bottom:1px solid var(--border);cursor:pointer;user-select:none;white-space:nowrap}
                  th:hover{color:var(--accent)}
                  td{padding:8px 11px;border-bottom:1px solid rgba(255,255,255,.035);font-family:'Courier New',monospace;white-space:nowrap}
                  tr:last-child td{border-bottom:none}
                  tr:hover td{background:rgba(255,255,255,.02)}
                  .badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:.7rem;font-weight:800;font-family:-apple-system,sans-serif}
                  .ba{background:rgba(34,197,94,.14);color:#86efac}
                  .bb{background:rgba(239,68,68,.14);color:#fca5a5}
                  .bm{background:rgba(239,68,68,.2);color:#fca5a5;border:1px solid rgba(239,68,68,.4)}
                  .be{background:rgba(124,58,237,.15);color:#c4b5fd}

                  /* Search + download */
                  .row-between{display:flex;justify-content:space-between;align-items:center;margin-bottom:1rem;gap:.75rem;flex-wrap:wrap}
                  .search{flex:1;min-width:180px;background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:7px 13px;color:var(--text);font-size:.83rem;outline:none;transition:border-color .2s}
                  .search:focus{border-color:var(--accent)}
                  .dl-row{display:flex;gap:.6rem}
                  .btn-dl{display:inline-flex;align-items:center;gap:6px;padding:7px 14px;border-radius:7px;font-size:.8rem;font-weight:700;cursor:pointer;border:none;transition:all .2s;text-decoration:none}
                  .btn-csv{background:rgba(34,197,94,.14);color:#86efac;border:1px solid rgba(34,197,94,.28)}
                  .btn-csv:hover{background:rgba(34,197,94,.28)}
                  .btn-json{background:rgba(251,191,36,.14);color:#fde68a;border:1px solid rgba(251,191,36,.28)}
                  .btn-json:hover{background:rgba(251,191,36,.28)}

                  /* Empty */
                  .empty{text-align:center;padding:2.5rem;color:var(--dim);font-size:.85rem}
                  .empty-icon{font-size:2rem;margin-bottom:.5rem;display:block}

                  /* Scrollbar */
                  ::-webkit-scrollbar{width:5px;height:5px}
                  ::-webkit-scrollbar-track{background:transparent}
                  ::-webkit-scrollbar-thumb{background:rgba(255,255,255,.1);border-radius:3px}
                  ::-webkit-scrollbar-thumb:hover{background:rgba(255,255,255,.2)}

                  @media(max-width:1000px){
                    .layout{grid-template-columns:1fr}
                    .sidebar{position:static;height:auto;border-right:none;border-bottom:1px solid var(--border)}
                    .stats-grid{grid-template-columns:repeat(2,1fr)}
                    .charts-grid{grid-template-columns:1fr}
                  }
                  </style>
                  </head>
                  <body>
                  <header class="hdr">
                    <div class="hdr-logo">🔍</div>
                    <h1>DPI Engine — Network Analysis</h1>
                    <span class="status-badge" id="badge">Ready</span>
                    <button class="btn-reset" onclick="resetAll()" title="Clear all rules and reset results">🗑 Reset All</button>
                  </header>

                  <div class="layout">
                  <!-- Sidebar -->
                  <aside class="sidebar">
                    <div class="sec-title">IP / CIDR Block</div>
                    <div class="rule-row">
                      <input id="ipIn" placeholder="192.168.1.0/24">
                      <button class="btn-add" onclick="addRule('ip')">+</button>
                    </div>
                    <div class="tags" id="ipTags"></div>

                    <div class="sec-title">Block Application</div>
                    <div class="rule-row">
                      <select id="appIn">
                        <option value="">Select app…</option>
                        <option>YouTube</option><option>Facebook</option><option>Instagram</option>
                        <option>Twitter/X</option><option>TikTok</option><option>Netflix</option>
                        <option>Google</option><option>Amazon</option><option>Discord</option>
                        <option>Zoom</option><option>Telegram</option><option>Spotify</option>
                        <option>GitHub</option><option>Microsoft</option><option>Apple</option>
                        <option>Cloudflare</option>
                      </select>
                      <button class="btn-add" onclick="addRule('app')">+</button>
                    </div>
                    <div class="tags" id="appTags"></div>

                    <div class="sec-title">Block Domain</div>
                    <div class="rule-row">
                      <input id="domainIn" placeholder="*.evil.com">
                      <button class="btn-add" onclick="addRule('domain')">+</button>
                    </div>
                    <div class="tags" id="domainTags"></div>

                    <div class="sec-title">Block Port</div>
                    <div class="rule-row">
                      <input id="portIn" type="number" placeholder="8080" min="1" max="65535">
                      <button class="btn-add" onclick="addRule('port')">+</button>
                    </div>
                    <div class="tags" id="portTags"></div>

                    <button class="btn-clear" onclick="clearAll()">🗑 Clear All Rules</button>
                  </aside>

                  <!-- Main -->
                  <main class="main">
                    <!-- Upload -->
                    <div class="upload-zone" id="dropZone">
                      <input type="file" class="upload-file" id="fileIn" accept=".pcap,.pcapng">
                      <span class="upload-icon">📡</span>
                      <div class="upload-text">Drop a .pcap file here to analyze</div>
                      <div class="upload-sub">or click to browse &bull; supports .pcap / .pcapng</div>
                    </div>

                    <!-- Progress -->
                    <div class="prog" id="prog">
                      <div class="prog-label"><span>Analyzing packets…</span><span id="progTxt">Running</span></div>
                      <div class="prog-track"><div class="prog-fill" style="width:100%"></div></div>
                    </div>

                    <!-- Results -->
                    <div id="results" style="display:none;display:flex;flex-direction:column;gap:1.4rem">
                      <!-- Filename chip -->
                      <div id="fileInfo" style="display:none;align-items:center;gap:.6rem;padding:.6rem 1rem;background:rgba(0,212,255,.06);border:1px solid rgba(0,212,255,.15);border-radius:8px;font-size:.83rem"><span>📁</span><span id="fileName" style="font-weight:700;color:var(--accent)"></span><span style="color:var(--dim)">— analyzed</span><span id="rulesBadge" style="margin-left:auto;padding:2px 10px;border-radius:12px;font-size:.72rem;font-weight:700;background:rgba(239,68,68,.12);border:1px solid rgba(239,68,68,.22);color:#fca5a5"></span></div>
                      <!-- Stats -->
                      <div class="stats-grid">
                        <div class="stat">
                          <div class="stat-lbl">Total Packets</div>
                          <div class="stat-val" id="sPackets">—</div>
                          <div class="stat-sub" id="sBytes">—</div>
                        </div>
                        <div class="stat">
                          <div class="stat-lbl">Forwarded</div>
                          <div class="stat-val green" id="sFwd">—</div>
                          <div class="stat-sub" id="sFwdPct">—</div>
                        </div>
                        <div class="stat">
                          <div class="stat-lbl">Dropped</div>
                          <div class="stat-val red" id="sDrop">—</div>
                          <div class="stat-sub" id="sDropPct">—</div>
                        </div>
                        <div class="stat">
                          <div class="stat-lbl">Connections</div>
                          <div class="stat-val" id="sConns">—</div>
                          <div class="stat-sub" id="sTime">—</div>
                        </div>
                      </div>

                      <!-- Charts -->
                      <div class="charts-grid">
                        <div class="card">
                          <div class="card-title">App Distribution</div>
                          <canvas id="donut" height="220"></canvas>
                        </div>
                        <div class="card">
                          <div class="card-title">Bandwidth by Application</div>
                          <canvas id="bar" height="220"></canvas>
                        </div>
                      </div>

                      <!-- JA3 -->
                      <div class="card">
                        <div class="card-title">🔐 JA3 TLS Fingerprints</div>
                        <div class="tbl-wrap">
                          <table>
                            <thead><tr><th>Hash (MD5)</th><th>Identified Client</th><th>Flag</th></tr></thead>
                            <tbody id="ja3Body"></tbody>
                          </table>
                        </div>
                      </div>

                      <!-- Flows -->
                      <div class="card">
                        <div class="row-between">
                          <div class="card-title" style="margin:0">📋 All Flows (<span id="flowCount">0</span>)</div>
                          <div class="dl-row">
                            <button class="btn-dl btn-csv" onclick="download('csv')">⬇ CSV</button>
                            <button class="btn-dl btn-json" onclick="download('json')">⬇ JSON</button>
                          </div>
                        </div>
                        <input class="search" id="flowSearch" placeholder="🔍 Filter by IP, app, SNI, action…" oninput="filterFlows()" style="margin-top:.8rem;width:100%">
                        <div class="tbl-wrap">
                          <table>
                            <thead>
                              <tr>
                                <th>#</th><th>Source</th><th>Destination</th><th>Proto</th>
                                <th>Application</th><th>SNI / Domain</th><th>JA3</th>
                                <th>Bytes ↑↓</th><th>Action</th>
                              </tr>
                            </thead>
                            <tbody id="flowBody"></tbody>
                          </table>
                        </div>
                      </div>
                    </div>
                  </main>
                  </div>

                  <script>
                  // State
                  const rules = {ip:[],app:[],domain:[],port:[]};
                  let allFlows = [];
                  let donutChart = null, barChart = null;
                  let currentFileName = '';

                  // ── Init: load existing rules from server ─────────────────────────────────
                  (async () => {
                    try {
                      const r = await fetch('/api/rules');
                      const d = await r.json();
                      rules.ip     = d.ip     || [];
                      rules.app    = d.app    || [];
                      rules.domain = d.domain || [];
                      rules.port   = (d.port || []).map(String);
                      renderTags();
                    } catch(e) { /* server not ready yet */ }
                  })();

                  // ── Upload ────────────────────────────────────────────────────────────────
                  const dropZone = document.getElementById('dropZone');
                  const fileIn   = document.getElementById('fileIn');

                  dropZone.addEventListener('dragover', e => { e.preventDefault(); dropZone.classList.add('over'); });
                  dropZone.addEventListener('dragleave', () => dropZone.classList.remove('over'));
                  dropZone.addEventListener('drop', e => { e.preventDefault(); dropZone.classList.remove('over'); if(e.dataTransfer.files[0]) analyze(e.dataTransfer.files[0]); });
                  fileIn.addEventListener('change', () => { if(fileIn.files[0]) analyze(fileIn.files[0]); });

                  async function analyze(file) {
                    currentFileName = file.name;
                    setBadge('busy','⏳ Analyzing…');
                    document.getElementById('prog').classList.add('show');
                    document.getElementById('results').style.display = 'none';

                    const fd = new FormData();
                    fd.append('file', file);
                    try {
                      const res = await fetch('/api/analyze', {method:'POST', body:fd});
                      const data = await res.json();
                      if(data.error) { setBadge('error','❌ Error'); alert(data.error); }
                      else { renderResults(data); setBadge('','✅ Done'); }
                    } catch(e) {
                      setBadge('error','❌ Error'); alert('Network error: ' + e.message);
                    } finally {
                      document.getElementById('prog').classList.remove('show');
                      // Reset file input so same file can be re-analyzed
                      fileIn.value = '';
                    }
                  }

                  // ── Results rendering ─────────────────────────────────────────────────────
                  function renderResults(d) {
                    // Show filename chip with rule badge
                    document.getElementById('fileName').textContent = currentFileName;
                    const ar = d.activeRules || {total:0};
                    const rb = document.getElementById('rulesBadge');
                    if (ar.total > 0) {
                      rb.textContent = '🛡️ ' + ar.total + ' rule' + (ar.total === 1 ? '' : 's') + ' active';
                      rb.style.display = 'inline-block';
                    } else {
                      rb.textContent = '⚠️ No rules active';
                      rb.style.display = 'inline-block';
                      rb.style.background = 'rgba(245,158,11,.12)';
                      rb.style.borderColor = 'rgba(245,158,11,.3)';
                      rb.style.color = 'var(--warn)';
                    }
                    document.getElementById('fileInfo').style.display = 'flex';
                    const s = d.stats;
                    setText('sPackets', fmtNum(s.totalPackets));
                    setText('sBytes', fmtBytes(s.totalBytes));
                    const fwdPct = s.totalPackets > 0 ? (100*s.forwarded/s.totalPackets).toFixed(1) : '0';
                    const dropPct = s.totalPackets > 0 ? (100*s.dropped/s.totalPackets).toFixed(1) : '0';
                    setText('sFwd',     fmtNum(s.forwarded));  setText('sFwdPct',  fwdPct + '% of total');
                    setText('sDrop',    fmtNum(s.dropped));    setText('sDropPct', dropPct + '% of total');
                    setText('sConns',   fmtNum(s.connections));
                    setText('sTime',    s.processingMs + ' ms processing');

                    // Charts
                    renderDonut(d.appDistribution);
                    renderBar(d.bandwidth);

                    // JA3
                    const jb = document.getElementById('ja3Body');
                    jb.innerHTML = '';
                    if(!d.ja3 || d.ja3.length === 0) {
                      jb.innerHTML = '<tr><td colspan="3" class="empty"><span class="empty-icon">🔒</span>No TLS ClientHellos in this capture</td></tr>';
                    } else {
                      d.ja3.forEach(j => {
                        const tr = document.createElement('tr');
                        const flag = j.isMalware ? '<span class="badge bm">⚠ MALWARE</span>' : '<span class="badge ba">Clean</span>';
                        const client = j.client || '(unknown)';
                        tr.innerHTML = `<td>${j.hash}</td><td style="font-family:sans-serif">${htmlEsc(client)}</td><td>${flag}</td>`;
                        jb.appendChild(tr);
                      });
                    }

                    // Flows
                    allFlows = d.flows || [];
                    setText('flowCount', allFlows.length);
                    renderFlows(allFlows);
                    document.getElementById('results').style.display = 'flex';
                  }

                  function renderDonut(dist) {
                    const ctx = document.getElementById('donut').getContext('2d');
                    if(donutChart) donutChart.destroy();
                    const labels = dist.map(x => x.app);
                    const data   = dist.map(x => x.count);
                    const colors = palette(labels.length);
                    donutChart = new Chart(ctx, {
                      type:'doughnut',
                      data:{labels, datasets:[{data, backgroundColor:colors, borderColor:'rgba(0,0,0,0)', borderWidth:0, hoverOffset:8}]},
                      options:{responsive:true, plugins:{legend:{position:'right', labels:{color:'#94a3b8',font:{size:11}}},
                        tooltip:{callbacks:{label:ctx => ' ' + ctx.label + ': ' + ctx.raw + ' connections'}}},
                        animation:{animateRotate:true,duration:600}}
                    });
                  }

                  function renderBar(bw) {
                    const ctx = document.getElementById('bar').getContext('2d');
                    if(barChart) barChart.destroy();
                    const top = bw.slice(0,12);
                    barChart = new Chart(ctx, {
                      type:'bar',
                      data:{
                        labels: top.map(b => b.app),
                        datasets:[{
                          label:'Bandwidth',
                          data: top.map(b => b.bytes),
                          backgroundColor: top.map((_,i) => `hsla(${185 + i*18},85%,60%,.75)`),
                          borderRadius:5, borderSkipped:false
                        }]
                      },
                      options:{
                        responsive:true,indexAxis:'y',
                        plugins:{legend:{display:false},
                          tooltip:{callbacks:{label:ctx => ' ' + ctx.dataset.data[ctx.dataIndex].toLocaleString() + ' bytes'}}},
                        scales:{
                          x:{ticks:{color:'#94a3b8',font:{size:10}},grid:{color:'rgba(255,255,255,.04)'}},
                          y:{ticks:{color:'#94a3b8',font:{size:10}},grid:{display:false}}
                        },
                        animation:{duration:500}
                      }
                    });
                  }

                  function renderFlows(flows) {
                    const tbody = document.getElementById('flowBody');
                    tbody.innerHTML = '';
                    if(flows.length === 0){
                      tbody.innerHTML = '<tr><td colspan="9" class="empty"><span class="empty-icon">📭</span>No flows to display</td></tr>';
                      return;
                    }
                    flows.forEach(f => {
                      const tr = document.createElement('tr');
                      const badge = f.action === 'BLOCKED'
                        ? '<span class="badge bb">BLOCKED</span>'
                        : '<span class="badge ba">ALLOWED</span>';
                      const ja3Short = f.ja3 ? f.ja3.substring(0,8) + '…' : '—';
                      const sni = f.sni || '—';
                      tr.innerHTML = `
                        <td>${f.id}</td>
                        <td>${htmlEsc(f.srcIp)}:${f.srcPort}</td>
                        <td>${htmlEsc(f.dstIp)}:${f.dstPort}</td>
                        <td>${f.protocol}</td>
                        <td style="font-family:sans-serif">${htmlEsc(f.app)}</td>
                        <td style="font-family:sans-serif">${htmlEsc(sni)}</td>
                        <td title="${htmlEsc(f.ja3)}">${htmlEsc(ja3Short)}</td>
                        <td>${fmtBytes(f.bytesIn + f.bytesOut)}</td>
                        <td>${badge}</td>`;
                      tbody.appendChild(tr);
                    });
                  }

                  function filterFlows() {
                    const q = document.getElementById('flowSearch').value.toLowerCase();
                    if(!q){ renderFlows(allFlows); setText('flowCount', allFlows.length); return; }
                    const filtered = allFlows.filter(f =>
                      (f.srcIp+':'+f.srcPort).includes(q) || (f.dstIp+':'+f.dstPort).includes(q) ||
                      f.app.toLowerCase().includes(q) || (f.sni||'').toLowerCase().includes(q) ||
                      f.action.toLowerCase().includes(q) || (f.ja3||'').includes(q)
                    );
                    renderFlows(filtered);
                    setText('flowCount', filtered.length + '/' + allFlows.length);
                  }

                  // ── Rules ─────────────────────────────────────────────────────────────────
                  async function addRule(type) {
                    const inputId = type === 'app' ? 'appIn' : type + 'In';
                    const el = document.getElementById(inputId);
                    const value = el.value.trim();
                    if(!value) return;
                    const r = await fetch('/api/rules',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({type,value})});
                    const d = await r.json();
                    if(d.ok){ rules[type].push(value); renderTags(); el.value=''; el.selectedIndex=0; }
                    else alert('Error: ' + (d.error||'unknown'));
                  }

                  async function removeRule(type, value) {
                    await fetch('/api/rules',{method:'DELETE',headers:{'Content-Type':'application/json'},body:JSON.stringify({type,value})});
                    rules[type] = rules[type].filter(v => v !== value);
                    renderTags();
                  }

                  async function clearAll() {
                    await fetch('/api/rules',{method:'DELETE',headers:{'Content-Type':'application/json'},body:JSON.stringify({})});
                    Object.keys(rules).forEach(k => rules[k] = []);
                    renderTags();
                  }

                  function renderTags() {
                    ['ip','app','domain','port'].forEach(type => {
                      const c = document.getElementById(type+'Tags');
                      c.innerHTML = '';
                      rules[type].forEach(v => {
                        const span = document.createElement('span');
                        span.className = 'tag';
                        span.innerHTML = htmlEsc(v) + `<button onclick="removeRule('${type}','${htmlEsc(v)}')" title="Remove">×</button>`;
                        c.appendChild(span);
                      });
                    });
                  }

                  // ── Reset All ─────────────────────────────────────────────────────────────
                  async function resetAll() {
                    if (!confirm('Clear all rules and reset the dashboard?')) return;
                    // Clear server-side rules
                    await fetch('/api/rules', {method:'DELETE', headers:{'Content-Type':'application/json'}, body:JSON.stringify({})});
                    // Clear client-side rules
                    Object.keys(rules).forEach(k => rules[k] = []);
                    renderTags();
                    // Hide results
                    document.getElementById('results').style.display = 'none';
                    document.getElementById('fileInfo').style.display = 'none';
                    // Destroy charts
                    if (donutChart) { donutChart.destroy(); donutChart = null; }
                    if (barChart)   { barChart.destroy();   barChart   = null; }
                    // Clear tables
                    document.getElementById('ja3Body').innerHTML = '';
                    document.getElementById('flowBody').innerHTML = '';
                    allFlows = [];
                    currentFileName = '';
                    setBadge('', 'Ready');
                  }

                  // ── Download ──────────────────────────────────────────────────────────────
                  function download(type) {
                    window.location.href = '/api/download?type=' + type;
                  }

                  // ── Helpers ───────────────────────────────────────────────────────────────
                  function setBadge(cls, text) {
                    const b = document.getElementById('badge');
                    b.className = 'status-badge' + (cls ? ' ' + cls : '');
                    b.textContent = text;
                  }

                  function setText(id, val) { const el = document.getElementById(id); if(el) el.textContent = val; }
                  function htmlEsc(s) { return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }

                  function fmtBytes(b) {
                    if(b === undefined || b === null) return '0 B';
                    if(b < 1024) return b + ' B';
                    if(b < 1024*1024) return (b/1024).toFixed(2) + ' KB';
                    return (b/1024/1024).toFixed(2) + ' MB';
                  }

                  function fmtNum(n) { return (n||0).toLocaleString(); }

                  function palette(n) {
                    const base = [185, 220, 280, 320, 40, 160, 260, 20, 80, 340, 200, 120];
                    return Array.from({length:n},(_,i) => `hsla(${base[i%base.length]},85%,62%,.82)`);
                  }
                  </script>
                  </body>
                  </html>
                  """;
}
