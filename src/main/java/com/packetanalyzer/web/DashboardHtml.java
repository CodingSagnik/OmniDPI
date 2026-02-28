package com.packetanalyzer.web;

/**
 * Embedded HTML dashboard served on GET /.
 * Chart.js loaded from CDN — browser needs internet access.
 * Design: Neobrutalism dark mode — bold borders, flat colours, stark shadows.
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
      <title>OmniDPI — Network Analysis Dashboard</title>
      <link rel="preconnect" href="https://fonts.googleapis.com">
      <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
      <link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;700&family=Space+Mono:wght@400;700&display=swap" rel="stylesheet">
      <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
      <style>
      *{box-sizing:border-box;margin:0;padding:0}
      :root{
        --bg:#0e0e0e;
        --surface:#161616;
        --surface2:#1e1e1e;
        --border:#ffffff;
        --border-dim:#3a3a3a;
        --text:#f0f0f0;
        --dim:#888;
        --yellow:#f5c518;
        --lime:#a8ff3e;
        --red:#ff3e3e;
        --blue:#3e8bff;
        --purple:#b46aff;
        --shadow:4px 4px 0px #ffffff;
        --shadow-sm:3px 3px 0px #ffffff;
        --shadow-accent:4px 4px 0px var(--yellow);
        --radius:0px;
      }
      body{
        font-family:'Space Grotesk',sans-serif;
        background:var(--bg);
        color:var(--text);
        min-height:100vh;
      }

      /* ── Header ────────────────────────────────────────────────── */
      .hdr{
        position:sticky;top:0;z-index:100;
        background:var(--bg);
        border-bottom:2px solid var(--border);
        padding:0 1.75rem;
        height:58px;
        display:flex;align-items:center;gap:1rem;
      }
      .hdr-logo{
        width:36px;height:36px;
        background:var(--yellow);
        border:2px solid var(--border);
        box-shadow:var(--shadow-sm);
        display:grid;place-items:center;
        flex-shrink:0;
      }
      .hdr-logo svg{width:18px;height:18px;fill:none;stroke:#000;stroke-width:2.5;stroke-linecap:round;stroke-linejoin:round}
      .hdr h1{
        font-size:1rem;font-weight:700;
        letter-spacing:-.02em;
        text-transform:uppercase;
        color:var(--text);
      }
      .hdr h1 span{color:var(--yellow)}
      .hdr-spacer{flex:1}
      .status-badge{
        padding:5px 13px;
        border:2px solid var(--border);
        background:var(--surface2);
        font-size:.72rem;font-weight:700;
        text-transform:uppercase;letter-spacing:.08em;
        color:var(--lime);
        box-shadow:var(--shadow-sm);
        font-family:'Space Mono',monospace;
        white-space:nowrap;
      }
      .status-badge.busy{color:var(--yellow)}
      .status-badge.error{color:var(--red)}
      .btn-reset{
        padding:5px 13px;
        border:2px solid var(--red);
        background:transparent;
        color:var(--red);
        font-size:.72rem;font-weight:700;
        font-family:'Space Grotesk',sans-serif;
        text-transform:uppercase;letter-spacing:.06em;
        cursor:pointer;
        box-shadow:3px 3px 0px var(--red);
        transition:box-shadow .1s,transform .1s;
      }
      .btn-reset:hover{box-shadow:1px 1px 0px var(--red);transform:translate(2px,2px)}
      .btn-reset:active{box-shadow:none;transform:translate(3px,3px)}

      /* ── Layout ────────────────────────────────────────────────── */
      .layout{
        display:grid;
        grid-template-columns:260px 1fr;
        min-height:calc(100vh - 58px);
      }

      /* ── Sidebar ───────────────────────────────────────────────── */
      .sidebar{
        border-right:2px solid var(--border);
        padding:1.25rem;
        overflow-x:hidden;
        overflow-y:auto;
        position:sticky;top:58px;
        height:calc(100vh - 58px);
        background:var(--surface);
        display:flex;
        flex-direction:column;
      }
      .sec-title{
        font-size:.65rem;font-weight:700;
        letter-spacing:.12em;text-transform:uppercase;
        color:var(--dim);
        margin-bottom:.55rem;margin-top:1.2rem;
        padding-bottom:.3rem;
        border-bottom:1px solid var(--border-dim);
      }
      .sec-title:first-child{margin-top:0}
      .rule-row{
        display:flex;
        gap:.4rem;
        margin-bottom:.4rem;
        align-items:center;
        width:100%;
        box-sizing:border-box;
      }
      .rule-row input,.rule-row select{
        flex:1;
        min-width:0;
        background:var(--bg);
        border:2px solid var(--border-dim);
        padding:0 10px;
        height:36px;
        color:var(--text);
        font-size:.8rem;
        font-family:'Space Mono',monospace;
        outline:none;
        transition:border-color .15s;
        box-sizing:border-box;
      }
      .rule-row input:focus,.rule-row select:focus{border-color:var(--yellow)}
      .rule-row select{
        cursor:pointer;
        appearance:none;
        background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='14' height='14' viewBox='0 0 24 24' fill='none' stroke='%23888' stroke-width='2.5'%3E%3Cpath d='m6 9 6 6 6-6'/%3E%3Csvg%3E");
        background-repeat:no-repeat;
        background-position:right 10px center;
      }
      select option{background:#1e1e1e;color:var(--text)}
      .btn-add{
        background:var(--yellow);
        border:2px solid var(--border);
        color:#000;
        width:36px;
        height:36px;
        min-width:36px;
        cursor:pointer;
        font-size:1.2rem;font-weight:700;
        line-height:1;
        transition:opacity .15s,transform .1s;
        flex-shrink:0;
        display:flex;align-items:center;justify-content:center;
        box-sizing:border-box;
      }
      .btn-add:hover{opacity:.85;transform:scale(.97)}
      .btn-add:active{opacity:.7;transform:scale(.94)}
      .tags{
        min-height:26px;
        padding:3px;
        background:var(--bg);
        border:2px solid var(--border-dim);
        display:flex;flex-wrap:wrap;gap:3px;
        margin-bottom:.1rem;
        width:100%;
        box-sizing:border-box;
      }
      .tag{
        display:inline-flex;align-items:center;gap:4px;
        background:var(--surface2);
        border:1px solid var(--red);
        color:var(--red);
        padding:2px 7px;
        font-size:.7rem;font-family:'Space Mono',monospace;
      }
      .tag button{
        background:none;border:none;
        color:var(--red);cursor:pointer;
        font-size:1rem;line-height:1;padding:0;
        font-weight:700;
      }
      .btn-clear{
        width:100%;margin-top:1.1rem;padding:9px;
        background:transparent;
        border:2px solid var(--red);
        color:var(--red);
        font-size:.75rem;font-weight:700;
        font-family:'Space Grotesk',sans-serif;
        text-transform:uppercase;letter-spacing:.06em;
        cursor:pointer;
        box-shadow:3px 3px 0px var(--red);
        transition:box-shadow .1s,transform .1s;
      }
      .btn-clear:hover{box-shadow:1px 1px 0px var(--red);transform:translate(2px,2px)}
      .btn-clear:active{box-shadow:none;transform:translate(3px,3px)}

      /* ── Main ──────────────────────────────────────────────────── */
      .main{
        padding:1.5rem;
        display:flex;flex-direction:column;gap:1.4rem;
        background:var(--bg);
      }

      /* ── Upload zone ───────────────────────────────────────────── */
      .upload-zone{
        border:2px dashed var(--border-dim);
        padding:2.5rem 2rem;
        text-align:center;
        cursor:pointer;
        transition:border-color .2s,background .2s;
        background:var(--surface);
        position:relative;overflow:hidden;
      }
      .upload-zone:hover,.upload-zone.over{
        border-color:var(--yellow);border-style:solid;
        background:rgba(245,197,24,.04);
      }
      .upload-icon{
        display:block;margin:0 auto .9rem;
        width:48px;height:48px;
        border:2px solid var(--border-dim);
        background:var(--surface2);
        display:grid;place-items:center;
      }
      .upload-icon svg{width:24px;height:24px;fill:none;stroke:var(--dim);stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
      .upload-text{font-size:1rem;font-weight:700;margin-bottom:.35rem;text-transform:uppercase;letter-spacing:.04em}
      .upload-sub{font-size:.8rem;color:var(--dim);font-family:'Space Mono',monospace}
      .upload-file{position:absolute;inset:0;opacity:0;cursor:pointer}

      /* ── Progress bar ──────────────────────────────────────────── */
      .prog{
        display:none;
        background:var(--surface);
        border:2px solid var(--border);
        padding:1.1rem 1.25rem;
        box-shadow:var(--shadow);
      }
      .prog.show{display:block}
      .prog-label{
        font-size:.8rem;font-weight:700;
        font-family:'Space Mono',monospace;
        text-transform:uppercase;letter-spacing:.06em;
        margin-bottom:.65rem;
        display:flex;justify-content:space-between;
        color:var(--yellow);
      }
      .prog-track{height:4px;background:var(--border-dim);overflow:hidden}
      .prog-fill{height:100%;background:var(--yellow);animation:progPulse 1.2s ease-in-out infinite}
      @keyframes progPulse{0%{opacity:1}50%{opacity:.45}100%{opacity:1}}

      /* ── Stats grid ────────────────────────────────────────────── */
      .stats-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:1rem}
      .stat{
        background:var(--surface);
        border:2px solid var(--border);
        padding:1rem 1.1rem;
        box-shadow:var(--shadow);
        transition:box-shadow .1s,transform .1s;
        position:relative;
      }
      .stat::before{
        content:'';
        position:absolute;top:0;left:0;right:0;
        height:3px;
        background:var(--yellow);
      }
      .stat:nth-child(2)::before{background:var(--lime)}
      .stat:nth-child(3)::before{background:var(--red)}
      .stat:nth-child(4)::before{background:var(--blue)}
      .stat:hover{box-shadow:2px 2px 0px var(--border);transform:translate(2px,2px)}
      .stat-lbl{
        font-size:.62rem;font-weight:700;
        text-transform:uppercase;letter-spacing:.1em;
        color:var(--dim);margin-bottom:.5rem;
      }
      .stat-val{
        font-size:1.9rem;font-weight:700;
        font-family:'Space Mono',monospace;
        color:var(--text);line-height:1;
      }
      .stat-val.green{color:var(--lime)}
      .stat-val.red{color:var(--red)}
      .stat-sub{font-size:.7rem;color:var(--dim);margin-top:.4rem;font-family:'Space Mono',monospace}

      /* ── Cards ─────────────────────────────────────────────────── */
      .charts-grid{display:grid;grid-template-columns:1fr 1.6fr;gap:1.2rem}
      .card{
        background:var(--surface);
        border:2px solid var(--border);
        padding:1.25rem;
        box-shadow:var(--shadow);
      }
      .card-title{
        font-size:.65rem;font-weight:700;
        text-transform:uppercase;letter-spacing:.1em;
        color:var(--yellow);
        margin-bottom:1rem;
        padding-bottom:.55rem;
        border-bottom:2px solid var(--border-dim);
        display:flex;align-items:center;gap:.5rem;
      }
      .card-title::before{
        content:'';display:inline-block;
        width:8px;height:8px;
        background:var(--yellow);flex-shrink:0;
      }

      /* ── File info chip ────────────────────────────────────────── */
      #fileInfo{
        display:none;
        align-items:center;gap:.7rem;
        padding:.6rem 1rem;
        background:var(--surface);
        border:2px solid var(--border);
        box-shadow:var(--shadow);
        font-size:.8rem;
      }
      #fileName{font-weight:700;color:var(--yellow);font-family:'Space Mono',monospace}
      .file-label{color:var(--dim);text-transform:uppercase;letter-spacing:.06em;font-size:.7rem}
      #rulesBadge{
        margin-left:auto;
        padding:3px 10px;
        font-size:.7rem;font-weight:700;
        font-family:'Space Mono',monospace;
        border:2px solid var(--lime);
        color:var(--lime);
        text-transform:uppercase;background:transparent;
      }

      /* ── Tables ────────────────────────────────────────────────── */
      .tbl-wrap{overflow-x:auto}
      table{width:100%;border-collapse:collapse;font-size:.79rem}
      th{
        text-align:left;padding:9px 11px;
        background:var(--surface2);
        color:var(--dim);font-weight:700;
        font-size:.65rem;text-transform:uppercase;letter-spacing:.08em;
        border-bottom:2px solid var(--border);
        cursor:pointer;user-select:none;white-space:nowrap;
        font-family:'Space Grotesk',sans-serif;
      }
      th:hover{color:var(--yellow)}
      td{
        padding:8px 11px;
        border-bottom:1px solid var(--border-dim);
        font-family:'Space Mono',monospace;
        white-space:nowrap;font-size:.76rem;
      }
      tr:last-child td{border-bottom:none}
      tr:hover td{background:var(--surface2)}

      /* ── Badges ────────────────────────────────────────────────── */
      .badge{
        display:inline-block;padding:2px 8px;
        font-size:.65rem;font-weight:700;
        font-family:'Space Grotesk',sans-serif;
        text-transform:uppercase;letter-spacing:.06em;
        border:1px solid;
      }
      .ba{border-color:var(--lime);color:var(--lime)}
      .bb{border-color:var(--red);color:var(--red);background:rgba(255,62,62,.08)}
      .bm{border-color:var(--red);color:var(--red);background:rgba(255,62,62,.15)}
      .be{border-color:var(--purple);color:var(--purple)}

      /* ── Search + download row ─────────────────────────────────── */
      .row-between{
        display:flex;justify-content:space-between;align-items:center;
        margin-bottom:1rem;gap:.75rem;flex-wrap:wrap;
      }
      .search{
        flex:1;min-width:200px;
        background:var(--bg);
        border:2px solid var(--border-dim);
        padding:7px 12px;
        color:var(--text);font-size:.8rem;
        font-family:'Space Mono',monospace;
        outline:none;
        transition:border-color .15s;
      }
      .search:focus{border-color:var(--yellow)}
      .search::placeholder{color:var(--dim)}
      .dl-row{display:flex;gap:.5rem}
      .btn-dl{
        display:inline-flex;align-items:center;gap:5px;
        padding:7px 13px;
        font-size:.72rem;font-weight:700;
        cursor:pointer;
        font-family:'Space Grotesk',sans-serif;
        text-transform:uppercase;letter-spacing:.05em;
        text-decoration:none;
        border:2px solid;
        transition:box-shadow .1s,transform .1s;
      }
      .btn-dl:hover{box-shadow:2px 2px 0px currentColor;transform:translate(-1px,-1px)}
      .btn-dl:active{box-shadow:none;transform:translate(1px,1px)}
      .btn-csv{border-color:var(--lime);color:var(--lime);background:transparent}
      .btn-json{border-color:var(--yellow);color:var(--yellow);background:transparent}

      /* ── Empty states ──────────────────────────────────────────── */
      .empty{text-align:center;padding:2rem;color:var(--dim);font-size:.8rem;font-family:'Space Mono',monospace}

      /* ── Custom Modal ──────────────────────────────────────────── */
      .modal-overlay{
        display:none;position:fixed;inset:0;z-index:9999;
        background:rgba(0,0,0,.75);
        align-items:center;justify-content:center;
      }
      .modal-overlay.show{display:flex}
      .modal-box{
        background:var(--surface);
        border:2px solid var(--border);
        box-shadow:6px 6px 0px var(--red);
        padding:2rem 2rem 1.5rem;
        width:clamp(280px,90vw,420px);
      }
      .modal-title{
        font-size:.65rem;font-weight:700;
        text-transform:uppercase;letter-spacing:.12em;
        color:var(--red);margin-bottom:.6rem;
        display:flex;align-items:center;gap:.5rem;
      }
      .modal-title::before{content:'';display:inline-block;width:8px;height:8px;background:var(--red)}
      .modal-body{
        font-size:.9rem;font-weight:500;
        color:var(--text);margin-bottom:1.5rem;line-height:1.5;
      }
      .modal-body span{color:var(--dim);font-size:.8rem;display:block;margin-top:.3rem;font-family:'Space Mono',monospace}
      .modal-actions{display:flex;gap:.75rem;justify-content:flex-end}
      .btn-modal-cancel{
        padding:8px 18px;
        border:2px solid var(--border-dim);
        background:transparent;
        color:var(--dim);
        font-size:.75rem;font-weight:700;
        font-family:'Space Grotesk',sans-serif;
        text-transform:uppercase;letter-spacing:.06em;
        cursor:pointer;
        transition:border-color .15s,color .15s;
      }
      .btn-modal-cancel:hover{border-color:var(--text);color:var(--text)}
      .btn-modal-confirm{
        padding:8px 18px;
        border:2px solid var(--red);
        background:var(--red);
        color:#fff;
        font-size:.75rem;font-weight:700;
        font-family:'Space Grotesk',sans-serif;
        text-transform:uppercase;letter-spacing:.06em;
        cursor:pointer;
        box-shadow:3px 3px 0px rgba(255,62,62,.4);
        transition:box-shadow .1s,transform .1s;
      }
      .btn-modal-confirm:hover{box-shadow:1px 1px 0px rgba(255,62,62,.4);transform:translate(2px,2px)}
      .btn-modal-confirm:active{box-shadow:none;transform:translate(3px,3px)}

      /* ── Scrollbar ─────────────────────────────────────────────── */
      ::-webkit-scrollbar{width:4px;height:4px}
      ::-webkit-scrollbar-track{background:var(--bg)}
      ::-webkit-scrollbar-thumb{background:var(--border-dim)}
      ::-webkit-scrollbar-thumb:hover{background:var(--dim)}

      /* ── Responsive ────────────────────────────────────────────── */
      @media(max-width:1000px){
        .layout{grid-template-columns:1fr}
        .sidebar{position:static;height:auto;border-right:none;border-bottom:2px solid var(--border)}
        .stats-grid{grid-template-columns:repeat(2,1fr)}
        .charts-grid{grid-template-columns:1fr}
      }
      </style>
      </head>
      <body>

      <!-- Custom Confirm Modal -->
      <div class="modal-overlay" id="resetModal">
        <div class="modal-box">
          <div class="modal-title">Confirm Reset</div>
          <div class="modal-body">
            This will clear all blocking rules and reset all analysis results.
            <span>This action cannot be undone.</span>
          </div>
          <div class="modal-actions">
            <button class="btn-modal-cancel" onclick="closeResetModal()">Cancel</button>
            <button class="btn-modal-confirm" onclick="confirmReset()">Reset All</button>
          </div>
        </div>
      </div>

      <!-- Header -->
      <header class="hdr">
        <div class="hdr-logo">
          <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.93 4.93l2.12 2.12M16.95 16.95l2.12 2.12M19.07 4.93l-2.12 2.12M7.05 16.95l-2.12 2.12"/></svg>
        </div>
        <h1>OMNI<span>DPI</span> — Network Analysis</h1>
        <div class="hdr-spacer"></div>
        <span class="status-badge" id="badge">Ready</span>
        <button class="btn-reset" onclick="resetAll()" title="Clear all rules and reset results">Reset All</button>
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
            <option value="">Select app...</option>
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

        <button class="btn-clear" onclick="clearAll()">Clear All Rules</button>
      </aside>

      <!-- Main -->
      <main class="main">

        <!-- Upload -->
        <div class="upload-zone" id="dropZone">
          <input type="file" class="upload-file" id="fileIn" accept=".pcap,.pcapng">
          <div class="upload-icon" style="margin:0 auto .9rem">
            <svg viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
          </div>
          <div class="upload-text">Drop a .pcap file here to analyze</div>
          <div class="upload-sub">or click to browse &bull; supports .pcap / .pcapng</div>
        </div>

        <!-- Progress -->
        <div class="prog" id="prog">
          <div class="prog-label"><span>Analyzing packets...</span><span id="progTxt">Running</span></div>
          <div class="prog-track"><div class="prog-fill" style="width:100%"></div></div>
        </div>

        <!-- Results -->
        <div id="results" style="display:none;flex-direction:column;gap:1.4rem">

          <!-- Filename chip -->
          <div id="fileInfo">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="var(--yellow)" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>
            <span id="fileName"></span>
            <span class="file-label">analyzed</span>
            <span id="rulesBadge"></span>
          </div>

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
            <div class="card-title">JA3 TLS Fingerprints</div>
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
              <div class="card-title" style="margin:0;border:none;padding:0">All Flows (<span id="flowCount">0</span>)</div>
              <div class="dl-row">
                <button class="btn-dl btn-csv" onclick="download('csv')">CSV</button>
                <button class="btn-dl btn-json" onclick="download('json')">JSON</button>
              </div>
            </div>
            <input class="search" id="flowSearch" placeholder="Filter by IP, app, SNI, action..." oninput="filterFlows()" style="margin-top:.8rem;width:100%">
            <div class="tbl-wrap">
              <table>
                <thead>
                  <tr>
                    <th>#</th><th>Source</th><th>Destination</th><th>Proto</th>
                    <th>Application</th><th>SNI / Domain</th><th>JA3</th>
                    <th>Bytes</th><th>Action</th>
                  </tr>
                </thead>
                <tbody id="flowBody"></tbody>
              </table>
            </div>
          </div>

        </div><!-- /results -->
      </main>
      </div><!-- /layout -->

      <script>
      // State
      const rules = {ip:[],app:[],domain:[],port:[]};
      let allFlows = [];
      let donutChart = null, barChart = null;
      let currentFileName = '';

      // Init: load existing rules from server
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

      // Upload
      const dropZone = document.getElementById('dropZone');
      const fileIn   = document.getElementById('fileIn');

      dropZone.addEventListener('dragover', e => { e.preventDefault(); dropZone.classList.add('over'); });
      dropZone.addEventListener('dragleave', () => dropZone.classList.remove('over'));
      dropZone.addEventListener('drop', e => { e.preventDefault(); dropZone.classList.remove('over'); if(e.dataTransfer.files[0]) analyze(e.dataTransfer.files[0]); });
      fileIn.addEventListener('change', () => { if(fileIn.files[0]) analyze(fileIn.files[0]); });

      async function analyze(file) {
        currentFileName = file.name;
        setBadge('busy','Analyzing...');
        document.getElementById('prog').classList.add('show');
        document.getElementById('results').style.display = 'none';

        const fd = new FormData();
        fd.append('file', file);
        try {
          const res = await fetch('/api/analyze', {method:'POST', body:fd});
          const data = await res.json();
          if(data.error) { setBadge('error','Error'); alert(data.error); }
          else { renderResults(data); setBadge('','Done'); }
        } catch(e) {
          setBadge('error','Error'); alert('Network error: ' + e.message);
        } finally {
          document.getElementById('prog').classList.remove('show');
          fileIn.value = '';
        }
      }

      // Results rendering
      function renderResults(d) {
        document.getElementById('fileName').textContent = currentFileName;
        const ar = d.activeRules || {total:0};
        const rb = document.getElementById('rulesBadge');
        if (ar.total > 0) {
          rb.textContent = ar.total + ' rule' + (ar.total === 1 ? '' : 's') + ' active';
          rb.style.borderColor = 'var(--lime)';
          rb.style.color = 'var(--lime)';
          rb.style.display = 'inline-block';
        } else {
          rb.textContent = 'No rules active';
          rb.style.borderColor = 'var(--yellow)';
          rb.style.color = 'var(--yellow)';
          rb.style.display = 'inline-block';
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

        renderDonut(d.appDistribution);
        renderBar(d.bandwidth);

        const jb = document.getElementById('ja3Body');
        jb.innerHTML = '';
        if(!d.ja3 || d.ja3.length === 0) {
          jb.innerHTML = '<tr><td colspan="3" class="empty">No TLS ClientHellos in this capture</td></tr>';
        } else {
          d.ja3.forEach(j => {
            const tr = document.createElement('tr');
            const flag = j.isMalware ? '<span class="badge bm">Malware</span>' : '<span class="badge ba">Clean</span>';
            const client = j.client || '(unknown)';
            tr.innerHTML = `<td>${j.hash}</td><td style="font-family:'Space Grotesk',sans-serif">${htmlEsc(client)}</td><td>${flag}</td>`;
            jb.appendChild(tr);
          });
        }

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
          data:{labels, datasets:[{data, backgroundColor:colors, borderColor:'#0e0e0e', borderWidth:2, hoverOffset:6}]},
          options:{responsive:true, plugins:{legend:{position:'right', labels:{color:'#888',font:{size:11,family:'Space Grotesk'}}},
            tooltip:{callbacks:{label:ctx => ' ' + ctx.label + ': ' + ctx.raw + ' connections'}}},
            animation:{animateRotate:true,duration:500}}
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
              backgroundColor: top.map((_,i) => palette(12)[i]),
              borderRadius:0, borderSkipped:false,
              borderWidth:1,
              borderColor:'rgba(255,255,255,.15)'
            }]
          },
          options:{
            responsive:true,indexAxis:'y',
            plugins:{legend:{display:false},
              tooltip:{callbacks:{label:ctx => ' ' + ctx.dataset.data[ctx.dataIndex].toLocaleString() + ' bytes'}}},
            scales:{
              x:{ticks:{color:'#888',font:{size:10,family:'Space Mono'}},grid:{color:'rgba(255,255,255,.05)'}},
              y:{ticks:{color:'#888',font:{size:10,family:'Space Mono'}},grid:{display:false}}
            },
            animation:{duration:400}
          }
        });
      }

      function renderFlows(flows) {
        const tbody = document.getElementById('flowBody');
        tbody.innerHTML = '';
        if(flows.length === 0){
          tbody.innerHTML = '<tr><td colspan="9" class="empty">No flows to display</td></tr>';
          return;
        }
        flows.forEach(f => {
          const tr = document.createElement('tr');
          const badge = f.action === 'BLOCKED'
            ? '<span class="badge bb">Blocked</span>'
            : '<span class="badge ba">Allowed</span>';
          const ja3Short = f.ja3 ? f.ja3.substring(0,8) + '...' : '—';
          const sni = f.sni || '—';
          tr.innerHTML = `
            <td>${f.id}</td>
            <td>${htmlEsc(f.srcIp)}:${f.srcPort}</td>
            <td>${htmlEsc(f.dstIp)}:${f.dstPort}</td>
            <td>${f.protocol}</td>
            <td style="font-family:'Space Grotesk',sans-serif">${htmlEsc(f.app)}</td>
            <td style="font-family:'Space Grotesk',sans-serif">${htmlEsc(sni)}</td>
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

      // Rules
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
            span.innerHTML = htmlEsc(v) + `<button onclick="removeRule('${type}','${htmlEsc(v)}')" title="Remove">x</button>`;
            c.appendChild(span);
          });
        });
      }

      // Reset All — modal
      function resetAll() {
        document.getElementById('resetModal').classList.add('show');
      }

      function closeResetModal() {
        document.getElementById('resetModal').classList.remove('show');
      }

      async function confirmReset() {
        closeResetModal();
        await fetch('/api/rules', {method:'DELETE', headers:{'Content-Type':'application/json'}, body:JSON.stringify({})});
        Object.keys(rules).forEach(k => rules[k] = []);
        renderTags();
        document.getElementById('results').style.display = 'none';
        document.getElementById('fileInfo').style.display = 'none';
        if (donutChart) { donutChart.destroy(); donutChart = null; }
        if (barChart)   { barChart.destroy();   barChart   = null; }
        document.getElementById('ja3Body').innerHTML = '';
        document.getElementById('flowBody').innerHTML = '';
        allFlows = [];
        currentFileName = '';
        setBadge('', 'Ready');
      }

      // Close modal when clicking backdrop
      document.getElementById('resetModal').addEventListener('click', function(e) {
        if(e.target === this) closeResetModal();
      });

      // Close modal on Escape key
      document.addEventListener('keydown', e => { if(e.key === 'Escape') closeResetModal(); });
      // Download
      function download(type) {
        window.location.href = '/api/download?type=' + type;
      }

      // Helpers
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
        const cols = ['#f5c518','#a8ff3e','#3e8bff','#ff3e3e','#b46aff','#ff8c3e','#3efff5','#ff3eb4','#c8ff3e','#3e5fff','#ff3e7a','#3effb4'];
        return Array.from({length:n},(_,i) => cols[i % cols.length]);
      }
      </script>
      </body>
      </html>
      """;
}
