(() => {
  const fmtInt = (n) => Number(n || 0).toLocaleString("en-US");
  const fmtPrice = (cents) => "$" + (Number(cents || 0) / 100).toFixed(2);
  const fmtNotional = (cents) => {
    const dollars = Number(cents || 0) / 100;
    if (dollars >= 1_000_000) return "$" + (dollars / 1_000_000).toFixed(2) + "M";
    if (dollars >= 1_000) return "$" + (dollars / 1_000).toFixed(1) + "K";
    return "$" + dollars.toFixed(2);
  };
  const fmtTime = (ms) => {
    if (!ms) return "--:--:--";
    const d = new Date(ms);
    return d.toISOString().slice(11, 19) + "Z";
  };

  function renderSnapshot(snap) {
    if (!snap) return;
    const cfg = snap.config;

    document.getElementById("windowBadge").textContent =
      `Window: ${Math.round(cfg.window_ms / 1000)}s / slide ${Math.round(cfg.slide_ms / 1000)}s`;
    document.getElementById("shardsPill").textContent =
      `${cfg.partitions}p / ${cfg.shards} shards`;

    document.getElementById("metaBrokers").textContent = cfg.brokers.join(", ");
    document.getElementById("metaTrades").textContent = `${cfg.trades_topic} (${cfg.partitions}p)`;
    document.getElementById("metaStats").textContent = `${cfg.stats_topic} (${cfg.partitions}p)`;
    document.getElementById("metaTop").textContent = cfg.top_topic;

    document.getElementById("kpiConsumed").textContent = fmtInt(snap.total_consumed);
    document.getElementById("kpiGenerated").textContent = cfg.generator_enabled
      ? `Generated: ${fmtInt(snap.trades_generated)} trades`
      : "External producer mode";
    document.getElementById("kpiReports").textContent = fmtInt(snap.reports_published);
    document.getElementById("kpiStatsPublished").textContent =
      `Ticker stats: ${fmtInt(snap.stats_records_published)}`;
    document.getElementById("kpiWatermark").textContent = fmtTime(snap.aligned_watermark_ms);

    const report = snap.latest_report;
    const tbody = document.getElementById("topTableBody");
    if (report) {
      document.getElementById("kpiVolume").textContent = `${fmtInt(report.total_volume)} sh`;
      document.getElementById("kpiNotional").textContent =
        `Notional: ${fmtNotional(report.total_notional_cents)} (${fmtInt(report.total_trades)} trades)`;
      document.getElementById("kpiWindowRange").textContent =
        `[${fmtTime(report.window_start_ms)}, ${fmtTime(report.window_end_ms)})`;
      document.getElementById("activeTickersPill").textContent =
        `${report.active_tickers} active tickers`;

      const maxVol = report.top.length > 0 ? Math.max(report.top[0].volume, 1) : 1;
      tbody.innerHTML = report.top
        .map((row) => {
          const rankClass = row.rank <= 3 ? `rank-${row.rank}` : "";
          const barWidth = Math.max(3, Math.round((row.volume / maxVol) * 100));
          return `
            <tr>
              <td><span class="rank-badge ${rankClass}">${row.rank}</span></td>
              <td class="ticker-sym">${row.ticker}</td>
              <td><span class="part-tag">p${row.partition}</span></td>
              <td class="num">${fmtInt(row.volume)}</td>
              <td class="bar-col">
                <div class="bar-wrap">
                  <div class="bar-track"><div class="bar-fill" style="width:${barWidth}%"></div></div>
                  <span class="bar-pct">${row.volume_share_pct.toFixed(1)}%</span>
                </div>
              </td>
              <td class="num">${fmtPrice(row.vwap_cents)}</td>
              <td class="num">${fmtPrice(row.low_cents)} / ${fmtPrice(row.high_cents)}</td>
              <td class="num">${fmtNotional(row.notional_cents)}</td>
              <td class="num">${fmtInt(row.trade_count)}</td>
            </tr>`;
        })
        .join("");
    }

    const partList = document.getElementById("partitionList");
    partList.innerHTML = snap.partitions
      .map((p) => {
        const cls = p.connected ? "ok" : "wait";
        const label = p.connected ? "connected" : "connecting";
        return `
          <div class="part-card">
            <div class="part-top">
              <span class="part-title">partition ${p.partition} &rarr; shard ${p.shard_id}</span>
              <span class="part-status ${cls}">${label}</span>
            </div>
            <div class="part-meta">
              <span>recs: ${fmtInt(p.records_consumed)} (off ${p.last_offset})</span>
              <span>wm: ${fmtTime(p.watermark_ms)}</span>
            </div>
          </div>`;
      })
      .join("");

    const histEl = document.getElementById("historyList");
    const hist = [...(snap.recent_history || [])].reverse();
    if (hist.length === 0) {
      histEl.innerHTML = '<div class="hist-row">No slides emitted yet</div>';
    } else {
      histEl.innerHTML = hist
        .slice(0, 12)
        .map(
          (h) => `
          <div class="hist-row">
            <span>${fmtTime(h.window_end_ms)}</span>
            <span class="hist-leader">#1 ${h.leader_ticker} (${fmtInt(h.leader_volume)})</span>
            <span>${fmtInt(h.total_volume)} sh</span>
          </div>`
        )
        .join("");
    }
  }

  function setStatus(live, text) {
    const dot = document.getElementById("wsDot");
    const badge = document.getElementById("wsBadge");
    dot.className = "pulse-dot " + (live ? "live" : "offline");
    badge.textContent = text;
  }

  function connectWs() {
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${location.host}/ws/live`);
    ws.onopen = () => setStatus(true, "Live WebSocket");
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.kind === "snapshot") {
          renderSnapshot(msg.snapshot);
        }
      } catch (_err) {}
    };
    ws.onclose = () => {
      setStatus(false, "Reconnecting...");
      setTimeout(connectWs, 1000);
    };
    ws.onerror = () => ws.close();
  }

  fetch("/api/status")
    .then((r) => r.json())
    .then(renderSnapshot)
    .catch(() => {});
  connectWs();
})();
