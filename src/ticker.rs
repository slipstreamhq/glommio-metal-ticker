//! Pure `#![no_std]` + `alloc` partitioned Top-10 stock ticker aggregator,
//! deterministic XorShift64* trade generator, and JSON snapshot formatter.

#![forbid(unsafe_code)]

use alloc::{collections::BTreeMap, format, string::String, vec, vec::Vec};
use core::fmt::Write as _;

/// Sliding window length in milliseconds (30 seconds).
pub const WINDOW_MS: u64 = 30_000;

/// Slide emission interval in milliseconds (1 second).
pub const SLIDE_MS: u64 = 1_000;

/// Maximum sliding buckets retained per partition (`30` one-second buckets).
const MAX_BUCKETS: usize = 30;

/// Maximum recent slide summaries kept in history.
const MAX_HISTORY: usize = 16;

/// Seed universe of 16 liquid tickers dynamically sharded across `N` online cores.
pub const TICKER_UNIVERSE: &[(&str, u64)] = &[
    ("NVDA", 14_250),
    ("AAPL", 23_480),
    ("MSFT", 44_120),
    ("AMD", 15_640),
    ("AMZN", 21_890),
    ("META", 61_200),
    ("AVGO", 18_750),
    ("ORCL", 17_420),
    ("GOOGL", 19_110),
    ("TSLA", 35_800),
    ("NFLX", 91_450),
    ("PLTR", 6_980),
    ("JPM", 24_360),
    ("ARM", 14_920),
    ("INTC", 2_410),
    ("SNOW", 16_830),
];

/// Deterministically maps a stock symbol to a partition / hardware core index in
/// `0..num_partitions`.
pub fn partition_for_ticker(sym: &str, num_partitions: usize) -> usize {
    if num_partitions <= 1 {
        return 0;
    }
    if let Some(idx) = TICKER_UNIVERSE.iter().position(|(s, _)| *s == sym) {
        return idx % num_partitions;
    }
    // 64-bit FNV-1a hash for custom externally injected ticker symbols.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in sym.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (hash as usize) % num_partitions
}

/// Fast `#![no_std]` XorShift64* pseudo-random number generator.
#[derive(Debug, Clone)]
pub struct Rng64 {
    state: u64,
}

impl Rng64 {
    /// Creates a generator seeded from `seed` (mapped to non-zero if `0`).
    #[inline]
    pub const fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    /// Generates the next 64-bit pseudo-random integer.
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Generates an unsigned integer in `0..bound`.
    #[inline]
    pub fn next_bound(&mut self, bound: u64) -> u64 {
        if bound <= 1 {
            return 0;
        }
        self.next_u64() % bound
    }
}

/// One stock trade event routed to a partition actor.
#[derive(Debug, Clone)]
pub struct TradeEvent {
    /// Stock ticker symbol (e.g. `"NVDA"`).
    pub ticker: String,
    /// Partition / shard index (`0..num_partitions`).
    pub partition: usize,
    /// Execution price in US cents.
    pub price_cents: u64,
    /// Share volume.
    pub volume: u64,
    /// Event timestamp in milliseconds.
    pub ts_ms: u64,
}

/// Synthetic trade feed generator maintaining mild random-walk prices.
#[derive(Debug)]
pub struct TradeGenerator {
    rng: Rng64,
    prices: [u64; 16],
    num_partitions: usize,
}

impl TradeGenerator {
    /// Initializes a trade generator with baseline prices, hardware entropy
    /// `seed`, and dynamic `num_partitions` matching online CPU cores.
    pub fn new(seed: u64, num_partitions: usize) -> Self {
        let mut prices = [0u64; 16];
        for (i, (_, px)) in TICKER_UNIVERSE.iter().enumerate() {
            prices[i] = *px;
        }
        Self {
            rng: Rng64::new(seed),
            prices,
            num_partitions: num_partitions.max(1),
        }
    }

    /// Generates one synthetic trade targeted at `TICKER_UNIVERSE[idx]`,
    /// routed to `idx % num_partitions`.
    pub fn trade_for_universe_idx(&mut self, idx: usize, now_ms: u64) -> TradeEvent {
        let idx = idx % TICKER_UNIVERSE.len();
        let (sym, base_px) = TICKER_UNIVERSE[idx];
        // Random walk step in -35..=+35 cents, clamped around 80%..125% of base.
        let step = (self.rng.next_bound(71) as i64) - 35;
        let cur = self.prices[idx] as i64;
        let min_px = (base_px * 4 / 5) as i64;
        let max_px = (base_px * 5 / 4) as i64;
        let next_px = (cur + step).clamp(min_px, max_px) as u64;
        self.prices[idx] = next_px;

        let lot = 10 + self.rng.next_bound(490);
        let volume = if self.rng.next_bound(25) == 0 {
            lot * 8 // occasional institutional block print
        } else {
            lot
        };

        TradeEvent {
            ticker: String::from(sym),
            partition: idx % self.num_partitions,
            price_cents: next_px,
            volume,
            ts_ms: now_ms,
        }
    }

    /// Generates one realistic synthetic trade event at `now_ms`.
    pub fn next_trade(&mut self, now_ms: u64) -> TradeEvent {
        // Skew traffic slightly toward top-volume names (NVDA, TSLA, AAPL, AMZN).
        let idx = if self.rng.next_bound(100) < 42 {
            match self.rng.next_bound(4) {
                0 => 0, // NVDA
                1 => 9, // TSLA
                2 => 1, // AAPL
                _ => 4, // AMZN
            }
        } else {
            self.rng.next_bound(TICKER_UNIVERSE.len() as u64) as usize
        };
        self.trade_for_universe_idx(idx, now_ms)
    }
}

/// Per-ticker aggregated statistics inside a single bucket or window.
#[derive(Debug, Clone)]
pub struct TickerAgg {
    /// Partition index owning this ticker.
    pub partition: usize,
    /// Cumulative traded shares.
    pub volume: u64,
    /// Cumulative notional value (`sum(price_cents * volume)`).
    pub notional_cents: u128,
    /// Lowest execution price in cents.
    pub low_cents: u64,
    /// Highest execution price in cents.
    pub high_cents: u64,
    /// Trade count.
    pub trade_count: u64,
}

impl TickerAgg {
    fn from_trade(t: &TradeEvent) -> Self {
        Self {
            partition: t.partition,
            volume: t.volume,
            notional_cents: u128::from(t.price_cents) * u128::from(t.volume),
            low_cents: t.price_cents,
            high_cents: t.price_cents,
            trade_count: 1,
        }
    }

    fn record(&mut self, t: &TradeEvent) {
        self.volume = self.volume.saturating_add(t.volume);
        self.notional_cents = self
            .notional_cents
            .saturating_add(u128::from(t.price_cents) * u128::from(t.volume));
        self.low_cents = self.low_cents.min(t.price_cents);
        self.high_cents = self.high_cents.max(t.price_cents);
        self.trade_count = self.trade_count.saturating_add(1);
    }

    fn merge(&mut self, other: &Self) {
        self.volume = self.volume.saturating_add(other.volume);
        self.notional_cents = self.notional_cents.saturating_add(other.notional_cents);
        self.low_cents = self.low_cents.min(other.low_cents);
        self.high_cents = self.high_cents.max(other.high_cents);
        self.trade_count = self.trade_count.saturating_add(other.trade_count);
    }
}

/// State owned exclusively by one `PartitionActor`.
#[derive(Debug)]
pub struct PartitionState {
    /// Partition / shard index (`0..num_partitions`).
    pub partition: usize,
    /// Total trade records processed on this partition.
    pub records_consumed: u64,
    /// Latest event-time watermark in milliseconds.
    pub watermark_ms: u64,
    /// Per-second sliding buckets (`bucket_sec -> ticker -> TickerAgg`).
    buckets: BTreeMap<u64, BTreeMap<String, TickerAgg>>,
}

impl PartitionState {
    /// Creates an empty partition state.
    pub fn new(partition: usize) -> Self {
        Self {
            partition,
            records_consumed: 0,
            watermark_ms: 0,
            buckets: BTreeMap::new(),
        }
    }

    /// Ingests one trade into its 1-second time bucket and evicts expired buckets.
    pub fn ingest(&mut self, trade: &TradeEvent) {
        self.records_consumed = self.records_consumed.saturating_add(1);
        if trade.ts_ms > self.watermark_ms {
            self.watermark_ms = trade.ts_ms;
        }
        let sec = trade.ts_ms / SLIDE_MS;
        let map = self.buckets.entry(sec).or_default();
        if let Some(agg) = map.get_mut(&trade.ticker) {
            agg.record(trade);
        } else {
            map.insert(trade.ticker.clone(), TickerAgg::from_trade(trade));
        }

        let min_keep = sec.saturating_sub(MAX_BUCKETS as u64 - 1);
        while let Some(&oldest) = self.buckets.keys().next() {
            if oldest < min_keep {
                self.buckets.remove(&oldest);
            } else {
                break;
            }
        }
    }

    /// Snapshots this partition's merged active sliding window.
    pub fn window_summary(&self) -> PartitionSummary {
        let mut merged: BTreeMap<String, TickerAgg> = BTreeMap::new();
        for bucket in self.buckets.values() {
            for (sym, agg) in bucket {
                if let Some(cur) = merged.get_mut(sym) {
                    cur.merge(agg);
                } else {
                    merged.insert(sym.clone(), agg.clone());
                }
            }
        }
        PartitionSummary {
            partition: self.partition,
            records_consumed: self.records_consumed,
            watermark_ms: self.watermark_ms,
            tickers: merged,
        }
    }
}

/// Snapshot emitted by a partition actor to the Top-K coordinator actor.
#[derive(Debug, Clone)]
pub struct PartitionSummary {
    /// Partition index.
    pub partition: usize,
    /// Cumulative records consumed.
    pub records_consumed: u64,
    /// Partition event-time watermark.
    pub watermark_ms: u64,
    /// Merged active-window per-ticker aggregates.
    pub tickers: BTreeMap<String, TickerAgg>,
}

/// One ranked entry in the Top-10 slide report.
#[derive(Debug, Clone)]
pub struct TopRow {
    /// 1-based rank.
    pub rank: usize,
    /// Stock symbol.
    pub ticker: String,
    /// Owning partition.
    pub partition: usize,
    /// Total shares traded in window.
    pub volume: u64,
    /// Share of total window volume in basis points (`0..=10000`, e.g. `245` = `24.5%`).
    pub volume_share_tenths_pct: u64,
    /// Volume-weighted average price in cents.
    pub vwap_cents: u64,
    /// Low price in cents.
    pub low_cents: u64,
    /// High price in cents.
    pub high_cents: u64,
    /// Total notional value in cents.
    pub notional_cents: u128,
    /// Number of trades.
    pub trade_count: u64,
}

/// Complete Top-10 slide report.
#[derive(Debug, Clone)]
pub struct TopReport {
    /// Window start timestamp in ms.
    pub window_start_ms: u64,
    /// Window end timestamp in ms.
    pub window_end_ms: u64,
    /// Total shares across all active tickers.
    pub total_volume: u64,
    /// Total notional value in cents.
    pub total_notional_cents: u128,
    /// Total trades in window.
    pub total_trades: u64,
    /// Count of distinct active tickers.
    pub active_tickers: usize,
    /// Ranked Top-10 rows.
    pub top: Vec<TopRow>,
}

/// Compact slide history entry displayed in the UI sidebar.
#[derive(Debug, Clone)]
pub struct SlideHistoryEntry {
    /// Slide end timestamp in ms.
    pub window_end_ms: u64,
    /// Top-ranked ticker symbol.
    pub leader_ticker: String,
    /// Top-ranked ticker volume.
    pub leader_volume: u64,
    /// Total window volume across all tickers.
    pub total_volume: u64,
}

/// Runtime metadata displayed in the dashboard topology panel.
#[derive(Debug, Clone)]
pub struct RuntimeMetadata {
    /// Network driver + leased IPv4 address string.
    pub net_desc: String,
    /// Storage driver + WAL status string.
    pub storage_desc: String,
    /// Allocator description string.
    pub allocator_desc: String,
    /// Target / architecture description string.
    pub target_desc: String,
}

/// Full coordinator state rendered to `/api/status` and `/ws/live`.
#[derive(Debug, Clone)]
pub struct CoordinatorState {
    /// Static runtime / hardware labels.
    pub meta: RuntimeMetadata,
    /// Total generated synthetic trades.
    pub trades_generated: u64,
    /// Total externally injected HTTP trades.
    pub trades_injected: u64,
    /// Total Top-10 slide reports emitted.
    pub reports_published: u64,
    /// Total per-ticker stats records emitted.
    pub stats_records_published: u64,
    /// Total WAL frames persisted to NVMe / virtio-blk.
    pub wal_frames_persisted: u64,
    /// Total WAL slides recovered from NVMe / virtio-blk on boot.
    pub wal_frames_recovered: u64,
    /// Minimum aligned watermark across all online partitions.
    pub aligned_watermark_ms: u64,
    /// Dynamic partition / online hardware core count.
    pub num_partitions: usize,
    /// Hardware APIC ID owning each partition (`len == num_partitions`).
    pub partition_apic_ids: Vec<u32>,
    /// Latest per-partition status counters (`(records_consumed, watermark_ms)`).
    pub partition_stats: Vec<(u64, u64)>,
    /// Most recent Top-10 report.
    pub latest_report: Option<TopReport>,
    /// Recent slide summaries.
    pub recent_history: Vec<SlideHistoryEntry>,
}

impl CoordinatorState {
    /// Creates an initialized coordinator state for `num_partitions` dynamic shards.
    pub fn new(meta: RuntimeMetadata, num_partitions: usize, partition_apic_ids: Vec<u32>) -> Self {
        let num_partitions = num_partitions.max(1);
        Self {
            meta,
            trades_generated: 0,
            trades_injected: 0,
            reports_published: 0,
            stats_records_published: 0,
            wal_frames_persisted: 0,
            wal_frames_recovered: 0,
            aligned_watermark_ms: 0,
            num_partitions,
            partition_apic_ids,
            partition_stats: vec![(0, 0); num_partitions],
            latest_report: None,
            recent_history: Vec::new(),
        }
    }

    /// Restores slide sequence counter and recent slide history recovered from
    /// CRC32C-verified `journal-core` WAL pages on boot.
    pub fn restore_from_wal(
        &mut self,
        recovered_frames: u64,
        last_seq: u64,
        mut history: Vec<SlideHistoryEntry>,
    ) {
        self.wal_frames_recovered = recovered_frames;
        self.wal_frames_persisted = recovered_frames;
        self.reports_published = last_seq;
        if history.len() > MAX_HISTORY {
            let drop_n = history.len() - MAX_HISTORY;
            history.drain(..drop_n);
        }
        self.recent_history = history;
    }

    /// Parses a persisted WAL slide summary string (`"slide=N:leader=SYM:vol=V:total=T"`)
    /// back into a [`SlideHistoryEntry`] for cold-boot recovery.
    pub fn parse_wal_slide_summary(summary: &str, window_end_ms: u64) -> Option<SlideHistoryEntry> {
        let mut leader_ticker: Option<&str> = None;
        let mut leader_volume: Option<u64> = None;
        let mut total_volume: Option<u64> = None;
        for part in summary.split(':') {
            if let Some(v) = part.strip_prefix("leader=") {
                leader_ticker = Some(v);
            } else if let Some(v) = part.strip_prefix("vol=") {
                leader_volume = v.parse::<u64>().ok();
            } else if let Some(v) = part.strip_prefix("total=") {
                total_volume = v.parse::<u64>().ok();
            }
        }
        Some(SlideHistoryEntry {
            window_end_ms,
            leader_ticker: String::from(leader_ticker?),
            leader_volume: leader_volume?,
            total_volume: total_volume?,
        })
    }

    /// Merges all dynamic partition summaries into a fresh Top-10 report.
    pub fn publish_slide(&mut self, summaries: &[PartitionSummary], now_ms: u64) -> String {
        let mut min_wm = u64::MAX;
        let mut combined: BTreeMap<String, TickerAgg> = BTreeMap::new();

        for s in summaries {
            if s.partition < self.partition_stats.len() {
                self.partition_stats[s.partition] = (s.records_consumed, s.watermark_ms);
            }
            if s.watermark_ms > 0 {
                min_wm = min_wm.min(s.watermark_ms);
            }
            for (sym, agg) in &s.tickers {
                if let Some(cur) = combined.get_mut(sym) {
                    cur.merge(agg);
                } else {
                    combined.insert(sym.clone(), agg.clone());
                }
            }
        }

        let aligned_wm = if min_wm == u64::MAX { now_ms } else { min_wm };
        self.aligned_watermark_ms = aligned_wm;

        let mut total_volume = 0u64;
        let mut total_notional = 0u128;
        let mut total_trades = 0u64;
        let mut rows: Vec<(String, TickerAgg)> = Vec::with_capacity(combined.len());
        for (sym, agg) in combined {
            total_volume = total_volume.saturating_add(agg.volume);
            total_notional = total_notional.saturating_add(agg.notional_cents);
            total_trades = total_trades.saturating_add(agg.trade_count);
            rows.push((sym, agg));
        }

        let active_tickers = rows.len();
        rows.sort_by(|a, b| b.1.volume.cmp(&a.1.volume).then_with(|| a.0.cmp(&b.0)));

        let top: Vec<TopRow> = rows
            .into_iter()
            .take(10)
            .enumerate()
            .map(|(i, (ticker, agg))| {
                let vwap_cents = if agg.volume > 0 {
                    (agg.notional_cents / u128::from(agg.volume)) as u64
                } else {
                    agg.low_cents
                };
                let share_tenths = if total_volume > 0 {
                    (u128::from(agg.volume) * 1000 / u128::from(total_volume)) as u64
                } else {
                    0
                };
                TopRow {
                    rank: i + 1,
                    ticker,
                    partition: agg.partition,
                    volume: agg.volume,
                    volume_share_tenths_pct: share_tenths,
                    vwap_cents,
                    low_cents: agg.low_cents,
                    high_cents: agg.high_cents,
                    notional_cents: agg.notional_cents,
                    trade_count: agg.trade_count,
                }
            })
            .collect();

        let wal_summary = if let Some(leader) = top.first() {
            if self.recent_history.len() >= MAX_HISTORY {
                self.recent_history.remove(0);
            }
            self.recent_history.push(SlideHistoryEntry {
                window_end_ms: aligned_wm,
                leader_ticker: leader.ticker.clone(),
                leader_volume: leader.volume,
                total_volume,
            });
            format!(
                "slide={}:leader={}:vol={}:total={}",
                self.reports_published + 1,
                leader.ticker,
                leader.volume,
                total_volume
            )
        } else {
            format!("slide={}:empty", self.reports_published + 1)
        };

        self.reports_published = self.reports_published.saturating_add(1);
        self.stats_records_published = self
            .stats_records_published
            .saturating_add(active_tickers as u64);
        self.latest_report = Some(TopReport {
            window_start_ms: aligned_wm.saturating_sub(WINDOW_MS),
            window_end_ms: aligned_wm,
            total_volume,
            total_notional_cents: total_notional,
            total_trades,
            active_tickers,
            top,
        });

        wal_summary
    }

    /// Formats the JSON snapshot expected by `static/app.js` (`/api/status`).
    pub fn to_snapshot_json(&self) -> String {
        let total_consumed: u64 = self.partition_stats.iter().map(|(c, _)| *c).sum();
        let mut out = String::with_capacity(4096);
        let _ = write!(
            out,
            "{{\"config\":{{\"window_ms\":{},\"slide_ms\":{},\"partitions\":{},\"shards\":{},\"brokers\":[\"{}\"],\"trades_topic\":\"{}\",\"stats_topic\":\"{}\",\"top_topic\":\"{}\",\"generator_enabled\":true}},\"total_consumed\":{},\"trades_generated\":{},\"reports_published\":{},\"stats_records_published\":{},\"wal_frames_persisted\":{},\"wal_frames_recovered\":{},\"aligned_watermark_ms\":{},\"partitions\":[",
            WINDOW_MS,
            SLIDE_MS,
            self.num_partitions,
            self.num_partitions,
            json_escape(&self.meta.net_desc),
            json_escape(&self.meta.storage_desc),
            json_escape(&self.meta.allocator_desc),
            json_escape(&self.meta.target_desc),
            total_consumed,
            self.trades_generated + self.trades_injected,
            self.reports_published,
            self.stats_records_published,
            self.wal_frames_persisted,
            self.wal_frames_recovered,
            self.aligned_watermark_ms,
        );

        for (p, &(recs, wm)) in self.partition_stats.iter().enumerate() {
            if p > 0 {
                out.push(',');
            }
            let apic = self.partition_apic_ids.get(p).copied().unwrap_or(p as u32);
            let _ = write!(
                out,
                "{{\"partition\":{},\"shard_id\":{},\"apic_id\":{},\"connected\":true,\"records_consumed\":{},\"last_offset\":{},\"watermark_ms\":{}}}",
                p, p, apic, recs, recs, wm
            );
        }
        out.push_str("],\"latest_report\":");

        if let Some(rep) = &self.latest_report {
            let _ = write!(
                out,
                "{{\"window_start_ms\":{},\"window_end_ms\":{},\"total_volume\":{},\"total_notional_cents\":{},\"total_trades\":{},\"active_tickers\":{},\"top\":[",
                rep.window_start_ms,
                rep.window_end_ms,
                rep.total_volume,
                rep.total_notional_cents,
                rep.total_trades,
                rep.active_tickers
            );
            for (i, row) in rep.top.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let whole = row.volume_share_tenths_pct / 10;
                let frac = row.volume_share_tenths_pct % 10;
                let _ = write!(
                    out,
                    "{{\"rank\":{},\"ticker\":\"{}\",\"partition\":{},\"volume\":{},\"volume_share_pct\":{}.{},\"vwap_cents\":{},\"low_cents\":{},\"high_cents\":{},\"notional_cents\":{},\"trade_count\":{}}}",
                    row.rank,
                    json_escape(&row.ticker),
                    row.partition,
                    row.volume,
                    whole,
                    frac,
                    row.vwap_cents,
                    row.low_cents,
                    row.high_cents,
                    row.notional_cents,
                    row.trade_count
                );
            }
            out.push_str("]}");
        } else {
            out.push_str("null");
        }

        out.push_str(",\"recent_history\":[");
        for (i, h) in self.recent_history.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"window_end_ms\":{},\"leader_ticker\":\"{}\",\"leader_volume\":{},\"total_volume\":{}}}",
                h.window_end_ms,
                json_escape(&h.leader_ticker),
                h.leader_volume,
                h.total_volume
            );
        }
        out.push_str("]}");
        out
    }

    /// Formats the WebSocket envelope `{"kind":"snapshot","snapshot":...}`.
    pub fn to_ws_event_json(&self) -> String {
        let snap = self.to_snapshot_json();
        let mut out = String::with_capacity(snap.len() + 32);
        out.push_str("{\"kind\":\"snapshot\",\"snapshot\":");
        out.push_str(&snap);
        out.push('}');
        out
    }
}

/// Parses a minimal `POST /api/trade` body such as
/// `{"ticker":"NVDA","price_cents":14250,"qty":500}` without `serde`.
pub fn parse_trade_json(body: &str, now_ms: u64, num_partitions: usize) -> Option<TradeEvent> {
    let ticker = extract_json_string(body, "ticker")?;
    if ticker.is_empty() || ticker.len() > 12 {
        return None;
    }
    let price_cents = extract_json_u64(body, "price_cents")?;
    let volume = extract_json_u64(body, "qty").or_else(|| extract_json_u64(body, "volume"))?;
    if price_cents == 0 || volume == 0 {
        return None;
    }
    let sym = ticker.to_ascii_uppercase();
    let partition = partition_for_ticker(&sym, num_partitions);
    Some(TradeEvent {
        ticker: sym,
        partition,
        price_cents,
        volume,
        ts_ms: now_ms,
    })
}

fn extract_json_string<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{key}\"");
    let pos = json.find(&pat)?;
    let rest = &json[pos + pat.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let after_q = after.strip_prefix('"')?;
    let end = after_q.find('"')?;
    Some(&after_q[..end])
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\"");
    let pos = json.find(&pat)?;
    let rest = &json[pos + pat.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}
