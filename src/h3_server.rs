//! Pure `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` bare-metal HTTP/3
//! (QUIC v1 RFC 9000/9001/9002 + RFC 9114/9204) server over
//! [`glommio_metal_drivers::MetalQuicEndpoint`].

#![forbid(unsafe_code)]

use alloc::{collections::BTreeMap, string::String, vec, vec::Vec};

use glommio_metal_drivers::{
    MetalQuicEndpoint,
    quic_core::{ConnId, H3_ALPN, H3Connection, H3Event},
};
use smoltcp::iface::SocketSet;

use crate::http_ws::{LiveTelemetry, StaticTelemetry, TLS_LISTEN_PORT, format_health_into};

#[cfg(feature = "qemu-exit")]
static BULK_H3_PAYLOAD: [u8; 16_384] = [b'G'; 16_384];

#[cfg(feature = "qemu-exit")]
fn parse_query_usize(raw_path: &str, key: &str, default: usize) -> usize {
    let Some((_, qs)) = raw_path.split_once('?') else {
        return default;
    };
    for pair in qs.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
            && let Ok(n) = v.parse::<usize>()
        {
            return n;
        }
    }
    default
}

/// Core-local HTTP/3 server bound to UDP `:8443` with hardware-accelerated
/// QUIC v1 packet protection and zero-copy `MetalUdpSocket` datagram rings.
pub struct H3Server {
    quic: MetalQuicEndpoint,
    conns: BTreeMap<ConnId, H3Connection>,
    h3_reqs: u64,
    health_buf: String,
    static_telemetry: StaticTelemetry,
}

impl H3Server {
    /// Binds an HTTP/3 server on UDP [`TLS_LISTEN_PORT`] (`:8443`) for logical
    /// RSS core `core_id`, sharing the unikernel's Ed25519 certificate and key.
    pub fn bind(
        sockets: &mut SocketSet<'_>,
        core_id: u8,
        max_connections: usize,
        cert_der: Vec<u8>,
        pkcs8_key_der: &[u8],
        static_telemetry: StaticTelemetry,
    ) -> Self {
        let quic = MetalQuicEndpoint::bind_server(
            sockets,
            TLS_LISTEN_PORT,
            64,
            128,
            core_id,
            max_connections,
            vec![cert_der],
            pkcs8_key_der,
            vec![H3_ALPN.to_vec()],
        )
        .expect("bind bare-metal QUIC/HTTP3 UDP :8443");
        Self {
            quic,
            conns: BTreeMap::new(),
            h3_reqs: 0,
            health_buf: String::with_capacity(384),
            static_telemetry,
        }
    }

    /// Total HTTP/3 requests served on this core.
    #[inline]
    pub const fn requests_served(&self) -> u64 {
        self.h3_reqs
    }

    /// Earliest QUIC timer deadline (`us`) across active connections, if any.
    #[inline]
    pub fn next_timeout_us(&self, now_us: u64) -> Option<u64> {
        self.quic.next_timeout_us(now_us)
    }

    /// Processes inbound QUIC UDP datagrams, dispatches completed HTTP/3
    /// requests, drives QUIC timers, and flushes outbound QUIC datagrams.
    ///
    /// Returns `(rx_datagrams, tx_datagrams)`.
    #[allow(clippy::too_many_arguments)]
    pub fn poll(
        &mut self,
        sockets: &mut SocketSet<'_>,
        now_us: u64,
        live: &LiveTelemetry<'_>,
        tls_reqs: u64,
        timeouts: u64,
        ws_clients: usize,
        latest_snap_json: &str,
    ) -> (usize, usize) {
        let conns = &mut self.conns;
        let h3_reqs = &mut self.h3_reqs;
        let health_buf = &mut self.health_buf;
        let static_tel = &self.static_telemetry;

        let rx = self.quic.poll_ingress(sockets, now_us, |cid, conn| {
            let h3 = conns.entry(cid).or_insert_with(|| H3Connection::new(true));
            while let Ok(Some(ev)) = h3.poll(conn) {
                if let H3Event::Request {
                    stream_id, path, ..
                } = ev
                {
                    *h3_reqs = h3_reqs.saturating_add(1);
                    let route = path.split('?').next().unwrap_or(path.as_str());
                    match route {
                        "/health" => {
                            format_health_into(
                                health_buf, static_tel, live, tls_reqs, timeouts, ws_clients,
                            );
                            let _ = h3.send_response(
                                conn,
                                stream_id,
                                200,
                                &[("content-type", "text/plain")],
                                health_buf.as_bytes(),
                                true,
                            );
                        }
                        "/api/status" => {
                            let _ = h3.send_response(
                                conn,
                                stream_id,
                                200,
                                &[("content-type", "application/json")],
                                latest_snap_json.as_bytes(),
                                true,
                            );
                        }
                        #[cfg(feature = "qemu-exit")]
                        "/bench/bulk" => {
                            let bytes = parse_query_usize(&path, "bytes", BULK_H3_PAYLOAD.len())
                                .clamp(1, BULK_H3_PAYLOAD.len());
                            let _ = h3.send_response(
                                conn,
                                stream_id,
                                200,
                                &[("content-type", "application/octet-stream")],
                                &BULK_H3_PAYLOAD[..bytes],
                                true,
                            );
                        }
                        _ => {
                            let _ = h3.send_response(
                                conn,
                                stream_id,
                                404,
                                &[("content-type", "text/plain")],
                                b"not found\n",
                                true,
                            );
                        }
                    }
                }
            }
        });

        let tx = self.quic.flush_egress(sockets, now_us);
        // Reap H3 state for any QUIC connections closed by timeout or CONNECTION_CLOSE.
        if !self.conns.is_empty() {
            let ep = self.quic.endpoint();
            self.conns.retain(|cid, _| ep.get(*cid).is_some());
        }
        (rx, tx)
    }
}
