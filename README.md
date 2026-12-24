# `glommio-metal-ticker`

Pure-Rust, zero-Linux bare-metal UEFI unikernel running a live partitioned Top-10 stock ticker with an embedded web dashboard and RFC 6455 WebSocket push.

The same compiled `.efi` binary boots directly under both **local QEMU + OVMF** (VirtIO + NVMe) and **AWS EC2 Nitro UEFI** (AWS ENA + NVMe) with automatic PCIe hardware detection and DHCPv4 networking.

## Stack (100% Pure Rust, Zero OS Kernel)

- **Layer 0:** [`glommio-metal-hal`](https://github.com/slipstreamhq/glommio-metal-hal) + `glommio-metal-shardheap` (`#[global_allocator]` backed by `shardheap`)
- **Layer 1:** [`glommio-metal-runtime`](https://github.com/slipstreamhq/glommio-metal-runtime) (`MetalEarlyBoot` / `MetalKernel` W^X SMP on x86_64 & aarch64, `ShardHeapHooks`, `MetalExecutor`, IDT/GICv3, Local APIC / EL1 timer idle)
- **Layer 2:** [`glommio-metal-drivers`](https://github.com/slipstreamhq/glommio-metal-drivers) (PCIe ECAM, `IoTopologyPolicy`, AWS Nitro `EnaDevice` / `VirtioNet`, pipelined PCIe `NvmeController` / `VirtioBlk`, `VirtioRng`, `i6300esb` watchdog, CRC32C NVMe `CrashStore` + `install_nvme_crash_hook`)
- **Layer 3:** [`glommio-metal-net`](https://github.com/slipstreamhq/glommio-metal-net) (`MetalNetPool` per-core `smoltcp` + DHCPv4 + ARP snooping + `MetalUdpSocket`, hardware AES-NI/ARMv8-CE/SHA-NI crypto, `rustls` TLS 1.3, [`quic-core`](https://github.com/slipstreamhq/quic-core) QUIC v1 / HTTP/3 `MetalH3Server`, and `MetalHttpWsServer` over [`ws-core`](https://github.com/slipstreamhq/ws-core))
- **Layer 4:** [`glommio-metal-node`](https://github.com/slipstreamhq/glommio-metal-cluster) (`direct` SDK: `MetalDirectNode`, `DirectCoreHandler`, `metal_direct_main!` 17-LOC UEFI entry point, and opt-in `actor` support) + [`journal-core`](https://github.com/slipstreamhq/journal-core) (CRC32C WAL slide persistence & recovery) + [`actor-core`](https://github.com/slipstreamhq/actor-core) (dynamic N-core partitioned trade aggregation actors + sliding-window Top-10 coordinator) inside `#![forbid(unsafe_code)]` app modules (`app`, `routes`, `ticker`)

## Endpoints

- `GET /`, `/style.css`, `/app.js`: Embedded live Top-10 stock dashboard (HTTP/1.1, TLS 1.3, and HTTP/3)
- `GET /ws/live`: RFC 6455 WebSocket (`ws://:8080` and `wss://:8443`) streaming 1-second Top-10 snapshots
- `GET /api/status`: Current Top-10 JSON snapshot
- `GET /health`: Plain-text liveness probe (NIC driver, I/O mode, leased IP, TLS/H3/UDP counters, report count, WAL frames)
- `GET /metrics`: Prometheus exposition metrics (including `metal_http_requests_total`, `metal_tls_requests_total`, `metal_h3_requests_total`, NVMe WAL latency, and crash recovery)
- `GET /api/last-crash`: JSON record of any prior W^X / CPU exception recovered from the reserved NVMe crash sector
- `POST /api/trade`: Inject a trade (`{"ticker":"NVDA","price_cents":14250,"qty":500}`)
- `UDP :9000`: Zero-copy `PING`, `HEALTH`, and live Top-10 `QUOTE` datagrams

## Run Locally in QEMU

```bash
# Automated end-to-end test (GPT UEFI boot + NVMe WAL + DHCPv4 + HTTP + WebSocket)
./scripts/run-qemu-smoke.sh

# Interactive browser demo at http://127.0.0.1:8080/
./scripts/run-qemu.sh
```

## Deploy to AWS EC2 Nitro (Zero Secrets in Repo)

All AWS scripts use your local AWS CLI session (`aws login`) and tag every resource with `Project=glommio-metal-ticker`. No keys, account IDs, or VPC IDs are stored in this repo.

```bash
# 1. Authenticate with short-lived browser credentials (no static keys)
aws login

# 2. Build the release UEFI unikernel, upload sparse 512 KiB blocks via EBS Direct APIs,
#    and register an x86_64 UEFI + ENA AMI
./scripts/aws-publish-ami.sh

# 3. Launch a cheap Nitro instance (defaults to t3.micro Spot, locked to your current IP/32)
./scripts/aws-up.sh

# 4. Tear down everything cleanly when done (add --all to also remove AMI & snapshot)
./scripts/aws-down.sh --all
```

## License

Dual-licensed under Apache-2.0 OR MIT.
