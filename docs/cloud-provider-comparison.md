# D3c0ix Cloud Provider Comparison

This comparison evaluates hosting options for D3c0ix's **Control Plane (Zone C)**, **Public Deception Edge (Zone B)**, and **Isolated Analysis Workers (Zone D)**. No paid resources are provisioned without owner approval.

| Provider | Region | Specs (Typical) | Monthly Estimate | Persistence & Idle Policy | ARM/x86 & Redroid Fit | Recommended Role |
|---|---|---|---|---|---|---|
| **InstaBox** | Dev cloud | Plan-dependent | Free / tiered | Temporary dev workspace; subject to idle pause (`instabox.sh/docs/pricing.md`) | x86_64 dev/build | Remote dev, APK/dashboard builds, integration tests — **NOT** permanent prod |
| **Oracle Cloud Always Free** | Home region (varies) | Up to 4 OCPU Ampere A1 + 24 GB RAM | \$0 (Always Free) | Persistent block volume; **idle reclamation risk** & capacity contention | ARM64 (needs ARM64 Redroid images) | Lab/demo hosting only; not guaranteed SLA for prod |
| **Hetzner Cloud (Singapore)** | `sin` (Singapore) | CPX21/CPX31 (3–4 vCPU, 4–8 GB RAM, 80–160 GB NVMe) | ~€7–€15/mo + IPv4/VAT | Persistent NVMe, always-on, predictable traffic | x86_64 (good for Docker + Playwright; Redroid needs binder/ashmem kernel) | **Recommended** always-on Control Plane + Decoy Edge |
| **Render / Railway Free** | US/EU/SG | 512 MB RAM, ephemeral disk | \$0 | Sleeps on idle, ephemeral disk, strict limits | Container-only (no nested Android) | **Not recommended** for permanent D3c0ix prod |

## Recommendation
- Use **Hetzner Singapore (x86_64, >= 4 vCPU / 8 GB RAM)** for the always-on Control Plane + Decoy Edge + Playwright Browser Worker (`docker-compose.prod.yml`).
- Run **Redroid dynamic analysis (`honey_phone`)** on a dedicated disposable x86_64/ARM64 Linux worker node with `binder_linux` / `ashmem_linux` kernel modules loaded — never co-locate untrusted APK execution on the Control Plane host.

