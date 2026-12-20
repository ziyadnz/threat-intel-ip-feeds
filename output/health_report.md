# IP Blacklist Aggregator - Health Report

**Date:** 2026-12-20T22:24:25.333435+00:00
**Duration:** 187.9s
**Successful:** 17/19
**Fresh Fetches:** 17
**Sources Using Cache:** 2

## Cache Usage

Cache reuse is separated from a fresh successful fetch. Duration includes requests, retries, and waits.

| Source | Reason | Cache Observed At (UTC) | Cache Age at Run Start | Fetch Duration |
|--------|--------|-------------------------|------------------------|----------------|
| CINS Army | Fetch failed: ConnectTimeout: HTTPSConnectionPool(host='cinsscore.com', port=443): Max retries exceeded with url: /list/ci-badguys.txt (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='cinsscore.com', port=443) at 0x7fda85d07390&gt;, 'Connection to cinsscore.com timed out. (connect timeout=60)')) | 2026-12-20T18:22:58.367963+00:00 | 4h 1m 26s | 186.23s |
| SGB (Turkiye) | Fetch failed: ConnectTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Max retries exceeded with url: /api/address/index?type=ip&amp;page=1&amp;per-page=9999 (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='siberguvenlik.gov.tr', port=443) at 0x7fda85d07610&gt;, 'Connection to siberguve | 2026-12-20T18:23:06.046502+00:00 | 4h 1m 19s | 186.52s |

## Failed Sources This Run

| Source | Error | Cached |
|--------|------|--------|
| CINS Army | ConnectTimeout: HTTPSConnectionPool(host='cinsscore.com', port=443): Max retries exceeded with url: /list/ci-badguys.txt (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='cinsscore.com', port=443) at 0x7fda85d07390&gt;, 'Connection to cinsscore.com timed out. (connect timeout=60)')) | 15,000 IPs from cache |
| SGB (Turkiye) | ConnectTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Max retries exceeded with url: /api/address/index?type=ip&amp;page=1&amp;per-page=9999 (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='siberguvenlik.gov.tr', port=443) at 0x7fda85d07610&gt;, 'Connection to siberguvenlik.gov.tr timed out. (connect timeout=60)')) | 10,000 IPs from cache |

## Deduplication & Source Overlap

| Metric | Value |
|--------|-------|
| Unique to single source | 56,110 |
| Found in multiple sources | 49,832 |
| Max source overlap | 8 |
| Avg sources per IP | 1.86 |

### Per-Source Contribution

| Source | Unique | Shared | Unique % |
|--------|--------|--------|----------|
| RTBH (Turkiye) | 22,054 | 25,084 | 46.8% |
| Stamparm IPsum | 12,675 | 30,241 | 29.5% |
| SGB (Turkiye) | 9,626 | 374 | 96.3% |
| CINS Army | 5,690 | 9,310 | 37.9% |
| AbuseIPDB | 2,433 | 7,567 | 24.3% |
| Spamhaus DROP | 1,762 | 0 | 100.0% |
| Tor Exit Nodes | 463 | 884 | 34.4% |
| GreenSnow | 402 | 1,444 | 21.8% |
| BinaryDefense | 382 | 2,214 | 14.7% |
| AlienVault OTX | 309 | 104 | 74.8% |
| Blocklist.de (all) | 196 | 26,796 | 0.7% |
| Spamhaus DROPv6 | 91 | 0 | 100.0% |
| Emerging Threats | 19 | 1,802 | 1.0% |
| Blocklist.de (strongips) | 8 | 265 | 2.9% |
| Blocklist.de (ssh) | 0 | 4,708 | 0.0% |
| Blocklist.de (mail) | 0 | 14,061 | 0.0% |
| Blocklist.de (apache) | 0 | 11,977 | 0.0% |
| Blocklist.de (bots) | 0 | 3,573 | 0.0% |
| Blocklist.de (bruteforcelogin) | 0 | 895 | 0.0% |

### Top Source Pair Overlaps

| Pair | Shared IPs |
|------|-----------|
| Stamparm IPsum & RTBH (Turkiye) | 19,971 |
| Blocklist.de (all) & Blocklist.de (mail) | 14,048 |
| Blocklist.de (all) & Blocklist.de (apache) | 11,977 |
| Blocklist.de (all) & RTBH (Turkiye) | 11,244 |
| Blocklist.de (all) & Stamparm IPsum | 9,016 |
| CINS Army & Stamparm IPsum | 8,705 |
| Blocklist.de (mail) & Blocklist.de (apache) | 7,711 |
| Stamparm IPsum & AbuseIPDB | 6,036 |
| Blocklist.de (all) & Blocklist.de (ssh) | 4,698 |
| Blocklist.de (mail) & RTBH (Turkiye) | 4,531 |

## Consecutively Failing Sources

| Source | Failures | Last Failure | Reason |
|--------|----------|-------------|--------|
| CINS Army | 1 | 2026-12-20 | ConnectTimeout: HTTPSConnectionPool(host='cinsscore.com', port=443): Max retries exceeded with url: /list/ci-badguys.txt (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='cinsscore.com', port=443) at 0x7fda85d07390&gt;, 'Connection to cinsscore.com timed out. (connect timeout=60)')) |
| SGB (Turkiye) | 1 | 2026-12-20 | ConnectTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Max retries exceeded with url: /api/address/index?type=ip&amp;page=1&amp;per-page=9999 (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='siberguvenlik.gov.tr', port=443) at 0x7fda85d07610&gt;, 'Connection to siberguvenlik.gov.tr ti |

## All Sources

| Source | IPs | Status | Fetch Duration | Details |
|--------|-----|--------|----------------|---------|
| RTBH (Turkiye) | 47,138 | OK | 1.52s | Fresh fetch |
| Stamparm IPsum | 42,916 | OK | 1.28s | Fresh fetch |
| Blocklist.de (all) | 26,992 | OK | 0.79s | Fresh fetch |
| CINS Army | 15,000 | CACHED | 186.23s | Fetch failed: ConnectTimeout: HTTPSConnectionPool(host='cinsscore.com', port=443): Max retries exceeded with url: /list/ci-badguys.txt (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='cinsscore.com', port=443) at 0x7fda85d07390&gt;, 'Connection to cinsscore.com timed out. (connect timeout=60)')) |
| Blocklist.de (mail) | 14,061 | OK | 0.38s | Fresh fetch |
| Blocklist.de (apache) | 11,977 | OK | 0.49s | Fresh fetch |
| AbuseIPDB | 10,000 | OK | 0.50s | Fresh fetch |
| SGB (Turkiye) | 10,000 | CACHED | 186.52s | Fetch failed: ConnectTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Max retries exceeded with url: /api/address/index?type=ip&amp;page=1&amp;per-page=9999 (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='siberguvenlik.gov.tr', port=443) at 0x7fda85d07610&gt;, 'Connection to siberguve |
| Blocklist.de (ssh) | 4,708 | OK | 0.22s | Fresh fetch |
| Blocklist.de (bots) | 3,573 | OK | 0.22s | Fresh fetch |
| BinaryDefense | 2,596 | OK | 0.41s | Fresh fetch |
| GreenSnow | 1,846 | OK | 0.58s | Fresh fetch |
| Emerging Threats | 1,821 | OK | 0.20s | Fresh fetch |
| Spamhaus DROP | 1,762 | OK | 0.04s | Fresh fetch |
| Tor Exit Nodes | 1,347 | OK | 0.45s | Fresh fetch |
| Blocklist.de (bruteforcelogin) | 895 | OK | 0.19s | Fresh fetch |
| AlienVault OTX | 413 | OK | 13.40s | Fresh fetch |
| Blocklist.de (strongips) | 273 | OK | 0.15s | Fresh fetch |
| Spamhaus DROPv6 | 91 | OK | 0.08s | Fresh fetch |
