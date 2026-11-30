# IP Blacklist Aggregator - Health Report

**Date:** 2026-11-30T08:39:53.720764+00:00
**Duration:** 189.03s
**Successful:** 18/19
**Fresh Fetches:** 18
**Sources Using Cache:** 1

## Cache Usage

Cache reuse is separated from a fresh successful fetch. Duration includes requests, retries, and waits.

| Source | Reason | Cache Observed At (UTC) | Cache Age at Run Start | Fetch Duration |
|--------|--------|-------------------------|------------------------|----------------|
| SGB (Turkiye) | Fetch failed: ConnectTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Max retries exceeded with url: /api/address/index?type=ip&amp;page=1&amp;per-page=9999 (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='siberguvenlik.gov.tr', port=443) at 0x7c3da5703610&gt;, 'Connection to siberguve | 2026-11-30T00:16:45.072695+00:00 | 8h 23m 8s | 187.32s |

## Failed Sources This Run

| Source | Error | Cached |
|--------|------|--------|
| SGB (Turkiye) | ConnectTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Max retries exceeded with url: /api/address/index?type=ip&amp;page=1&amp;per-page=9999 (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='siberguvenlik.gov.tr', port=443) at 0x7c3da5703610&gt;, 'Connection to siberguvenlik.gov.tr timed out. (connect timeout=60)')) | 10,000 IPs from cache |

## Deduplication & Source Overlap

| Metric | Value |
|--------|-------|
| Unique to single source | 52,124 |
| Found in multiple sources | 41,764 |
| Max source overlap | 9 |
| Avg sources per IP | 1.87 |

### Per-Source Contribution

| Source | Unique | Shared | Unique % |
|--------|--------|--------|----------|
| RTBH (Turkiye) | 22,629 | 20,394 | 52.6% |
| Stamparm IPsum | 10,414 | 27,962 | 27.1% |
| SGB (Turkiye) | 9,656 | 344 | 96.6% |
| CINS Army | 5,159 | 9,841 | 34.4% |
| Spamhaus DROP | 1,726 | 0 | 100.0% |
| AbuseIPDB | 1,348 | 8,652 | 13.5% |
| Tor Exit Nodes | 380 | 876 | 30.3% |
| GreenSnow | 336 | 2,594 | 11.5% |
| AlienVault OTX | 222 | 73 | 75.3% |
| BinaryDefense | 97 | 832 | 10.4% |
| Spamhaus DROPv6 | 90 | 0 | 100.0% |
| Blocklist.de (all) | 23 | 21,506 | 0.1% |
| Blocklist.de (apache) | 23 | 9,359 | 0.2% |
| Emerging Threats | 16 | 561 | 2.8% |
| Blocklist.de (strongips) | 5 | 274 | 1.8% |
| Blocklist.de (ssh) | 0 | 4,230 | 0.0% |
| Blocklist.de (mail) | 0 | 13,852 | 0.0% |
| Blocklist.de (bots) | 0 | 1,702 | 0.0% |
| Blocklist.de (bruteforcelogin) | 0 | 829 | 0.0% |

### Top Source Pair Overlaps

| Pair | Shared IPs |
|------|-----------|
| Stamparm IPsum & RTBH (Turkiye) | 17,332 |
| Blocklist.de (all) & Blocklist.de (mail) | 13,852 |
| CINS Army & Stamparm IPsum | 9,429 |
| Blocklist.de (all) & Stamparm IPsum | 9,370 |
| Blocklist.de (all) & Blocklist.de (apache) | 9,314 |
| Blocklist.de (all) & RTBH (Turkiye) | 9,037 |
| Stamparm IPsum & AbuseIPDB | 7,788 |
| Blocklist.de (mail) & Blocklist.de (apache) | 7,711 |
| RTBH (Turkiye) & AbuseIPDB | 5,792 |
| Blocklist.de (mail) & RTBH (Turkiye) | 4,734 |

## Consecutively Failing Sources

| Source | Failures | Last Failure | Reason |
|--------|----------|-------------|--------|
| SGB (Turkiye) | 1 | 2026-11-30 | ConnectTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Max retries exceeded with url: /api/address/index?type=ip&amp;page=1&amp;per-page=9999 (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='siberguvenlik.gov.tr', port=443) at 0x7c3da5703610&gt;, 'Connection to siberguvenlik.gov.tr ti |

## All Sources

| Source | IPs | Status | Fetch Duration | Details |
|--------|-----|--------|----------------|---------|
| RTBH (Turkiye) | 43,023 | OK | 2.45s | Fresh fetch |
| Stamparm IPsum | 38,376 | OK | 2.51s | Fresh fetch |
| Blocklist.de (all) | 21,529 | OK | 1.31s | Fresh fetch |
| CINS Army | 15,000 | OK | 1.13s | Fresh fetch |
| Blocklist.de (mail) | 13,852 | OK | 1.26s | Fresh fetch |
| AbuseIPDB | 10,000 | OK | 0.93s | Fresh fetch |
| SGB (Turkiye) | 10,000 | CACHED | 187.32s | Fetch failed: ConnectTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Max retries exceeded with url: /api/address/index?type=ip&amp;page=1&amp;per-page=9999 (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='siberguvenlik.gov.tr', port=443) at 0x7c3da5703610&gt;, 'Connection to siberguve |
| Blocklist.de (apache) | 9,382 | OK | 0.76s | Fresh fetch |
| Blocklist.de (ssh) | 4,230 | OK | 0.26s | Fresh fetch |
| GreenSnow | 2,930 | OK | 3.63s | Fresh fetch |
| Spamhaus DROP | 1,726 | OK | 0.09s | Fresh fetch |
| Blocklist.de (bots) | 1,702 | OK | 0.28s | Fresh fetch |
| Tor Exit Nodes | 1,256 | OK | 0.73s | Fresh fetch |
| BinaryDefense | 929 | OK | 0.45s | Fresh fetch |
| Blocklist.de (bruteforcelogin) | 829 | OK | 0.22s | Fresh fetch |
| Emerging Threats | 577 | OK | 0.19s | Fresh fetch |
| AlienVault OTX | 295 | OK | 14.83s | Fresh fetch |
| Blocklist.de (strongips) | 279 | OK | 0.18s | Fresh fetch |
| Spamhaus DROPv6 | 90 | OK | 0.07s | Fresh fetch |
