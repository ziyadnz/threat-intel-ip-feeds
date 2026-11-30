# IP Blacklist Aggregator - Health Report

**Date:** 2026-11-30T22:36:29.489045+00:00
**Duration:** 159.43s
**Successful:** 18/19
**Fresh Fetches:** 18
**Sources Using Cache:** 1

## Cache Usage

Cache reuse is separated from a fresh successful fetch. Duration includes requests, retries, and waits.

| Source | Reason | Cache Observed At (UTC) | Cache Age at Run Start | Fetch Duration |
|--------|--------|-------------------------|------------------------|----------------|
| SGB (Turkiye) | Fetch failed: ConnectTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Max retries exceeded with url: /api/address/index?type=ip&amp;page=1&amp;per-page=9999 (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='siberguvenlik.gov.tr', port=443) at 0x780f3968b750&gt;, 'Connection to siberguve | 2026-11-30T00:16:45.072695+00:00 | 22h 19m 44s | 142.44s |

## Failed Sources This Run

| Source | Error | Cached |
|--------|------|--------|
| SGB (Turkiye) | ConnectTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Max retries exceeded with url: /api/address/index?type=ip&amp;page=1&amp;per-page=9999 (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='siberguvenlik.gov.tr', port=443) at 0x780f3968b750&gt;, 'Connection to siberguvenlik.gov.tr timed out. (connect timeout=60)')) | 10,000 IPs from cache |

## Deduplication & Source Overlap

| Metric | Value |
|--------|-------|
| Unique to single source | 51,086 |
| Found in multiple sources | 43,078 |
| Max source overlap | 9 |
| Avg sources per IP | 1.88 |

### Per-Source Contribution

| Source | Unique | Shared | Unique % |
|--------|--------|--------|----------|
| RTBH (Turkiye) | 19,497 | 22,520 | 46.4% |
| Stamparm IPsum | 11,208 | 27,168 | 29.2% |
| SGB (Turkiye) | 9,654 | 346 | 96.5% |
| CINS Army | 6,149 | 8,851 | 41.0% |
| Spamhaus DROP | 1,726 | 0 | 100.0% |
| AbuseIPDB | 1,715 | 8,285 | 17.2% |
| Tor Exit Nodes | 387 | 874 | 30.7% |
| GreenSnow | 306 | 2,032 | 13.1% |
| AlienVault OTX | 229 | 75 | 75.3% |
| BinaryDefense | 97 | 832 | 10.4% |
| Spamhaus DROPv6 | 90 | 0 | 100.0% |
| Blocklist.de (all) | 20 | 22,837 | 0.1% |
| Blocklist.de (strongips) | 6 | 274 | 2.1% |
| Emerging Threats | 2 | 584 | 0.3% |
| Blocklist.de (ssh) | 0 | 4,365 | 0.0% |
| Blocklist.de (mail) | 0 | 14,124 | 0.0% |
| Blocklist.de (apache) | 0 | 9,691 | 0.0% |
| Blocklist.de (bots) | 0 | 2,253 | 0.0% |
| Blocklist.de (bruteforcelogin) | 0 | 948 | 0.0% |

### Top Source Pair Overlaps

| Pair | Shared IPs |
|------|-----------|
| Stamparm IPsum & RTBH (Turkiye) | 18,035 |
| Blocklist.de (all) & Blocklist.de (mail) | 14,124 |
| Blocklist.de (all) & RTBH (Turkiye) | 10,653 |
| Blocklist.de (all) & Blocklist.de (apache) | 9,691 |
| Blocklist.de (all) & Stamparm IPsum | 8,596 |
| CINS Army & Stamparm IPsum | 8,317 |
| Blocklist.de (mail) & Blocklist.de (apache) | 7,711 |
| Stamparm IPsum & AbuseIPDB | 7,279 |
| RTBH (Turkiye) & AbuseIPDB | 5,747 |
| Blocklist.de (mail) & RTBH (Turkiye) | 5,120 |

## Consecutively Failing Sources

| Source | Failures | Last Failure | Reason |
|--------|----------|-------------|--------|
| SGB (Turkiye) | 2 | 2026-11-30 | ConnectTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Max retries exceeded with url: /api/address/index?type=ip&amp;page=1&amp;per-page=9999 (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='siberguvenlik.gov.tr', port=443) at 0x780f3968b750&gt;, 'Connection to siberguvenlik.gov.tr ti |

## All Sources

| Source | IPs | Status | Fetch Duration | Details |
|--------|-----|--------|----------------|---------|
| RTBH (Turkiye) | 42,017 | OK | 1.97s | Fresh fetch |
| Stamparm IPsum | 38,376 | OK | 1.27s | Fresh fetch |
| Blocklist.de (all) | 22,857 | OK | 1.10s | Fresh fetch |
| CINS Army | 15,000 | OK | 0.94s | Fresh fetch |
| Blocklist.de (mail) | 14,124 | OK | 1.10s | Fresh fetch |
| AbuseIPDB | 10,000 | OK | 0.94s | Fresh fetch |
| SGB (Turkiye) | 10,000 | CACHED | 142.44s | Fetch failed: ConnectTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Max retries exceeded with url: /api/address/index?type=ip&amp;page=1&amp;per-page=9999 (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='siberguvenlik.gov.tr', port=443) at 0x780f3968b750&gt;, 'Connection to siberguve |
| Blocklist.de (apache) | 9,691 | OK | 1.09s | Fresh fetch |
| Blocklist.de (ssh) | 4,365 | OK | 0.75s | Fresh fetch |
| GreenSnow | 2,338 | OK | 0.90s | Fresh fetch |
| Blocklist.de (bots) | 2,253 | OK | 0.65s | Fresh fetch |
| Spamhaus DROP | 1,726 | OK | 0.10s | Fresh fetch |
| Tor Exit Nodes | 1,261 | OK | 0.71s | Fresh fetch |
| Blocklist.de (bruteforcelogin) | 948 | OK | 0.21s | Fresh fetch |
| BinaryDefense | 929 | OK | 0.61s | Fresh fetch |
| Emerging Threats | 586 | OK | 0.10s | Fresh fetch |
| AlienVault OTX | 304 | OK | 157.24s | Fresh fetch |
| Blocklist.de (strongips) | 280 | OK | 0.31s | Fresh fetch |
| Spamhaus DROPv6 | 90 | OK | 0.09s | Fresh fetch |
