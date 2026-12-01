# IP Blacklist Aggregator - Health Report

**Date:** 2026-12-01T11:51:39.658334+00:00
**Duration:** 144.59s
**Successful:** 18/19
**Fresh Fetches:** 18
**Sources Using Cache:** 1

## Cache Usage

Cache reuse is separated from a fresh successful fetch. Duration includes requests, retries, and waits.

| Source | Reason | Cache Observed At (UTC) | Cache Age at Run Start | Fetch Duration |
|--------|--------|-------------------------|------------------------|----------------|
| SGB (Turkiye) | Fetch failed: ConnectTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Max retries exceeded with url: /api/address/index?type=ip&amp;page=1&amp;per-page=9999 (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='siberguvenlik.gov.tr', port=443) at 0x72656f70b4d0&gt;, 'Connection to siberguve | 2026-11-30T00:16:45.072695+00:00 | 35h 34m 54s | 142.84s |

## Failed Sources This Run

| Source | Error | Cached |
|--------|------|--------|
| SGB (Turkiye) | ConnectTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Max retries exceeded with url: /api/address/index?type=ip&amp;page=1&amp;per-page=9999 (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='siberguvenlik.gov.tr', port=443) at 0x72656f70b4d0&gt;, 'Connection to siberguvenlik.gov.tr timed out. (connect timeout=60)')) | 10,000 IPs from cache |

## Deduplication & Source Overlap

| Metric | Value |
|--------|-------|
| Unique to single source | 50,952 |
| Found in multiple sources | 43,513 |
| Max source overlap | 9 |
| Avg sources per IP | 1.88 |

### Per-Source Contribution

| Source | Unique | Shared | Unique % |
|--------|--------|--------|----------|
| RTBH (Turkiye) | 21,856 | 20,868 | 51.2% |
| Stamparm IPsum | 9,951 | 28,194 | 26.1% |
| SGB (Turkiye) | 9,639 | 361 | 96.4% |
| CINS Army | 5,087 | 9,913 | 33.9% |
| Spamhaus DROP | 1,746 | 0 | 100.0% |
| AbuseIPDB | 1,519 | 8,481 | 15.2% |
| Tor Exit Nodes | 388 | 877 | 30.7% |
| GreenSnow | 307 | 1,445 | 17.5% |
| AlienVault OTX | 245 | 84 | 74.5% |
| Spamhaus DROPv6 | 90 | 0 | 100.0% |
| BinaryDefense | 67 | 396 | 14.5% |
| Blocklist.de (all) | 39 | 23,516 | 0.2% |
| Emerging Threats | 13 | 573 | 2.2% |
| Blocklist.de (strongips) | 5 | 275 | 1.8% |
| Blocklist.de (ssh) | 0 | 4,370 | 0.0% |
| Blocklist.de (mail) | 0 | 14,024 | 0.0% |
| Blocklist.de (apache) | 0 | 9,890 | 0.0% |
| Blocklist.de (bots) | 0 | 2,835 | 0.0% |
| Blocklist.de (bruteforcelogin) | 0 | 999 | 0.0% |

### Top Source Pair Overlaps

| Pair | Shared IPs |
|------|-----------|
| Stamparm IPsum & RTBH (Turkiye) | 17,602 |
| Blocklist.de (all) & Blocklist.de (mail) | 14,024 |
| Blocklist.de (all) & Blocklist.de (apache) | 9,890 |
| Blocklist.de (all) & Stamparm IPsum | 9,670 |
| CINS Army & Stamparm IPsum | 9,546 |
| Blocklist.de (all) & RTBH (Turkiye) | 9,436 |
| Blocklist.de (mail) & Blocklist.de (apache) | 7,711 |
| Stamparm IPsum & AbuseIPDB | 7,632 |
| RTBH (Turkiye) & AbuseIPDB | 5,738 |
| Blocklist.de (mail) & RTBH (Turkiye) | 4,474 |

## Consecutively Failing Sources

| Source | Failures | Last Failure | Reason |
|--------|----------|-------------|--------|
| SGB (Turkiye) | 3 | 2026-12-01 | ConnectTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Max retries exceeded with url: /api/address/index?type=ip&amp;page=1&amp;per-page=9999 (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='siberguvenlik.gov.tr', port=443) at 0x72656f70b4d0&gt;, 'Connection to siberguvenlik.gov.tr ti |

## All Sources

| Source | IPs | Status | Fetch Duration | Details |
|--------|-----|--------|----------------|---------|
| RTBH (Turkiye) | 42,724 | OK | 1.95s | Fresh fetch |
| Stamparm IPsum | 38,145 | OK | 1.04s | Fresh fetch |
| Blocklist.de (all) | 23,555 | OK | 0.79s | Fresh fetch |
| CINS Army | 15,000 | OK | 1.04s | Fresh fetch |
| Blocklist.de (mail) | 14,024 | OK | 1.04s | Fresh fetch |
| AbuseIPDB | 10,000 | OK | 0.86s | Fresh fetch |
| SGB (Turkiye) | 10,000 | CACHED | 142.84s | Fetch failed: ConnectTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Max retries exceeded with url: /api/address/index?type=ip&amp;page=1&amp;per-page=9999 (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='siberguvenlik.gov.tr', port=443) at 0x72656f70b4d0&gt;, 'Connection to siberguve |
| Blocklist.de (apache) | 9,890 | OK | 0.88s | Fresh fetch |
| Blocklist.de (ssh) | 4,370 | OK | 0.57s | Fresh fetch |
| Blocklist.de (bots) | 2,835 | OK | 0.44s | Fresh fetch |
| GreenSnow | 1,752 | OK | 2.37s | Fresh fetch |
| Spamhaus DROP | 1,746 | OK | 0.11s | Fresh fetch |
| Tor Exit Nodes | 1,265 | OK | 0.78s | Fresh fetch |
| Blocklist.de (bruteforcelogin) | 999 | OK | 0.11s | Fresh fetch |
| Emerging Threats | 586 | OK | 0.43s | Fresh fetch |
| BinaryDefense | 463 | OK | 1.10s | Fresh fetch |
| AlienVault OTX | 329 | OK | 17.47s | Fresh fetch |
| Blocklist.de (strongips) | 280 | OK | 0.09s | Fresh fetch |
| Spamhaus DROPv6 | 90 | OK | 0.18s | Fresh fetch |
