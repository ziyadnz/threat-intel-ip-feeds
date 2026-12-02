# IP Blacklist Aggregator - Health Report

**Date:** 2026-12-02T10:53:57.216509+00:00
**Duration:** 187.9s
**Successful:** 18/19
**Fresh Fetches:** 18
**Sources Using Cache:** 1

## Cache Usage

Cache reuse is separated from a fresh successful fetch. Duration includes requests, retries, and waits.

| Source | Reason | Cache Observed At (UTC) | Cache Age at Run Start | Fetch Duration |
|--------|--------|-------------------------|------------------------|----------------|
| SGB (Turkiye) | Fetch failed: ConnectTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Max retries exceeded with url: /api/address/index?type=ip&amp;page=1&amp;per-page=9999 (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='siberguvenlik.gov.tr', port=443) at 0x7a73b3012c10&gt;, 'Connection to siberguve | 2026-11-30T00:16:45.072695+00:00 | 58h 37m 12s | 186.66s |

## Failed Sources This Run

| Source | Error | Cached |
|--------|------|--------|
| SGB (Turkiye) | ConnectTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Max retries exceeded with url: /api/address/index?type=ip&amp;page=1&amp;per-page=9999 (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='siberguvenlik.gov.tr', port=443) at 0x7a73b3012c10&gt;, 'Connection to siberguvenlik.gov.tr timed out. (connect timeout=60)')) | 10,000 IPs from cache |

## Deduplication & Source Overlap

| Metric | Value |
|--------|-------|
| Unique to single source | 48,900 |
| Found in multiple sources | 46,441 |
| Max source overlap | 9 |
| Avg sources per IP | 1.94 |

### Per-Source Contribution

| Source | Unique | Shared | Unique % |
|--------|--------|--------|----------|
| RTBH (Turkiye) | 19,980 | 22,539 | 47.0% |
| Stamparm IPsum | 10,033 | 28,659 | 25.9% |
| SGB (Turkiye) | 9,645 | 355 | 96.5% |
| CINS Army | 4,949 | 10,051 | 33.0% |
| Spamhaus DROP | 1,755 | 0 | 100.0% |
| AbuseIPDB | 1,296 | 8,704 | 13.0% |
| Tor Exit Nodes | 373 | 900 | 29.3% |
| GreenSnow | 356 | 2,458 | 12.7% |
| AlienVault OTX | 247 | 84 | 74.6% |
| BinaryDefense | 95 | 733 | 11.5% |
| Spamhaus DROPv6 | 90 | 0 | 100.0% |
| Blocklist.de (all) | 69 | 26,238 | 0.3% |
| Blocklist.de (bots) | 4 | 3,823 | 0.1% |
| Blocklist.de (strongips) | 4 | 277 | 1.4% |
| Blocklist.de (ssh) | 2 | 4,454 | 0.0% |
| Blocklist.de (mail) | 1 | 15,309 | 0.0% |
| Emerging Threats | 1 | 576 | 0.2% |
| Blocklist.de (apache) | 0 | 9,964 | 0.0% |
| Blocklist.de (bruteforcelogin) | 0 | 1,189 | 0.0% |

### Top Source Pair Overlaps

| Pair | Shared IPs |
|------|-----------|
| Stamparm IPsum & RTBH (Turkiye) | 17,770 |
| Blocklist.de (all) & Blocklist.de (mail) | 15,306 |
| Blocklist.de (all) & RTBH (Turkiye) | 11,008 |
| Blocklist.de (all) & Stamparm IPsum | 10,113 |
| Blocklist.de (all) & Blocklist.de (apache) | 9,962 |
| CINS Army & Stamparm IPsum | 9,673 |
| Stamparm IPsum & AbuseIPDB | 7,858 |
| Blocklist.de (mail) & Blocklist.de (apache) | 7,711 |
| RTBH (Turkiye) & AbuseIPDB | 6,010 |
| Blocklist.de (mail) & RTBH (Turkiye) | 4,678 |

## Consecutively Failing Sources

| Source | Failures | Last Failure | Reason |
|--------|----------|-------------|--------|
| SGB (Turkiye) | 4 | 2026-12-02 | ConnectTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Max retries exceeded with url: /api/address/index?type=ip&amp;page=1&amp;per-page=9999 (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='siberguvenlik.gov.tr', port=443) at 0x7a73b3012c10&gt;, 'Connection to siberguvenlik.gov.tr ti |

## All Sources

| Source | IPs | Status | Fetch Duration | Details |
|--------|-----|--------|----------------|---------|
| RTBH (Turkiye) | 42,519 | OK | 1.73s | Fresh fetch |
| Stamparm IPsum | 38,692 | OK | 1.17s | Fresh fetch |
| Blocklist.de (all) | 26,307 | OK | 0.88s | Fresh fetch |
| Blocklist.de (mail) | 15,310 | OK | 0.47s | Fresh fetch |
| CINS Army | 15,000 | OK | 0.73s | Fresh fetch |
| AbuseIPDB | 10,000 | OK | 1.17s | Fresh fetch |
| SGB (Turkiye) | 10,000 | CACHED | 186.66s | Fetch failed: ConnectTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Max retries exceeded with url: /api/address/index?type=ip&amp;page=1&amp;per-page=9999 (Caused by ConnectTimeoutError(&lt;HTTPSConnection(host='siberguvenlik.gov.tr', port=443) at 0x7a73b3012c10&gt;, 'Connection to siberguve |
| Blocklist.de (apache) | 9,964 | OK | 0.34s | Fresh fetch |
| Blocklist.de (ssh) | 4,456 | OK | 0.18s | Fresh fetch |
| Blocklist.de (bots) | 3,827 | OK | 0.12s | Fresh fetch |
| GreenSnow | 2,814 | OK | 1.14s | Fresh fetch |
| Spamhaus DROP | 1,755 | OK | 0.18s | Fresh fetch |
| Tor Exit Nodes | 1,273 | OK | 0.70s | Fresh fetch |
| Blocklist.de (bruteforcelogin) | 1,189 | OK | 0.11s | Fresh fetch |
| BinaryDefense | 828 | OK | 0.79s | Fresh fetch |
| Emerging Threats | 577 | OK | 0.35s | Fresh fetch |
| AlienVault OTX | 331 | OK | 13.91s | Fresh fetch |
| Blocklist.de (strongips) | 281 | OK | 0.11s | Fresh fetch |
| Spamhaus DROPv6 | 90 | OK | 0.17s | Fresh fetch |
