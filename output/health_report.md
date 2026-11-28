# IP Blacklist Aggregator - Health Report

**Date:** 2026-11-28T20:02:50.851683+00:00
**Duration:** 196.9s
**Successful:** 18/19
**Fresh Fetches:** 18
**Sources Using Cache:** 1

## Cache Usage

Cache reuse is separated from a fresh successful fetch. Duration includes requests, retries, and waits.

| Source | Reason | Cache Observed At (UTC) | Cache Age at Run Start | Fetch Duration |
|--------|--------|-------------------------|------------------------|----------------|
| SGB (Turkiye) | Fetch failed: ReadTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Read timed out. (read timeout=60) | 2026-11-28T11:45:52.986667+00:00 | 8h 16m 57s | 194.75s |

## Failed Sources This Run

| Source | Error | Cached |
|--------|------|--------|
| SGB (Turkiye) | ReadTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Read timed out. (read timeout=60) | 10,000 IPs from cache |

## Deduplication & Source Overlap

| Metric | Value |
|--------|-------|
| Unique to single source | 51,855 |
| Found in multiple sources | 44,695 |
| Max source overlap | 8 |
| Avg sources per IP | 1.89 |

### Per-Source Contribution

| Source | Unique | Shared | Unique % |
|--------|--------|--------|----------|
| RTBH (Turkiye) | 21,209 | 22,394 | 48.6% |
| Stamparm IPsum | 10,887 | 28,825 | 27.4% |
| SGB (Turkiye) | 9,638 | 362 | 96.4% |
| CINS Army | 5,485 | 9,515 | 36.6% |
| Spamhaus DROP | 1,726 | 0 | 100.0% |
| AbuseIPDB | 1,633 | 8,367 | 16.3% |
| GreenSnow | 452 | 1,953 | 18.8% |
| Tor Exit Nodes | 336 | 927 | 26.6% |
| AlienVault OTX | 230 | 75 | 75.4% |
| BinaryDefense | 128 | 1,155 | 10.0% |
| Spamhaus DROPv6 | 90 | 0 | 100.0% |
| Blocklist.de (all) | 26 | 24,018 | 0.1% |
| Emerging Threats | 10 | 567 | 1.7% |
| Blocklist.de (strongips) | 5 | 274 | 1.8% |
| Blocklist.de (ssh) | 0 | 4,171 | 0.0% |
| Blocklist.de (mail) | 0 | 14,073 | 0.0% |
| Blocklist.de (apache) | 0 | 10,004 | 0.0% |
| Blocklist.de (bots) | 0 | 2,953 | 0.0% |
| Blocklist.de (bruteforcelogin) | 0 | 1,173 | 0.0% |

### Top Source Pair Overlaps

| Pair | Shared IPs |
|------|-----------|
| Stamparm IPsum & RTBH (Turkiye) | 18,296 |
| Blocklist.de (all) & Blocklist.de (mail) | 14,073 |
| Blocklist.de (all) & RTBH (Turkiye) | 10,350 |
| Blocklist.de (all) & Blocklist.de (apache) | 10,004 |
| Blocklist.de (all) & Stamparm IPsum | 9,648 |
| CINS Army & Stamparm IPsum | 9,087 |
| Blocklist.de (mail) & Blocklist.de (apache) | 7,711 |
| Stamparm IPsum & AbuseIPDB | 7,317 |
| RTBH (Turkiye) & AbuseIPDB | 5,578 |
| Blocklist.de (mail) & RTBH (Turkiye) | 4,475 |

## Consecutively Failing Sources

| Source | Failures | Last Failure | Reason |
|--------|----------|-------------|--------|
| SGB (Turkiye) | 1 | 2026-11-28 | ReadTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Read timed out. (read timeout=60) |

## All Sources

| Source | IPs | Status | Fetch Duration | Details |
|--------|-----|--------|----------------|---------|
| RTBH (Turkiye) | 43,603 | OK | 2.31s | Fresh fetch |
| Stamparm IPsum | 39,712 | OK | 2.36s | Fresh fetch |
| Blocklist.de (all) | 24,044 | OK | 1.51s | Fresh fetch |
| CINS Army | 15,000 | OK | 1.19s | Fresh fetch |
| Blocklist.de (mail) | 14,073 | OK | 1.39s | Fresh fetch |
| Blocklist.de (apache) | 10,004 | OK | 1.03s | Fresh fetch |
| AbuseIPDB | 10,000 | OK | 1.65s | Fresh fetch |
| SGB (Turkiye) | 10,000 | CACHED | 194.75s | Fetch failed: ReadTimeout: HTTPSConnectionPool(host='siberguvenlik.gov.tr', port=443): Read timed out. (read timeout=60) |
| Blocklist.de (ssh) | 4,171 | OK | 0.67s | Fresh fetch |
| Blocklist.de (bots) | 2,953 | OK | 0.33s | Fresh fetch |
| GreenSnow | 2,405 | OK | 1.05s | Fresh fetch |
| Spamhaus DROP | 1,726 | OK | 0.47s | Fresh fetch |
| BinaryDefense | 1,283 | OK | 0.85s | Fresh fetch |
| Tor Exit Nodes | 1,263 | OK | 0.96s | Fresh fetch |
| Blocklist.de (bruteforcelogin) | 1,173 | OK | 0.21s | Fresh fetch |
| Emerging Threats | 577 | OK | 0.47s | Fresh fetch |
| AlienVault OTX | 305 | OK | 14.94s | Fresh fetch |
| Blocklist.de (strongips) | 279 | OK | 0.22s | Fresh fetch |
| Spamhaus DROPv6 | 90 | OK | 0.29s | Fresh fetch |
