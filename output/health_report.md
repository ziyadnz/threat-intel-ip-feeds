# IP Blacklist Aggregator - Health Report

**Date:** 2026-12-19T22:09:24.248558+00:00
**Duration:** 14.65s
**Successful:** 19/19
**Fresh Fetches:** 18
**Sources Using Cache:** 1

## Cache Usage

Cache reuse is separated from a fresh successful fetch. Duration includes requests, retries, and waits.

| Source | Reason | Cache Observed At (UTC) | Cache Age at Run Start | Fetch Duration |
|--------|--------|-------------------------|------------------------|----------------|
| AbuseIPDB | Scheduled cache reuse: 4h refresh interval; next fetch due 2026-12-19T22:26:08.031459+00:00 | 2026-12-19T18:26:08.031459+00:00 | 3h 43m 16s | 0.09s |

## Deduplication & Source Overlap

| Metric | Value |
|--------|-------|
| Unique to single source | 53,891 |
| Found in multiple sources | 48,153 |
| Max source overlap | 8 |
| Avg sources per IP | 1.92 |

### Per-Source Contribution

| Source | Unique | Shared | Unique % |
|--------|--------|--------|----------|
| RTBH (Turkiye) | 21,443 | 25,109 | 46.1% |
| Stamparm IPsum | 12,835 | 31,367 | 29.0% |
| SGB (Turkiye) | 9,611 | 389 | 96.1% |
| CINS Army | 4,832 | 10,168 | 32.2% |
| Spamhaus DROP | 1,762 | 0 | 100.0% |
| AbuseIPDB | 1,588 | 8,412 | 15.9% |
| Tor Exit Nodes | 509 | 841 | 37.7% |
| GreenSnow | 382 | 1,678 | 18.5% |
| AlienVault OTX | 320 | 113 | 73.9% |
| BinaryDefense | 315 | 1,937 | 14.0% |
| Blocklist.de (all) | 185 | 25,429 | 0.7% |
| Spamhaus DROPv6 | 91 | 0 | 100.0% |
| Blocklist.de (strongips) | 11 | 258 | 4.1% |
| Emerging Threats | 5 | 1,816 | 0.3% |
| Blocklist.de (mail) | 1 | 13,544 | 0.0% |
| Blocklist.de (bots) | 1 | 4,062 | 0.0% |
| Blocklist.de (ssh) | 0 | 4,710 | 0.0% |
| Blocklist.de (apache) | 0 | 10,543 | 0.0% |
| Blocklist.de (bruteforcelogin) | 0 | 1,231 | 0.0% |

### Top Source Pair Overlaps

| Pair | Shared IPs |
|------|-----------|
| Stamparm IPsum & RTBH (Turkiye) | 20,022 |
| Blocklist.de (all) & Blocklist.de (mail) | 13,509 |
| Blocklist.de (all) & RTBH (Turkiye) | 12,203 |
| Blocklist.de (all) & Blocklist.de (apache) | 10,535 |
| Blocklist.de (all) & Stamparm IPsum | 10,320 |
| CINS Army & Stamparm IPsum | 9,667 |
| Blocklist.de (mail) & Blocklist.de (apache) | 7,711 |
| Stamparm IPsum & AbuseIPDB | 7,567 |
| RTBH (Turkiye) & AbuseIPDB | 5,399 |
| Blocklist.de (all) & Blocklist.de (ssh) | 4,710 |

## All Sources

| Source | IPs | Status | Fetch Duration | Details |
|--------|-----|--------|----------------|---------|
| RTBH (Turkiye) | 46,552 | OK | 2.29s | Fresh fetch |
| Stamparm IPsum | 44,202 | OK | 1.45s | Fresh fetch |
| Blocklist.de (all) | 25,614 | OK | 1.10s | Fresh fetch |
| CINS Army | 15,000 | OK | 1.05s | Fresh fetch |
| Blocklist.de (mail) | 13,545 | OK | 0.97s | Fresh fetch |
| Blocklist.de (apache) | 10,543 | OK | 0.46s | Fresh fetch |
| AbuseIPDB | 10,000 | CACHED | 0.09s | Scheduled cache reuse: 4h refresh interval; next fetch due 2026-12-19T22:26:08.031459+00:00 |
| SGB (Turkiye) | 10,000 | OK | 7.59s | Fresh fetch |
| Blocklist.de (ssh) | 4,710 | OK | 0.17s | Fresh fetch |
| Blocklist.de (bots) | 4,063 | OK | 0.30s | Fresh fetch |
| BinaryDefense | 2,252 | OK | 0.95s | Fresh fetch |
| GreenSnow | 2,060 | OK | 0.93s | Fresh fetch |
| Emerging Threats | 1,821 | OK | 0.65s | Fresh fetch |
| Spamhaus DROP | 1,762 | OK | 0.16s | Fresh fetch |
| Tor Exit Nodes | 1,350 | OK | 0.81s | Fresh fetch |
| Blocklist.de (bruteforcelogin) | 1,231 | OK | 0.15s | Fresh fetch |
| AlienVault OTX | 433 | OK | 12.33s | Fresh fetch |
| Blocklist.de (strongips) | 269 | OK | 0.12s | Fresh fetch |
| Spamhaus DROPv6 | 91 | OK | 0.09s | Fresh fetch |

## All sources healthy.
