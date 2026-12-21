# IP Blacklist Aggregator - Health Report

**Date:** 2026-12-21T02:05:38.985770+00:00
**Duration:** 16.96s
**Successful:** 19/19
**Fresh Fetches:** 18
**Sources Using Cache:** 1

## Cache Usage

Cache reuse is separated from a fresh successful fetch. Duration includes requests, retries, and waits.

| Source | Reason | Cache Observed At (UTC) | Cache Age at Run Start | Fetch Duration |
|--------|--------|-------------------------|------------------------|----------------|
| AbuseIPDB | Scheduled cache reuse: 4h refresh interval; next fetch due 2026-12-21T02:24:25.724674+00:00 | 2026-12-20T22:24:25.724674+00:00 | 3h 41m 13s | 0.23s |

## Deduplication & Source Overlap

| Metric | Value |
|--------|-------|
| Unique to single source | 52,122 |
| Found in multiple sources | 50,434 |
| Max source overlap | 8 |
| Avg sources per IP | 1.93 |

### Per-Source Contribution

| Source | Unique | Shared | Unique % |
|--------|--------|--------|----------|
| RTBH (Turkiye) | 23,746 | 22,983 | 50.8% |
| Stamparm IPsum | 9,928 | 32,854 | 23.2% |
| SGB (Turkiye) | 9,621 | 379 | 96.2% |
| CINS Army | 2,932 | 12,068 | 19.5% |
| AbuseIPDB | 2,174 | 7,826 | 21.7% |
| Spamhaus DROP | 1,762 | 0 | 100.0% |
| GreenSnow | 461 | 1,784 | 20.5% |
| BinaryDefense | 459 | 2,478 | 15.6% |
| Tor Exit Nodes | 436 | 910 | 32.4% |
| AlienVault OTX | 309 | 104 | 74.8% |
| Blocklist.de (all) | 166 | 26,855 | 0.6% |
| Spamhaus DROPv6 | 91 | 0 | 100.0% |
| Emerging Threats | 29 | 1,792 | 1.6% |
| Blocklist.de (strongips) | 8 | 267 | 2.9% |
| Blocklist.de (ssh) | 0 | 4,766 | 0.0% |
| Blocklist.de (mail) | 0 | 14,138 | 0.0% |
| Blocklist.de (apache) | 0 | 11,906 | 0.0% |
| Blocklist.de (bots) | 0 | 3,529 | 0.0% |
| Blocklist.de (bruteforcelogin) | 0 | 944 | 0.0% |

### Top Source Pair Overlaps

| Pair | Shared IPs |
|------|-----------|
| Stamparm IPsum & RTBH (Turkiye) | 18,316 |
| Blocklist.de (all) & Blocklist.de (mail) | 14,137 |
| Blocklist.de (all) & Blocklist.de (apache) | 11,906 |
| CINS Army & Stamparm IPsum | 11,761 |
| Blocklist.de (all) & Stamparm IPsum | 11,055 |
| Blocklist.de (all) & RTBH (Turkiye) | 10,786 |
| Blocklist.de (mail) & Blocklist.de (apache) | 7,711 |
| Stamparm IPsum & AbuseIPDB | 7,382 |
| Blocklist.de (all) & Blocklist.de (ssh) | 4,766 |
| Blocklist.de (mail) & RTBH (Turkiye) | 4,436 |

## All Sources

| Source | IPs | Status | Fetch Duration | Details |
|--------|-----|--------|----------------|---------|
| RTBH (Turkiye) | 46,729 | OK | 2.29s | Fresh fetch |
| Stamparm IPsum | 42,782 | OK | 1.72s | Fresh fetch |
| Blocklist.de (all) | 27,021 | OK | 1.61s | Fresh fetch |
| CINS Army | 15,000 | OK | 0.85s | Fresh fetch |
| Blocklist.de (mail) | 14,138 | OK | 0.86s | Fresh fetch |
| Blocklist.de (apache) | 11,906 | OK | 1.40s | Fresh fetch |
| AbuseIPDB | 10,000 | CACHED | 0.23s | Scheduled cache reuse: 4h refresh interval; next fetch due 2026-12-21T02:24:25.724674+00:00 |
| SGB (Turkiye) | 10,000 | OK | 10.81s | Fresh fetch |
| Blocklist.de (ssh) | 4,766 | OK | 0.95s | Fresh fetch |
| Blocklist.de (bots) | 3,529 | OK | 0.80s | Fresh fetch |
| BinaryDefense | 2,937 | OK | 1.07s | Fresh fetch |
| GreenSnow | 2,245 | OK | 1.03s | Fresh fetch |
| Emerging Threats | 1,821 | OK | 0.64s | Fresh fetch |
| Spamhaus DROP | 1,762 | OK | 0.14s | Fresh fetch |
| Tor Exit Nodes | 1,346 | OK | 0.76s | Fresh fetch |
| Blocklist.de (bruteforcelogin) | 944 | OK | 0.20s | Fresh fetch |
| AlienVault OTX | 413 | OK | 14.32s | Fresh fetch |
| Blocklist.de (strongips) | 275 | OK | 0.36s | Fresh fetch |
| Spamhaus DROPv6 | 91 | OK | 0.14s | Fresh fetch |

## All sources healthy.
