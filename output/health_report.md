# IP Blacklist Aggregator - Health Report

**Date:** 2026-12-18T22:47:49.979478+00:00
**Duration:** 14.89s
**Successful:** 19/19
**Fresh Fetches:** 18
**Sources Using Cache:** 1

## Cache Usage

Cache reuse is separated from a fresh successful fetch. Duration includes requests, retries, and waits.

| Source | Reason | Cache Observed At (UTC) | Cache Age at Run Start | Fetch Duration |
|--------|--------|-------------------------|------------------------|----------------|
| AbuseIPDB | Scheduled cache reuse: 4h refresh interval; next fetch due 2026-12-18T22:54:59.864709+00:00 | 2026-12-18T18:54:59.864709+00:00 | 3h 52m 50s | 0.06s |

## Deduplication & Source Overlap

| Metric | Value |
|--------|-------|
| Unique to single source | 51,761 |
| Found in multiple sources | 48,172 |
| Max source overlap | 9 |
| Avg sources per IP | 1.94 |

### Per-Source Contribution

| Source | Unique | Shared | Unique % |
|--------|--------|--------|----------|
| RTBH (Turkiye) | 20,804 | 25,085 | 45.3% |
| Stamparm IPsum | 11,820 | 31,658 | 27.2% |
| SGB (Turkiye) | 9,606 | 394 | 96.1% |
| CINS Army | 4,533 | 10,467 | 30.2% |
| Spamhaus DROP | 1,762 | 0 | 100.0% |
| AbuseIPDB | 1,610 | 8,390 | 16.1% |
| Tor Exit Nodes | 452 | 897 | 33.5% |
| GreenSnow | 356 | 2,382 | 13.0% |
| AlienVault OTX | 339 | 116 | 74.5% |
| BinaryDefense | 249 | 1,642 | 13.2% |
| Blocklist.de (all) | 117 | 25,337 | 0.5% |
| Spamhaus DROPv6 | 91 | 0 | 100.0% |
| Blocklist.de (strongips) | 13 | 255 | 4.9% |
| Blocklist.de (mail) | 5 | 13,855 | 0.0% |
| Blocklist.de (ssh) | 3 | 4,895 | 0.1% |
| Blocklist.de (bruteforcelogin) | 1 | 1,271 | 0.1% |
| Blocklist.de (apache) | 0 | 9,577 | 0.0% |
| Blocklist.de (bots) | 0 | 4,405 | 0.0% |
| Emerging Threats | 0 | 1,821 | 0.0% |

### Top Source Pair Overlaps

| Pair | Shared IPs |
|------|-----------|
| Stamparm IPsum & RTBH (Turkiye) | 19,552 |
| Blocklist.de (all) & Blocklist.de (mail) | 13,848 |
| Blocklist.de (all) & RTBH (Turkiye) | 12,690 |
| Blocklist.de (all) & Stamparm IPsum | 10,504 |
| CINS Army & Stamparm IPsum | 9,967 |
| Blocklist.de (all) & Blocklist.de (apache) | 9,577 |
| Blocklist.de (mail) & Blocklist.de (apache) | 7,711 |
| Stamparm IPsum & AbuseIPDB | 7,520 |
| RTBH (Turkiye) & AbuseIPDB | 5,451 |
| Blocklist.de (mail) & RTBH (Turkiye) | 5,152 |

## All Sources

| Source | IPs | Status | Fetch Duration | Details |
|--------|-----|--------|----------------|---------|
| RTBH (Turkiye) | 45,889 | OK | 1.67s | Fresh fetch |
| Stamparm IPsum | 43,478 | OK | 1.14s | Fresh fetch |
| Blocklist.de (all) | 25,454 | OK | 1.12s | Fresh fetch |
| CINS Army | 15,000 | OK | 0.78s | Fresh fetch |
| Blocklist.de (mail) | 13,860 | OK | 0.73s | Fresh fetch |
| AbuseIPDB | 10,000 | CACHED | 0.06s | Scheduled cache reuse: 4h refresh interval; next fetch due 2026-12-18T22:54:59.864709+00:00 |
| SGB (Turkiye) | 10,000 | OK | 5.36s | Fresh fetch |
| Blocklist.de (apache) | 9,577 | OK | 0.79s | Fresh fetch |
| Blocklist.de (ssh) | 4,898 | OK | 0.66s | Fresh fetch |
| Blocklist.de (bots) | 4,405 | OK | 0.51s | Fresh fetch |
| GreenSnow | 2,738 | OK | 0.83s | Fresh fetch |
| BinaryDefense | 1,891 | OK | 0.70s | Fresh fetch |
| Emerging Threats | 1,821 | OK | 0.42s | Fresh fetch |
| Spamhaus DROP | 1,762 | OK | 0.11s | Fresh fetch |
| Tor Exit Nodes | 1,349 | OK | 0.60s | Fresh fetch |
| Blocklist.de (bruteforcelogin) | 1,272 | OK | 0.47s | Fresh fetch |
| AlienVault OTX | 455 | OK | 12.86s | Fresh fetch |
| Blocklist.de (strongips) | 268 | OK | 0.16s | Fresh fetch |
| Spamhaus DROPv6 | 91 | OK | 0.11s | Fresh fetch |

## All sources healthy.
