# IP Blacklist Aggregator - Health Report

**Date:** 2026-12-27T00:49:13.916108+00:00
**Duration:** 18.36s
**Successful:** 19/19
**Fresh Fetches:** 18
**Sources Using Cache:** 1

## Cache Usage

Cache reuse is separated from a fresh successful fetch. Duration includes requests, retries, and waits.

| Source | Reason | Cache Observed At (UTC) | Cache Age at Run Start | Fetch Duration |
|--------|--------|-------------------------|------------------------|----------------|
| AbuseIPDB | Scheduled cache reuse: 4h refresh interval; next fetch due 2026-12-27T00:54:38.001691+00:00 | 2026-12-26T20:54:38.001691+00:00 | 3h 54m 35s | 0.17s |

## Deduplication & Source Overlap

| Metric | Value |
|--------|-------|
| Unique to single source | 56,705 |
| Found in multiple sources | 48,884 |
| Max source overlap | 9 |
| Avg sources per IP | 1.89 |

### Per-Source Contribution

| Source | Unique | Shared | Unique % |
|--------|--------|--------|----------|
| RTBH (Turkiye) | 24,647 | 25,710 | 48.9% |
| Stamparm IPsum | 11,579 | 32,498 | 26.3% |
| SGB (Turkiye) | 9,557 | 443 | 95.6% |
| CINS Army | 4,801 | 10,199 | 32.0% |
| Spamhaus DROP | 1,767 | 0 | 100.0% |
| AbuseIPDB | 1,584 | 8,416 | 15.8% |
| BinaryDefense | 833 | 3,767 | 18.1% |
| Tor Exit Nodes | 439 | 904 | 32.7% |
| GreenSnow | 386 | 1,795 | 17.7% |
| Blocklist.de (all) | 374 | 24,905 | 1.5% |
| Emerging Threats | 341 | 1,543 | 18.1% |
| AlienVault OTX | 298 | 137 | 68.5% |
| Spamhaus DROPv6 | 91 | 0 | 100.0% |
| Blocklist.de (mail) | 4 | 13,216 | 0.0% |
| Blocklist.de (strongips) | 4 | 294 | 1.3% |
| Blocklist.de (ssh) | 0 | 5,501 | 0.0% |
| Blocklist.de (apache) | 0 | 9,929 | 0.0% |
| Blocklist.de (bots) | 0 | 2,653 | 0.0% |
| Blocklist.de (bruteforcelogin) | 0 | 1,101 | 0.0% |

### Top Source Pair Overlaps

| Pair | Shared IPs |
|------|-----------|
| Stamparm IPsum & RTBH (Turkiye) | 20,672 |
| Blocklist.de (all) & Blocklist.de (mail) | 13,210 |
| Blocklist.de (all) & RTBH (Turkiye) | 11,848 |
| Blocklist.de (all) & Stamparm IPsum | 10,241 |
| Blocklist.de (all) & Blocklist.de (apache) | 9,929 |
| CINS Army & Stamparm IPsum | 9,809 |
| Blocklist.de (mail) & Blocklist.de (apache) | 7,711 |
| Stamparm IPsum & AbuseIPDB | 7,439 |
| RTBH (Turkiye) & AbuseIPDB | 5,599 |
| Blocklist.de (all) & Blocklist.de (ssh) | 5,501 |

## All Sources

| Source | IPs | Status | Fetch Duration | Details |
|--------|-----|--------|----------------|---------|
| RTBH (Turkiye) | 50,357 | OK | 2.52s | Fresh fetch |
| Stamparm IPsum | 44,077 | OK | 2.54s | Fresh fetch |
| Blocklist.de (all) | 25,279 | OK | 1.55s | Fresh fetch |
| CINS Army | 15,000 | OK | 1.23s | Fresh fetch |
| Blocklist.de (mail) | 13,220 | OK | 1.41s | Fresh fetch |
| AbuseIPDB | 10,000 | CACHED | 0.17s | Scheduled cache reuse: 4h refresh interval; next fetch due 2026-12-27T00:54:38.001691+00:00 |
| SGB (Turkiye) | 10,000 | OK | 7.91s | Fresh fetch |
| Blocklist.de (apache) | 9,929 | OK | 1.09s | Fresh fetch |
| Blocklist.de (ssh) | 5,501 | OK | 0.52s | Fresh fetch |
| BinaryDefense | 4,600 | OK | 1.10s | Fresh fetch |
| Blocklist.de (bots) | 2,653 | OK | 0.23s | Fresh fetch |
| GreenSnow | 2,181 | OK | 1.01s | Fresh fetch |
| Emerging Threats | 1,884 | OK | 0.41s | Fresh fetch |
| Spamhaus DROP | 1,767 | OK | 0.09s | Fresh fetch |
| Tor Exit Nodes | 1,343 | OK | 0.75s | Fresh fetch |
| Blocklist.de (bruteforcelogin) | 1,101 | OK | 0.28s | Fresh fetch |
| AlienVault OTX | 435 | OK | 15.62s | Fresh fetch |
| Blocklist.de (strongips) | 298 | OK | 0.20s | Fresh fetch |
| Spamhaus DROPv6 | 91 | OK | 0.09s | Fresh fetch |

## All sources healthy.
