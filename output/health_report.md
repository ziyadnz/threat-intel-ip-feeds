# IP Blacklist Aggregator - Health Report

**Date:** 2026-12-31T02:42:48.197647+00:00
**Duration:** 18.28s
**Successful:** 19/19
**Fresh Fetches:** 18
**Sources Using Cache:** 1

## Cache Usage

Cache reuse is separated from a fresh successful fetch. Duration includes requests, retries, and waits.

| Source | Reason | Cache Observed At (UTC) | Cache Age at Run Start | Fetch Duration |
|--------|--------|-------------------------|------------------------|----------------|
| AbuseIPDB | Scheduled cache reuse: 4h refresh interval; next fetch due 2026-12-31T03:21:54.835087+00:00 | 2026-12-30T23:21:54.835087+00:00 | 3h 20m 53s | 0.17s |

## Deduplication & Source Overlap

| Metric | Value |
|--------|-------|
| Unique to single source | 52,040 |
| Found in multiple sources | 50,885 |
| Max source overlap | 9 |
| Avg sources per IP | 1.96 |

### Per-Source Contribution

| Source | Unique | Shared | Unique % |
|--------|--------|--------|----------|
| RTBH (Turkiye) | 23,174 | 24,443 | 48.7% |
| Stamparm IPsum | 9,653 | 34,335 | 21.9% |
| SGB (Turkiye) | 9,537 | 463 | 95.4% |
| CINS Army | 3,410 | 11,590 | 22.7% |
| AbuseIPDB | 1,767 | 8,233 | 17.7% |
| Spamhaus DROP | 1,766 | 0 | 100.0% |
| BinaryDefense | 1,136 | 4,436 | 20.4% |
| Tor Exit Nodes | 448 | 899 | 33.3% |
| GreenSnow | 357 | 2,034 | 14.9% |
| Emerging Threats | 320 | 1,539 | 17.2% |
| AlienVault OTX | 298 | 140 | 68.0% |
| Spamhaus DROPv6 | 91 | 0 | 100.0% |
| Blocklist.de (all) | 78 | 26,840 | 0.3% |
| Blocklist.de (strongips) | 5 | 301 | 1.6% |
| Blocklist.de (ssh) | 0 | 4,842 | 0.0% |
| Blocklist.de (mail) | 0 | 12,837 | 0.0% |
| Blocklist.de (apache) | 0 | 10,881 | 0.0% |
| Blocklist.de (bots) | 0 | 4,952 | 0.0% |
| Blocklist.de (bruteforcelogin) | 0 | 1,236 | 0.0% |

### Top Source Pair Overlaps

| Pair | Shared IPs |
|------|-----------|
| Stamparm IPsum & RTBH (Turkiye) | 19,894 |
| Blocklist.de (all) & Blocklist.de (mail) | 12,837 |
| Blocklist.de (all) & RTBH (Turkiye) | 11,928 |
| Blocklist.de (all) & Stamparm IPsum | 11,916 |
| CINS Army & Stamparm IPsum | 11,419 |
| Blocklist.de (all) & Blocklist.de (apache) | 10,881 |
| Stamparm IPsum & AbuseIPDB | 7,717 |
| Blocklist.de (mail) & Blocklist.de (apache) | 7,711 |
| Blocklist.de (all) & Blocklist.de (bots) | 4,952 |
| RTBH (Turkiye) & AbuseIPDB | 4,941 |

## All Sources

| Source | IPs | Status | Fetch Duration | Details |
|--------|-----|--------|----------------|---------|
| RTBH (Turkiye) | 47,617 | OK | 2.01s | Fresh fetch |
| Stamparm IPsum | 43,988 | OK | 1.68s | Fresh fetch |
| Blocklist.de (all) | 26,918 | OK | 1.38s | Fresh fetch |
| CINS Army | 15,000 | OK | 0.88s | Fresh fetch |
| Blocklist.de (mail) | 12,837 | OK | 1.37s | Fresh fetch |
| Blocklist.de (apache) | 10,881 | OK | 0.80s | Fresh fetch |
| AbuseIPDB | 10,000 | CACHED | 0.17s | Scheduled cache reuse: 4h refresh interval; next fetch due 2026-12-31T03:21:54.835087+00:00 |
| SGB (Turkiye) | 10,000 | OK | 6.33s | Fresh fetch |
| BinaryDefense | 5,572 | OK | 1.08s | Fresh fetch |
| Blocklist.de (bots) | 4,952 | OK | 0.80s | Fresh fetch |
| Blocklist.de (ssh) | 4,842 | OK | 0.28s | Fresh fetch |
| GreenSnow | 2,391 | OK | 1.03s | Fresh fetch |
| Emerging Threats | 1,859 | OK | 0.51s | Fresh fetch |
| Spamhaus DROP | 1,766 | OK | 0.30s | Fresh fetch |
| Tor Exit Nodes | 1,347 | OK | 0.68s | Fresh fetch |
| Blocklist.de (bruteforcelogin) | 1,236 | OK | 0.26s | Fresh fetch |
| AlienVault OTX | 438 | OK | 16.07s | Fresh fetch |
| Blocklist.de (strongips) | 306 | OK | 0.17s | Fresh fetch |
| Spamhaus DROPv6 | 91 | OK | 0.27s | Fresh fetch |

## All sources healthy.
