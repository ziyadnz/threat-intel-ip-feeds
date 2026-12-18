# IP Blacklist Aggregator - Health Report

**Date:** 2026-12-18T00:38:54.131689+00:00
**Duration:** 16.42s
**Successful:** 19/19
**Fresh Fetches:** 18
**Sources Using Cache:** 1

## Cache Usage

Cache reuse is separated from a fresh successful fetch. Duration includes requests, retries, and waits.

| Source | Reason | Cache Observed At (UTC) | Cache Age at Run Start | Fetch Duration |
|--------|--------|-------------------------|------------------------|----------------|
| AbuseIPDB | Scheduled cache reuse: 4h refresh interval; next fetch due 2026-12-18T01:14:13.801964+00:00 | 2026-12-17T21:14:13.801964+00:00 | 3h 24m 40s | 0.12s |

## Deduplication & Source Overlap

| Metric | Value |
|--------|-------|
| Unique to single source | 52,503 |
| Found in multiple sources | 48,312 |
| Max source overlap | 9 |
| Avg sources per IP | 1.92 |

### Per-Source Contribution

| Source | Unique | Shared | Unique % |
|--------|--------|--------|----------|
| RTBH (Turkiye) | 20,229 | 24,702 | 45.0% |
| Stamparm IPsum | 12,034 | 30,071 | 28.6% |
| SGB (Turkiye) | 9,606 | 394 | 96.1% |
| CINS Army | 5,516 | 9,484 | 36.8% |
| Spamhaus DROP | 1,762 | 0 | 100.0% |
| AbuseIPDB | 1,507 | 8,493 | 15.1% |
| GreenSnow | 481 | 2,574 | 15.7% |
| Tor Exit Nodes | 447 | 904 | 33.1% |
| AlienVault OTX | 352 | 110 | 76.2% |
| BinaryDefense | 275 | 1,616 | 14.5% |
| Blocklist.de (all) | 194 | 26,007 | 0.7% |
| Spamhaus DROPv6 | 91 | 0 | 100.0% |
| Blocklist.de (strongips) | 8 | 259 | 3.0% |
| Blocklist.de (bots) | 1 | 4,562 | 0.0% |
| Blocklist.de (ssh) | 0 | 4,622 | 0.0% |
| Blocklist.de (mail) | 0 | 14,602 | 0.0% |
| Blocklist.de (apache) | 0 | 9,763 | 0.0% |
| Blocklist.de (bruteforcelogin) | 0 | 1,434 | 0.0% |
| Emerging Threats | 0 | 1,790 | 0.0% |

### Top Source Pair Overlaps

| Pair | Shared IPs |
|------|-----------|
| Stamparm IPsum & RTBH (Turkiye) | 18,733 |
| Blocklist.de (all) & Blocklist.de (mail) | 14,559 |
| Blocklist.de (all) & RTBH (Turkiye) | 12,214 |
| Blocklist.de (all) & Stamparm IPsum | 9,774 |
| Blocklist.de (all) & Blocklist.de (apache) | 9,757 |
| CINS Army & Stamparm IPsum | 8,854 |
| Blocklist.de (mail) & Blocklist.de (apache) | 7,711 |
| Stamparm IPsum & AbuseIPDB | 7,484 |
| Blocklist.de (mail) & RTBH (Turkiye) | 5,319 |
| RTBH (Turkiye) & AbuseIPDB | 4,961 |

## All Sources

| Source | IPs | Status | Fetch Duration | Details |
|--------|-----|--------|----------------|---------|
| RTBH (Turkiye) | 44,931 | OK | 1.93s | Fresh fetch |
| Stamparm IPsum | 42,105 | OK | 1.40s | Fresh fetch |
| Blocklist.de (all) | 26,201 | OK | 1.38s | Fresh fetch |
| CINS Army | 15,000 | OK | 0.92s | Fresh fetch |
| Blocklist.de (mail) | 14,602 | OK | 1.05s | Fresh fetch |
| AbuseIPDB | 10,000 | CACHED | 0.12s | Scheduled cache reuse: 4h refresh interval; next fetch due 2026-12-18T01:14:13.801964+00:00 |
| SGB (Turkiye) | 10,000 | OK | 5.54s | Fresh fetch |
| Blocklist.de (apache) | 9,763 | OK | 0.64s | Fresh fetch |
| Blocklist.de (ssh) | 4,622 | OK | 0.65s | Fresh fetch |
| Blocklist.de (bots) | 4,563 | OK | 0.61s | Fresh fetch |
| GreenSnow | 3,055 | OK | 0.95s | Fresh fetch |
| BinaryDefense | 1,891 | OK | 0.79s | Fresh fetch |
| Emerging Threats | 1,790 | OK | 0.42s | Fresh fetch |
| Spamhaus DROP | 1,762 | OK | 0.45s | Fresh fetch |
| Blocklist.de (bruteforcelogin) | 1,434 | OK | 0.23s | Fresh fetch |
| Tor Exit Nodes | 1,351 | OK | 0.93s | Fresh fetch |
| AlienVault OTX | 462 | OK | 14.02s | Fresh fetch |
| Blocklist.de (strongips) | 267 | OK | 0.15s | Fresh fetch |
| Spamhaus DROPv6 | 91 | OK | 0.34s | Fresh fetch |

## All sources healthy.
