# IP Blacklist Aggregator - Health Report

**Date:** 2026-12-06T17:09:39.971442+00:00
**Duration:** 14.32s
**Successful:** 18/19
**Fresh Fetches:** 18
**Sources Using Cache:** 1

## Cache Usage

Cache reuse is separated from a fresh successful fetch. Duration includes requests, retries, and waits.

| Source | Reason | Cache Observed At (UTC) | Cache Age at Run Start | Fetch Duration |
|--------|--------|-------------------------|------------------------|----------------|
| GreenSnow | Fetch failed: HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe | 2026-12-06T07:33:56.303059+00:00 | 9h 35m 43s | 8.19s |

## Failed Sources This Run

| Source | Error | Cached |
|--------|------|--------|
| GreenSnow | HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe | 2,231 IPs from cache |

## Deduplication & Source Overlap

| Metric | Value |
|--------|-------|
| Unique to single source | 53,543 |
| Found in multiple sources | 43,229 |
| Max source overlap | 9 |
| Avg sources per IP | 1.86 |

### Per-Source Contribution

| Source | Unique | Shared | Unique % |
|--------|--------|--------|----------|
| RTBH (Turkiye) | 23,249 | 21,444 | 52.0% |
| Stamparm IPsum | 10,712 | 28,319 | 27.4% |
| SGB (Turkiye) | 9,642 | 358 | 96.4% |
| CINS Army | 5,443 | 9,557 | 36.3% |
| Spamhaus DROP | 1,758 | 0 | 100.0% |
| AbuseIPDB | 1,543 | 8,457 | 15.4% |
| Tor Exit Nodes | 392 | 892 | 30.5% |
| GreenSnow | 290 | 1,941 | 13.0% |
| AlienVault OTX | 243 | 87 | 73.6% |
| BinaryDefense | 97 | 763 | 11.3% |
| Spamhaus DROPv6 | 90 | 0 | 100.0% |
| Blocklist.de (all) | 69 | 22,565 | 0.3% |
| Blocklist.de (strongips) | 8 | 273 | 2.8% |
| Emerging Threats | 7 | 623 | 1.1% |
| Blocklist.de (ssh) | 0 | 4,495 | 0.0% |
| Blocklist.de (mail) | 0 | 14,323 | 0.0% |
| Blocklist.de (apache) | 0 | 9,108 | 0.0% |
| Blocklist.de (bots) | 0 | 2,253 | 0.0% |
| Blocklist.de (bruteforcelogin) | 0 | 806 | 0.0% |

### Top Source Pair Overlaps

| Pair | Shared IPs |
|------|-----------|
| Stamparm IPsum & RTBH (Turkiye) | 17,824 |
| Blocklist.de (all) & Blocklist.de (mail) | 14,323 |
| Blocklist.de (all) & Stamparm IPsum | 9,408 |
| CINS Army & Stamparm IPsum | 9,120 |
| Blocklist.de (all) & Blocklist.de (apache) | 9,108 |
| Blocklist.de (all) & RTBH (Turkiye) | 9,080 |
| Blocklist.de (mail) & Blocklist.de (apache) | 7,711 |
| Stamparm IPsum & AbuseIPDB | 7,444 |
| RTBH (Turkiye) & AbuseIPDB | 5,620 |
| Blocklist.de (mail) & RTBH (Turkiye) | 4,949 |

## Consecutively Failing Sources

| Source | Failures | Last Failure | Reason |
|--------|----------|-------------|--------|
| GreenSnow | 1 | 2026-12-06 | HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe |

## All Sources

| Source | IPs | Status | Fetch Duration | Details |
|--------|-----|--------|----------------|---------|
| RTBH (Turkiye) | 44,693 | OK | 1.75s | Fresh fetch |
| Stamparm IPsum | 39,031 | OK | 1.00s | Fresh fetch |
| Blocklist.de (all) | 22,634 | OK | 0.85s | Fresh fetch |
| CINS Army | 15,000 | OK | 0.55s | Fresh fetch |
| Blocklist.de (mail) | 14,323 | OK | 0.71s | Fresh fetch |
| AbuseIPDB | 10,000 | OK | 0.95s | Fresh fetch |
| SGB (Turkiye) | 10,000 | OK | 7.73s | Fresh fetch |
| Blocklist.de (apache) | 9,108 | OK | 0.53s | Fresh fetch |
| Blocklist.de (ssh) | 4,495 | OK | 0.34s | Fresh fetch |
| Blocklist.de (bots) | 2,253 | OK | 0.44s | Fresh fetch |
| GreenSnow | 2,231 | CACHED | 8.19s | Fetch failed: HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe |
| Spamhaus DROP | 1,758 | OK | 0.39s | Fresh fetch |
| Tor Exit Nodes | 1,284 | OK | 0.80s | Fresh fetch |
| BinaryDefense | 860 | OK | 0.64s | Fresh fetch |
| Blocklist.de (bruteforcelogin) | 806 | OK | 0.37s | Fresh fetch |
| Emerging Threats | 630 | OK | 0.45s | Fresh fetch |
| AlienVault OTX | 330 | OK | 12.71s | Fresh fetch |
| Blocklist.de (strongips) | 281 | OK | 0.34s | Fresh fetch |
| Spamhaus DROPv6 | 90 | OK | 0.28s | Fresh fetch |
