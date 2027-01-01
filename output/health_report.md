# IP Blacklist Aggregator - Health Report

**Date:** 2027-01-01T17:25:36.998655+00:00
**Duration:** 16.11s
**Successful:** 18/19
**Fresh Fetches:** 18
**Sources Using Cache:** 1

## Cache Usage

Cache reuse is separated from a fresh successful fetch. Duration includes requests, retries, and waits.

| Source | Reason | Cache Observed At (UTC) | Cache Age at Run Start | Fetch Duration |
|--------|--------|-------------------------|------------------------|----------------|
| GreenSnow | Fetch failed: HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe | 2027-01-01T08:20:21.778240+00:00 | 9h 5m 15s | 7.49s |

## Failed Sources This Run

| Source | Error | Cached |
|--------|------|--------|
| GreenSnow | HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe | 2,402 IPs from cache |

## Deduplication & Source Overlap

| Metric | Value |
|--------|-------|
| Unique to single source | 57,864 |
| Found in multiple sources | 47,335 |
| Max source overlap | 9 |
| Avg sources per IP | 1.84 |

### Per-Source Contribution

| Source | Unique | Shared | Unique % |
|--------|--------|--------|----------|
| RTBH (Turkiye) | 25,271 | 23,991 | 51.3% |
| Stamparm IPsum | 12,553 | 31,581 | 28.4% |
| SGB (Turkiye) | 9,551 | 449 | 95.5% |
| CINS Army | 5,116 | 9,884 | 34.1% |
| Spamhaus DROP | 1,766 | 0 | 100.0% |
| AbuseIPDB | 1,763 | 8,237 | 17.6% |
| Emerging Threats | 410 | 1,562 | 20.8% |
| Tor Exit Nodes | 403 | 943 | 29.9% |
| GreenSnow | 376 | 2,026 | 15.7% |
| AlienVault OTX | 283 | 106 | 72.8% |
| BinaryDefense | 154 | 674 | 18.6% |
| Blocklist.de (all) | 116 | 24,332 | 0.5% |
| Spamhaus DROPv6 | 91 | 0 | 100.0% |
| Blocklist.de (strongips) | 11 | 299 | 3.5% |
| Blocklist.de (ssh) | 0 | 5,116 | 0.0% |
| Blocklist.de (mail) | 0 | 12,957 | 0.0% |
| Blocklist.de (apache) | 0 | 10,342 | 0.0% |
| Blocklist.de (bots) | 0 | 2,566 | 0.0% |
| Blocklist.de (bruteforcelogin) | 0 | 854 | 0.0% |

### Top Source Pair Overlaps

| Pair | Shared IPs |
|------|-----------|
| Stamparm IPsum & RTBH (Turkiye) | 20,273 |
| Blocklist.de (all) & Blocklist.de (mail) | 12,957 |
| Blocklist.de (all) & Stamparm IPsum | 10,345 |
| Blocklist.de (all) & Blocklist.de (apache) | 10,342 |
| CINS Army & Stamparm IPsum | 9,495 |
| Blocklist.de (all) & RTBH (Turkiye) | 9,482 |
| Blocklist.de (mail) & Blocklist.de (apache) | 7,711 |
| Stamparm IPsum & AbuseIPDB | 7,198 |
| RTBH (Turkiye) & AbuseIPDB | 5,570 |
| Blocklist.de (all) & Blocklist.de (ssh) | 5,116 |

## Consecutively Failing Sources

| Source | Failures | Last Failure | Reason |
|--------|----------|-------------|--------|
| GreenSnow | 1 | 2027-01-01 | HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe |

## All Sources

| Source | IPs | Status | Fetch Duration | Details |
|--------|-----|--------|----------------|---------|
| RTBH (Turkiye) | 49,262 | OK | 1.52s | Fresh fetch |
| Stamparm IPsum | 44,134 | OK | 0.82s | Fresh fetch |
| Blocklist.de (all) | 24,448 | OK | 0.80s | Fresh fetch |
| CINS Army | 15,000 | OK | 0.61s | Fresh fetch |
| Blocklist.de (mail) | 12,957 | OK | 0.80s | Fresh fetch |
| Blocklist.de (apache) | 10,342 | OK | 0.61s | Fresh fetch |
| AbuseIPDB | 10,000 | OK | 0.65s | Fresh fetch |
| SGB (Turkiye) | 10,000 | OK | 4.86s | Fresh fetch |
| Blocklist.de (ssh) | 5,116 | OK | 0.37s | Fresh fetch |
| Blocklist.de (bots) | 2,566 | OK | 0.38s | Fresh fetch |
| GreenSnow | 2,402 | CACHED | 7.49s | Fetch failed: HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe |
| Emerging Threats | 1,972 | OK | 0.48s | Fresh fetch |
| Spamhaus DROP | 1,766 | OK | 0.16s | Fresh fetch |
| Tor Exit Nodes | 1,346 | OK | 0.76s | Fresh fetch |
| Blocklist.de (bruteforcelogin) | 854 | OK | 0.37s | Fresh fetch |
| BinaryDefense | 828 | OK | 0.61s | Fresh fetch |
| AlienVault OTX | 389 | OK | 14.51s | Fresh fetch |
| Blocklist.de (strongips) | 310 | OK | 0.25s | Fresh fetch |
| Spamhaus DROPv6 | 91 | OK | 0.14s | Fresh fetch |
