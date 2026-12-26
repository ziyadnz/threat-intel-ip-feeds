# IP Blacklist Aggregator - Health Report

**Date:** 2026-12-26T03:00:47.915869+00:00
**Duration:** 18.14s
**Successful:** 18/19
**Fresh Fetches:** 18
**Sources Using Cache:** 1

## Cache Usage

Cache reuse is separated from a fresh successful fetch. Duration includes requests, retries, and waits.

| Source | Reason | Cache Observed At (UTC) | Cache Age at Run Start | Fetch Duration |
|--------|--------|-------------------------|------------------------|----------------|
| GreenSnow | Fetch failed: HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe | 2026-12-25T22:55:46.643597+00:00 | 4h 5m 1s | 7.57s |

## Failed Sources This Run

| Source | Error | Cached |
|--------|------|--------|
| GreenSnow | HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe | 1,770 IPs from cache |

## Deduplication & Source Overlap

| Metric | Value |
|--------|-------|
| Unique to single source | 55,485 |
| Found in multiple sources | 50,103 |
| Max source overlap | 9 |
| Avg sources per IP | 1.91 |

### Per-Source Contribution

| Source | Unique | Shared | Unique % |
|--------|--------|--------|----------|
| RTBH (Turkiye) | 26,655 | 24,198 | 52.4% |
| Stamparm IPsum | 9,981 | 34,096 | 22.6% |
| SGB (Turkiye) | 9,543 | 457 | 95.4% |
| CINS Army | 3,281 | 11,719 | 21.9% |
| Spamhaus DROP | 1,767 | 0 | 100.0% |
| AbuseIPDB | 1,663 | 8,337 | 16.6% |
| BinaryDefense | 786 | 3,576 | 18.0% |
| Tor Exit Nodes | 458 | 887 | 34.1% |
| Blocklist.de (all) | 401 | 25,821 | 1.5% |
| Emerging Threats | 343 | 1,541 | 18.2% |
| AlienVault OTX | 301 | 139 | 68.4% |
| GreenSnow | 210 | 1,560 | 11.9% |
| Spamhaus DROPv6 | 91 | 0 | 100.0% |
| Blocklist.de (strongips) | 5 | 290 | 1.7% |
| Blocklist.de (ssh) | 0 | 5,351 | 0.0% |
| Blocklist.de (mail) | 0 | 13,832 | 0.0% |
| Blocklist.de (apache) | 0 | 10,305 | 0.0% |
| Blocklist.de (bots) | 0 | 2,782 | 0.0% |
| Blocklist.de (bruteforcelogin) | 0 | 953 | 0.0% |

### Top Source Pair Overlaps

| Pair | Shared IPs |
|------|-----------|
| Stamparm IPsum & RTBH (Turkiye) | 19,566 |
| Blocklist.de (all) & Blocklist.de (mail) | 13,832 |
| Blocklist.de (all) & RTBH (Turkiye) | 11,567 |
| CINS Army & Stamparm IPsum | 11,514 |
| Blocklist.de (all) & Stamparm IPsum | 11,315 |
| Blocklist.de (all) & Blocklist.de (apache) | 10,305 |
| Stamparm IPsum & AbuseIPDB | 7,754 |
| Blocklist.de (mail) & Blocklist.de (apache) | 7,711 |
| RTBH (Turkiye) & AbuseIPDB | 5,426 |
| Blocklist.de (all) & Blocklist.de (ssh) | 5,351 |

## Consecutively Failing Sources

| Source | Failures | Last Failure | Reason |
|--------|----------|-------------|--------|
| GreenSnow | 1 | 2026-12-26 | HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe |

## All Sources

| Source | IPs | Status | Fetch Duration | Details |
|--------|-----|--------|----------------|---------|
| RTBH (Turkiye) | 50,853 | OK | 2.19s | Fresh fetch |
| Stamparm IPsum | 44,077 | OK | 2.20s | Fresh fetch |
| Blocklist.de (all) | 26,222 | OK | 1.51s | Fresh fetch |
| CINS Army | 15,000 | OK | 1.08s | Fresh fetch |
| Blocklist.de (mail) | 13,832 | OK | 1.08s | Fresh fetch |
| Blocklist.de (apache) | 10,305 | OK | 1.07s | Fresh fetch |
| AbuseIPDB | 10,000 | OK | 0.69s | Fresh fetch |
| SGB (Turkiye) | 10,000 | OK | 7.55s | Fresh fetch |
| Blocklist.de (ssh) | 5,351 | OK | 0.92s | Fresh fetch |
| BinaryDefense | 4,362 | OK | 0.94s | Fresh fetch |
| Blocklist.de (bots) | 2,782 | OK | 0.59s | Fresh fetch |
| Emerging Threats | 1,884 | OK | 0.92s | Fresh fetch |
| GreenSnow | 1,770 | CACHED | 7.57s | Fetch failed: HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe |
| Spamhaus DROP | 1,767 | OK | 0.08s | Fresh fetch |
| Tor Exit Nodes | 1,345 | OK | 2.39s | Fresh fetch |
| Blocklist.de (bruteforcelogin) | 953 | OK | 0.30s | Fresh fetch |
| AlienVault OTX | 440 | OK | 15.40s | Fresh fetch |
| Blocklist.de (strongips) | 295 | OK | 0.20s | Fresh fetch |
| Spamhaus DROPv6 | 91 | OK | 0.08s | Fresh fetch |
