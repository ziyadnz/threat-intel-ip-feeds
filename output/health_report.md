# IP Blacklist Aggregator - Health Report

**Date:** 2026-12-07T21:54:48.437358+00:00
**Duration:** 16.49s
**Successful:** 18/19
**Fresh Fetches:** 18
**Sources Using Cache:** 1

## Cache Usage

Cache reuse is separated from a fresh successful fetch. Duration includes requests, retries, and waits.

| Source | Reason | Cache Observed At (UTC) | Cache Age at Run Start | Fetch Duration |
|--------|--------|-------------------------|------------------------|----------------|
| GreenSnow | Fetch failed: HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe | 2026-12-07T08:12:52.802546+00:00 | 13h 41m 55s | 7.56s |

## Failed Sources This Run

| Source | Error | Cached |
|--------|------|--------|
| GreenSnow | HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe | 2,279 IPs from cache |

## Deduplication & Source Overlap

| Metric | Value |
|--------|-------|
| Unique to single source | 48,626 |
| Found in multiple sources | 44,539 |
| Max source overlap | 8 |
| Avg sources per IP | 1.92 |

### Per-Source Contribution

| Source | Unique | Shared | Unique % |
|--------|--------|--------|----------|
| RTBH (Turkiye) | 19,630 | 22,781 | 46.3% |
| Stamparm IPsum | 9,919 | 28,206 | 26.0% |
| SGB (Turkiye) | 9,649 | 351 | 96.5% |
| CINS Army | 5,166 | 9,834 | 34.4% |
| Spamhaus DROP | 1,757 | 0 | 100.0% |
| AbuseIPDB | 1,534 | 8,466 | 15.3% |
| Tor Exit Nodes | 384 | 897 | 30.0% |
| AlienVault OTX | 247 | 88 | 73.7% |
| GreenSnow | 121 | 2,158 | 5.3% |
| Spamhaus DROPv6 | 90 | 0 | 100.0% |
| BinaryDefense | 59 | 354 | 14.3% |
| Blocklist.de (all) | 43 | 24,004 | 0.2% |
| Blocklist.de (strongips) | 15 | 268 | 5.3% |
| Emerging Threats | 11 | 619 | 1.7% |
| Blocklist.de (bots) | 1 | 2,433 | 0.0% |
| Blocklist.de (ssh) | 0 | 5,047 | 0.0% |
| Blocklist.de (mail) | 0 | 14,742 | 0.0% |
| Blocklist.de (apache) | 0 | 9,407 | 0.0% |
| Blocklist.de (bruteforcelogin) | 0 | 791 | 0.0% |

### Top Source Pair Overlaps

| Pair | Shared IPs |
|------|-----------|
| Stamparm IPsum & RTBH (Turkiye) | 18,068 |
| Blocklist.de (all) & Blocklist.de (mail) | 14,742 |
| Blocklist.de (all) & RTBH (Turkiye) | 10,945 |
| Blocklist.de (all) & Stamparm IPsum | 9,575 |
| Blocklist.de (all) & Blocklist.de (apache) | 9,407 |
| CINS Army & Stamparm IPsum | 9,186 |
| Blocklist.de (mail) & Blocklist.de (apache) | 7,711 |
| Stamparm IPsum & AbuseIPDB | 7,185 |
| Blocklist.de (mail) & RTBH (Turkiye) | 5,681 |
| RTBH (Turkiye) & AbuseIPDB | 5,311 |

## Consecutively Failing Sources

| Source | Failures | Last Failure | Reason |
|--------|----------|-------------|--------|
| GreenSnow | 1 | 2026-12-07 | HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe |

## All Sources

| Source | IPs | Status | Fetch Duration | Details |
|--------|-----|--------|----------------|---------|
| RTBH (Turkiye) | 42,411 | OK | 2.43s | Fresh fetch |
| Stamparm IPsum | 38,125 | OK | 2.01s | Fresh fetch |
| Blocklist.de (all) | 24,047 | OK | 1.43s | Fresh fetch |
| CINS Army | 15,000 | OK | 1.29s | Fresh fetch |
| Blocklist.de (mail) | 14,742 | OK | 1.43s | Fresh fetch |
| AbuseIPDB | 10,000 | OK | 0.62s | Fresh fetch |
| SGB (Turkiye) | 10,000 | OK | 10.32s | Fresh fetch |
| Blocklist.de (apache) | 9,407 | OK | 1.24s | Fresh fetch |
| Blocklist.de (ssh) | 5,047 | OK | 1.02s | Fresh fetch |
| Blocklist.de (bots) | 2,434 | OK | 0.24s | Fresh fetch |
| GreenSnow | 2,279 | CACHED | 7.56s | Fetch failed: HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe |
| Spamhaus DROP | 1,757 | OK | 0.12s | Fresh fetch |
| Tor Exit Nodes | 1,281 | OK | 0.78s | Fresh fetch |
| Blocklist.de (bruteforcelogin) | 791 | OK | 0.18s | Fresh fetch |
| Emerging Threats | 630 | OK | 0.09s | Fresh fetch |
| BinaryDefense | 413 | OK | 0.71s | Fresh fetch |
| AlienVault OTX | 335 | OK | 14.07s | Fresh fetch |
| Blocklist.de (strongips) | 283 | OK | 0.21s | Fresh fetch |
| Spamhaus DROPv6 | 90 | OK | 0.08s | Fresh fetch |
