# IP Blacklist Aggregator - Health Report

**Date:** 2026-12-23T10:00:11.332149+00:00
**Duration:** 16.83s
**Successful:** 18/19
**Fresh Fetches:** 18
**Sources Using Cache:** 1

## Cache Usage

Cache reuse is separated from a fresh successful fetch. Duration includes requests, retries, and waits.

| Source | Reason | Cache Observed At (UTC) | Cache Age at Run Start | Fetch Duration |
|--------|--------|-------------------------|------------------------|----------------|
| GreenSnow | Fetch failed: HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe | 2026-12-23T02:21:01.428550+00:00 | 7h 39m 9s | 8.18s |

## Failed Sources This Run

| Source | Error | Cached |
|--------|------|--------|
| GreenSnow | HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe | 2,514 IPs from cache |

## Deduplication & Source Overlap

| Metric | Value |
|--------|-------|
| Unique to single source | 54,279 |
| Found in multiple sources | 52,590 |
| Max source overlap | 8 |
| Avg sources per IP | 1.96 |

### Per-Source Contribution

| Source | Unique | Shared | Unique % |
|--------|--------|--------|----------|
| RTBH (Turkiye) | 23,554 | 25,337 | 48.2% |
| Stamparm IPsum | 11,241 | 33,896 | 24.9% |
| SGB (Turkiye) | 9,596 | 404 | 96.0% |
| CINS Army | 4,109 | 10,891 | 27.4% |
| Spamhaus DROP | 1,767 | 0 | 100.0% |
| AbuseIPDB | 1,573 | 8,427 | 15.7% |
| BinaryDefense | 552 | 2,982 | 15.6% |
| Tor Exit Nodes | 438 | 915 | 32.4% |
| GreenSnow | 368 | 2,146 | 14.6% |
| AlienVault OTX | 336 | 109 | 75.5% |
| Blocklist.de (all) | 324 | 29,392 | 1.1% |
| Emerging Threats | 318 | 1,527 | 17.2% |
| Spamhaus DROPv6 | 91 | 0 | 100.0% |
| Blocklist.de (strongips) | 8 | 275 | 2.8% |
| Blocklist.de (ssh) | 2 | 4,836 | 0.0% |
| Blocklist.de (mail) | 1 | 13,802 | 0.0% |
| Blocklist.de (apache) | 1 | 12,925 | 0.0% |
| Blocklist.de (bots) | 0 | 5,093 | 0.0% |
| Blocklist.de (bruteforcelogin) | 0 | 1,743 | 0.0% |

### Top Source Pair Overlaps

| Pair | Shared IPs |
|------|-----------|
| Stamparm IPsum & RTBH (Turkiye) | 20,102 |
| Blocklist.de (all) & Blocklist.de (mail) | 13,796 |
| Blocklist.de (all) & Blocklist.de (apache) | 12,916 |
| Blocklist.de (all) & Stamparm IPsum | 12,428 |
| Blocklist.de (all) & RTBH (Turkiye) | 12,232 |
| CINS Army & Stamparm IPsum | 10,535 |
| Blocklist.de (mail) & Blocklist.de (apache) | 7,711 |
| Stamparm IPsum & AbuseIPDB | 7,710 |
| RTBH (Turkiye) & AbuseIPDB | 5,537 |
| Blocklist.de (all) & Blocklist.de (bots) | 5,088 |

## Consecutively Failing Sources

| Source | Failures | Last Failure | Reason |
|--------|----------|-------------|--------|
| GreenSnow | 1 | 2026-12-23 | HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe |

## All Sources

| Source | IPs | Status | Fetch Duration | Details |
|--------|-----|--------|----------------|---------|
| RTBH (Turkiye) | 48,891 | OK | 1.88s | Fresh fetch |
| Stamparm IPsum | 45,137 | OK | 1.48s | Fresh fetch |
| Blocklist.de (all) | 29,716 | OK | 1.24s | Fresh fetch |
| CINS Army | 15,000 | OK | 0.71s | Fresh fetch |
| Blocklist.de (mail) | 13,803 | OK | 0.92s | Fresh fetch |
| Blocklist.de (apache) | 12,926 | OK | 0.88s | Fresh fetch |
| AbuseIPDB | 10,000 | OK | 1.15s | Fresh fetch |
| SGB (Turkiye) | 10,000 | OK | 7.87s | Fresh fetch |
| Blocklist.de (bots) | 5,093 | OK | 0.36s | Fresh fetch |
| Blocklist.de (ssh) | 4,838 | OK | 0.52s | Fresh fetch |
| BinaryDefense | 3,534 | OK | 0.98s | Fresh fetch |
| GreenSnow | 2,514 | CACHED | 8.18s | Fetch failed: HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe |
| Emerging Threats | 1,845 | OK | 0.40s | Fresh fetch |
| Spamhaus DROP | 1,767 | OK | 0.13s | Fresh fetch |
| Blocklist.de (bruteforcelogin) | 1,743 | OK | 0.40s | Fresh fetch |
| Tor Exit Nodes | 1,353 | OK | 5.41s | Fresh fetch |
| AlienVault OTX | 445 | OK | 14.66s | Fresh fetch |
| Blocklist.de (strongips) | 283 | OK | 0.26s | Fresh fetch |
| Spamhaus DROPv6 | 91 | OK | 0.13s | Fresh fetch |
