# IP Blacklist Aggregator - Health Report

**Date:** 2026-12-22T08:54:36.745334+00:00
**Duration:** 15.67s
**Successful:** 18/19
**Fresh Fetches:** 18
**Sources Using Cache:** 1

## Cache Usage

Cache reuse is separated from a fresh successful fetch. Duration includes requests, retries, and waits.

| Source | Reason | Cache Observed At (UTC) | Cache Age at Run Start | Fetch Duration |
|--------|--------|-------------------------|------------------------|----------------|
| GreenSnow | Fetch failed: HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe | 2026-12-22T01:26:17.796495+00:00 | 7h 28m 18s | 7.54s |

## Failed Sources This Run

| Source | Error | Cached |
|--------|------|--------|
| GreenSnow | HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe | 2,436 IPs from cache |

## Deduplication & Source Overlap

| Metric | Value |
|--------|-------|
| Unique to single source | 53,300 |
| Found in multiple sources | 52,691 |
| Max source overlap | 8 |
| Avg sources per IP | 1.95 |

### Per-Source Contribution

| Source | Unique | Shared | Unique % |
|--------|--------|--------|----------|
| RTBH (Turkiye) | 23,884 | 24,362 | 49.5% |
| Stamparm IPsum | 10,555 | 35,018 | 23.2% |
| SGB (Turkiye) | 9,597 | 403 | 96.0% |
| CINS Army | 3,926 | 11,074 | 26.2% |
| Spamhaus DROP | 1,765 | 0 | 100.0% |
| AbuseIPDB | 1,537 | 8,463 | 15.4% |
| BinaryDefense | 510 | 2,748 | 15.7% |
| Tor Exit Nodes | 428 | 924 | 31.7% |
| Blocklist.de (all) | 342 | 28,723 | 1.2% |
| GreenSnow | 337 | 2,099 | 13.8% |
| AlienVault OTX | 314 | 108 | 74.4% |
| Spamhaus DROPv6 | 91 | 0 | 100.0% |
| Blocklist.de (strongips) | 10 | 268 | 3.6% |
| Emerging Threats | 4 | 1,831 | 0.2% |
| Blocklist.de (ssh) | 0 | 4,949 | 0.0% |
| Blocklist.de (mail) | 0 | 12,930 | 0.0% |
| Blocklist.de (apache) | 0 | 12,925 | 0.0% |
| Blocklist.de (bots) | 0 | 5,245 | 0.0% |
| Blocklist.de (bruteforcelogin) | 0 | 1,668 | 0.0% |

### Top Source Pair Overlaps

| Pair | Shared IPs |
|------|-----------|
| Stamparm IPsum & RTBH (Turkiye) | 19,630 |
| Blocklist.de (all) & Blocklist.de (mail) | 12,930 |
| Blocklist.de (all) & Blocklist.de (apache) | 12,925 |
| Blocklist.de (all) & Stamparm IPsum | 12,737 |
| Blocklist.de (all) & RTBH (Turkiye) | 11,014 |
| CINS Army & Stamparm IPsum | 10,719 |
| Stamparm IPsum & AbuseIPDB | 7,788 |
| Blocklist.de (mail) & Blocklist.de (apache) | 7,711 |
| RTBH (Turkiye) & AbuseIPDB | 5,344 |
| Blocklist.de (all) & Blocklist.de (bots) | 5,245 |

## Consecutively Failing Sources

| Source | Failures | Last Failure | Reason |
|--------|----------|-------------|--------|
| GreenSnow | 1 | 2026-12-22 | HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe |

## All Sources

| Source | IPs | Status | Fetch Duration | Details |
|--------|-----|--------|----------------|---------|
| RTBH (Turkiye) | 48,246 | OK | 1.82s | Fresh fetch |
| Stamparm IPsum | 45,573 | OK | 1.09s | Fresh fetch |
| Blocklist.de (all) | 29,065 | OK | 0.92s | Fresh fetch |
| CINS Army | 15,000 | OK | 0.87s | Fresh fetch |
| Blocklist.de (mail) | 12,930 | OK | 0.81s | Fresh fetch |
| Blocklist.de (apache) | 12,925 | OK | 0.81s | Fresh fetch |
| AbuseIPDB | 10,000 | OK | 0.66s | Fresh fetch |
| SGB (Turkiye) | 10,000 | OK | 5.06s | Fresh fetch |
| Blocklist.de (bots) | 5,245 | OK | 0.81s | Fresh fetch |
| Blocklist.de (ssh) | 4,949 | OK | 0.28s | Fresh fetch |
| BinaryDefense | 3,258 | OK | 0.81s | Fresh fetch |
| GreenSnow | 2,436 | CACHED | 7.54s | Fetch failed: HttpError: HTTP 503: &lt;!DOCTYPE html&gt; &lt;html style="height:100%"&gt; &lt;head&gt; &lt;meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" /&gt; &lt;title&gt; 503 Service Unavailable &lt;/title&gt;&lt;style&gt;@media (prefe |
| Emerging Threats | 1,835 | OK | 0.61s | Fresh fetch |
| Spamhaus DROP | 1,765 | OK | 0.10s | Fresh fetch |
| Blocklist.de (bruteforcelogin) | 1,668 | OK | 0.19s | Fresh fetch |
| Tor Exit Nodes | 1,352 | OK | 0.72s | Fresh fetch |
| AlienVault OTX | 422 | OK | 13.83s | Fresh fetch |
| Blocklist.de (strongips) | 278 | OK | 0.16s | Fresh fetch |
| Spamhaus DROPv6 | 91 | OK | 0.16s | Fresh fetch |
