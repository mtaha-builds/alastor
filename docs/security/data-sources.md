# Outside data and services: what ALASTOR may use

All terms were read on **2026-12-28**. Terms change, so read them again before each release.

This is an engineering record, not legal advice. "ALASTOR shows", "asks" or "uses" below describes what the code must do. Points that need a written answer or a lawyer are listed under [Open questions](#open-questions).

## The rules used here

ALASTOR is free GPL software that runs on private sites and on business sites. A source is used without a key only if its own published terms allow **both**.

1. **No published permission means no use.** A public download link is not a licence. WordPress.org says the same: if the terms of an API cannot be validated, it cannot be used, and a plugin may not manage "regularly updated lists of data, when not explicitly permitted in the service's terms of use" ([guidelines 1, 2 and 8](https://developer.wordpress.org/plugins/wordpress-org/detailed-plugin-guidelines/)).
2. **No contact with an outside service until the owner turns that feature on.** WordPress.org guideline 7 requires "explicit and authorized consent". This includes WordPress.org itself, although WordPress already contacts it.
3. **Each site downloads from the source.** ALASTOR ships none of these lists. This keeps other people's terms out of the GPL package, and keeps old data out of new installs.
4. **No shared key.** A key is always the owner's own, stored encrypted. ALASTOR never contains one.
5. **Where terms differ for private and business use, ALASTOR asks** the owner which applies, before the key is saved.
6. **Credit is shown next to the data**, and in the readme and the Privacy screen.
7. **Old data is marked stale.** If a download fails, the last good copy stays, with its date.

## Facts that ship with the plugin

`includes/Spam/rules/domains.json` is a short list of services for short-lived email addresses. An earlier version of the file did not say where its entries came from, so on 2026-12-29 it was replaced. The present entries are plain facts: the own addresses of well-known services, put together for this project from general knowledge, not copied or converted from a published list. Services that forward to a lasting address are left out, because ordinary people use them. Add an entry only when you know the service yourself, and never merge an outside list.

## Decisions

"Use" means allowed without a key, after the owner turns the feature on.

| Source | Decision | Business sites | Key | Cost to the owner |
|---|---|---|---|---|
| **Country of an IP address** | | | | |
| DB-IP IP to Country Lite | **Use (main choice)** | Yes | No | Free |
| IPdeny | Use (alternative) | Yes | No | Free |
| IP2Location LITE DB1 | Owner's key | Yes | Yes | Free |
| MaxMind GeoLite | Owner's key | Yes | Yes | Free |
| Registry statistics files (all five together) | Unclear | Unclear for RIPE NCC and ARIN | No | Free |
| **Network (ASN) of an IP address** | | | | |
| IPtoASN | **Use** | Yes | No | Free |
| **Attacker lists** | | | | |
| Spamhaus DROP | **Use** | Yes | No | Free |
| Spamhaus EDROP | Do not use (now part of DROP) | - | - | - |
| CINS Army | Use | Yes | No | Free |
| Tor exit list | Use, never as an "attacker" list | Yes | No | Free |
| abuse.ch Feodo Tracker | Allowed, but not useful | Yes | No | Free |
| abuse.ch SSLBL IP list | Do not use (discontinued) | - | - | - |
| AbuseIPDB | Owner's key | Paid plan only | Yes | Free for private use; business from $25 a month |
| blocklist.de | Unclear | Not stated | No | Free |
| DShield | Unclear | Contradictory | No | Free |
| Emerging Threats block list | Do not use | Mixed sources | - | - |
| GreenSnow | Do not use | Copying prohibited | - | - |
| FireHOL lists | Do not use | Depends on each source | - | - |
| **Site reputation** | | | | |
| Cloudflare 1.1.1.1 for Families (DNS) | **Use** | Yes | No | Free |
| Quad9 (DNS) | Use, where the server supports HTTP/2 | Yes | No | Free |
| Google Web Risk | Owner's key | Yes | Yes | Free to 100,000 lookups a month, then $0.50 per 1,000 |
| Google Safe Browsing | Owner's key, private sites only | **No** | Yes | Free |
| VirusTotal public API | Owner's key, private sites only | **No** | Yes | Free |
| URLhaus, ThreatFox, MalwareBazaar | Owner's key, private sites only | May need a paid plan | Yes | Free for not-for-profit use |
| Spamhaus domain list (DBL) | Do not use | No | - | - |
| SURBL | Do not use | Needs an agreement | - | - |
| Sucuri SiteCheck | Do not use (a plain link is fine) | Automated use prohibited | - | Paid API |
| **Vulnerabilities** | | | | |
| WPVulnerability | **Use (main choice)** | Yes | No | Free |
| OSV | **Use (second source)** | Yes | No | Free |
| CISA KEV | **Use** | Yes | No | Free |
| NVD | Use | Yes | Optional | Free |
| Wordfence Intelligence | Owner's key | Yes | Yes | Free |
| WPScan | Do not use | Paid | - | Quote |
| Patchstack | Do not use | Paid | - | Quote |
| **Other services** | | | | |
| WordPress.org APIs | **Use, off until the owner allows it** | Yes | No | Free |
| Have I Been Pwned, Pwned Passwords | **Use** | Yes | No | Free |
| Cloudflare API | Owner's token | Yes | Yes | Free plan exists |
| Cloudflare IP ranges | Use | Yes | No | Free |
| Jetpack address ranges | Use, only on sites where Jetpack is connected | Not stated | No | Free |
| Cloudflare Turnstile | Owner's key | Yes | Yes | Free plan |
| hCaptcha | Owner's key | Yes | Yes | Basic plan free |

WPVulnerability was not on the original list. It was found during this check and has the clearest terms of all the WordPress sources.

---

## Country of an IP address

### DB-IP IP to Country Lite: use

- **Terms:** Creative Commons Attribution 4.0 ([download page](https://db-ip.com/db/download/ip-to-country-lite), [terms](https://db-ip.com/tos.php)). The [FAQ](https://db-ip.com/faq.php) says: "you are allowed to use the database in a commercial product and redistribute it as long as you comply with the rest of the licensing terms."
- **Redistribution:** allowed with credit. ALASTOR still lets each site download it.
- **Credit, required:** "In the case of a web application, you must include a link back to DB-IP.com on pages that display or use results from the database." Exact text: `<a href='https://db-ip.com'>IP Geolocation by DB-IP</a>`
- **Where the credit goes:** every admin screen that shows a country, **and** the page a visitor sees when blocked by country, because that page uses the result. WordPress.org guideline 10 forbids public credits without the owner's consent, so the country-blocking switch must say this before it is turned on.
- **Limits:** none published. A new file appears monthly, so download once a month at a random time.
- **File:** `https://download.db-ip.com/free/dbip-country-lite-YYYY-MM.csv.gz` (4.5 MB) or `.mmdb.gz`.
- **Accuracy:** DB-IP says Lite has "reduced coverage and accuracy". Country blocking must say that it can be wrong and that a VPN avoids it.

### IPdeny: use, as the alternative

- **Terms:** "You may download the lists and use them to protect your own systems and your customers' systems, including for commercial purposes." ([terms](https://www.ipdeny.com/terms/))
- **Redistribution:** not granted. Never ship the lists.
- **Credit:** none required. The [about page](https://www.ipdeny.com/about/) shows "Data: AFRINIC · APNIC · ARIN · LACNIC · RIPE NCC"; ALASTOR should repeat it.
- **Limits without an account:** 60 files a minute per address, 4 at a time. "Once a day is enough." The archive of all countries has its own limit: four in a row, then 2 a minute ([plans](https://www.ipdeny.com/plans/)).
- **Note:** it gives the country where the block is registered, not where it is used.

### IP2Location LITE: owner's key

- **Terms:** DB1 (country) is Creative Commons Attribution-ShareAlike 4.0. Other LITE files, apart from DB11, PX1, PX10 and ASN, have a stricter agreement that forbids passing on CSV files ([terms](https://lite.ip2location.com/terms-of-use)). ALASTOR may use **DB1 only**.
- **Commercial use:** "free for personal or commercial use with attribution required" ([home page](https://lite.ip2location.com/)).
- **Credit, required** ([DB1 page](https://lite.ip2location.com/database/db1-ip-country)): `ALASTOR uses the IP2Location LITE database for <a href="https://www.ip2location.com">IP geolocation</a>.` Show it wherever a country is shown, as for DB-IP.
- **Key:** free account and download token. Tokens must not be shared.
- **GPL:** CC BY-SA 4.0 can be combined with GPL version 3, not version 2. Shipping it inside a "version 2 or later" plugin would complicate the licence. Downloading it separately does not.

### MaxMind GeoLite: owner's key

- **Terms:** [GeoLite End User License Agreement](https://www.maxmind.com/en/geolite/eula), updated 2026-02-12. It combines CC BY-SA 4.0 with extra duties.
- **Commercial use:** allowed for "your own internal business purposes".
- **Redistribution:** anyone who passes the data on must impose the same duties on the receiver. Never ship it.
- **Credit:** "This product includes GeoLite Data created by MaxMind, available from https://www.maxmind.com."
- **Duties:** old copies must be destroyed within 30 days of a new release. ALASTOR must delete them automatically if this is offered.
- **Limits:** 30 downloads a day per account ([developer page](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/)).
- A public repository was seen with someone's MaxMind key in it. Never copy such a key.

### Registry statistics files: unclear as a set

| Registry | What its page says |
|---|---|
| APNIC | "freely available for download and use", APNIC not liable ([README](https://ftp.apnic.net/stats/apnic/README-EXTENDED.TXT)) |
| AFRINIC | Same wording ([README](https://ftp.afrinic.net/pub/stats/afrinic/README-EXTENDED.txt)) |
| LACNIC | Same wording ([disclaimer](https://ftp.lacnic.net/pub/stats/lacnic/disclaimer.txt)) |
| ARIN | "available for use via HTTPS" ([page](https://www.arin.net/reference/research/statistics/nro_stats/)). No licence found; its general terms page could not be opened |
| RIPE NCC | No conditions in the [README](https://ftp.ripe.net/ripe/stats/_README-ripe-stats.txt). The [copyright statement](https://www.ripe.net/about-us/legal/copyright-statement/) covers everything under ripe.net and allows private, "public non-commercial", research and educational use. The [terms of service](https://www.ripe.net/about-us/legal/terms-of-service/) 3.5 forbid reuse unless permitted |

RIPE NCC covers Europe and the Middle East, so the set is not usable without it. The combined file is also hosted on ripe.net. DB-IP covers the need with a clear licence, so ALASTOR does not need these files.

---

## Network (ASN) of an IP address

### IPtoASN: use

- **Terms:** "Licensed under Public Domain (PDDL v1.0)" ([iptoasn.com](https://iptoasn.com/)). The [Public Domain Dedication and License 1.0](https://opendatacommons.org/licenses/pddl/1-0/) lets everybody "freely share, modify, and use this work for any purpose and without any restrictions", and says: "Recipients may use this work commercially."
- **Redistribution:** allowed. ALASTOR still lets each site download it.
- **Credit:** none required. ALASTOR names the source and the licence next to the data.
- **Limits:** none published for the files. The page says the files are "updated hourly"; ALASTOR asks every two weeks, on a different day for each site, and by hand at most once an hour. The old lookup API of the site ended in 2020 and is not used.
- **File:** `https://iptoasn.com/data/ip2asn-combined.tsv.gz`. On 2026-12-28 it gave 408,868 IPv4 and 95,670 IPv6 ranges in 87,274 networks after joining neighbours.
- **No warranty:** the licence excludes it. A rule by network must say that the list can be wrong.
- **Not chosen:** IP2Location LITE ASN (stricter agreement, see above) and MaxMind GeoLite ASN (needs an account).

---

## Attacker lists

Every list can contain an innocent address. New lists start in **monitor mode**, never block a signed-in administrator, and each blocked request shows which list caused it.

### Spamhaus DROP: use

- **Terms:** free "regardless of size or business type" ([DROP page](https://www.spamhaus.org/blocklists/do-not-route-or-peer/), [fair use policy](https://www.spamhaus.org/blocklists/drop-fair-use-policy/)).
- **Redistribution:** no licence is granted ("Nothing in these Terms shall be construed as granting an assignment or licence of any intellectual property rights") and the right of use can be withdrawn. Never ship it.
- **Credit, required:** "when used in a product, credit must be given to Spamhaus Project, and the date and © text should remain with the file and data." ALASTOR keeps the last line of the file and shows: `Data: Spamhaus DROP, © 2026 The Spamhaus Project SLU, list date YYYY-MM-DD`, taking the © text and date from the file.
- **Name:** the policy forbids the name "Spamhaus" in "marketing, promotional or any other commercial materials". Use it only in the credit, the Privacy screen and the list of outside services. Not in feature lists, screenshots or announcements.
- **Limits:** the page says at least one hour apart, and elsewhere that the data "should not be downloaded from our website more than once per day". ALASTOR uses **once a day**.
- **Files:** `https://www.spamhaus.org/drop/drop_v4.json` and `drop_v6.json` (1,768 and 91 ranges when read). They are one JSON object per line, not one document.
- **EDROP** was merged into DROP on 2024-04-10 and its file is empty.

### CINS Army: use

- **Terms:** "a simple text file, with which you can parse and use in any way you see fit" ([cinsscore.com](https://cinsscore.com/)). This is a plain statement, not a formal licence.
- **Redistribution:** not mentioned. Never ship it.
- **Credit:** none required. ALASTOR shows "Data: CINS Army list, Sentinel IPS".
- **Limits:** none published. ALASTOR uses once a day.
- **File:** `https://cinsscore.com/list/ci-badguys.txt`, 15,000 addresses.

### Tor exit list: use, separately

- **Terms:** the Tor Project has "waived all copyright and related or neighboring rights in the data" (CC0) on [Tor Metrics](https://metrics.torproject.org/collector.html), which includes the exit lists. The [export page](https://check.torproject.org/api/bulk) invites service providers to download it.
- **Credit:** none required. ALASTOR shows "Data: The Tor Project".
- **Limits:** none published; the list changes at most about every 40 minutes. ALASTOR uses every 6 hours.
- **File:** `https://check.torproject.org/torbulkexitlist`
- **Use:** off by default, with its own switch. Many Tor users are ordinary people, so ALASTOR must not call them attackers. Offer "ask for a check" or "limit sign-in" before "block".

### abuse.ch Feodo Tracker and SSLBL

- **Terms:** both "free to use without limitations according to Creative Commons principles (CC0) for both commercial and non-commercial purposes" ([terms, 3.4](https://abuse.ch/terms-of-use/)).
- **Why not used:** Feodo Tracker held **5** addresses when read. They are malware control servers, which do not visit websites. The SSLBL IP list says "This list has been deprecated on 2025-01-03".

### AbuseIPDB: owner's key

- **Terms:** "You may not use Free plans for commercial purposes" ([terms](https://www.abuseipdb.com/legal)). A business must have a paid plan. One account per person.
- **Redistribution:** forbidden: no copying, resale or exploitation of the API data without permission.
- **Limits, free plan:** 1,000 checks a day, 5 list downloads a day of up to 10,000 addresses. Basic is $25 a month, or $228 a year ([pricing](https://www.abuseipdb.com/pricing)).
- **Credit:** no required text found. ALASTOR shows "Data: AbuseIPDB" with a link.
- **Privacy:** a check sends the visitor's IP address to a US company. Use the downloaded list instead of single checks. **Reporting** addresses is a separate switch, off by default.

### Unclear

- **blocklist.de:** the [export page](https://www.blocklist.de/en/export.html) says only that the files are "to be used at your own risk". The [terms](https://www.blocklist.de/en/terms.html) (in German) say the service is free for people who send reports, "except download of the lists at too large a volume". Many sites downloading daily could be exactly that. Ask first.
- **DShield:** the [API page](https://isc.sans.edu/api/) says "It is ok to use this data for commercial purposes, for example to protect your own company's network", then gives a **non-commercial** licence (CC BY-NC-SA 4.0). It also asks for contact details in every request. The list had only 20 networks, some belonging to a large cloud host.

### Do not use

- **Emerging Threats block list:** the [file](https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt) carries a BSD licence but says it is built from Spamhaus, DShield and abuse.ch, whose own terms differ. Spamhaus is available directly.
- **GreenSnow:** "All rights reserved. Reproduction or republication strictly prohibited." ([greensnow.co](https://greensnow.co/))
- **FireHOL:** a collection of other people's lists. Its [README](https://github.com/firehol/blocklist-ipsets) warns that some "may have special licences attached" and gives none for the collection. `firehol_level1` includes DShield (non-commercial) and unassigned and private ranges such as `0.0.0.0/8`, which can block a local network. Of its sub-lists, use only those approved above, from the original source. The others were not reviewed and are not approved.

---

## Site reputation

Only the site's own address is checked. No visitor data is sent.

### Cloudflare 1.1.1.1 for Families: use

- **What it does:** a DNS lookup that returns `0.0.0.0` for a domain classed as malicious ([documentation](https://developers.cloudflare.com/1.1.1.1/setup/)). Tested on 2026-12-28 with Cloudflare's own test domain.
- **Terms:** [Cloudflare website and online services terms](https://www.cloudflare.com/website-terms/), which name this service. No ban on commercial use was found. Clients must not overload it or go around limits.
- **Address:** `https://security.cloudflare-dns.com/dns-query?name=<domain>&type=A` with `Accept: application/dns-json`.
- **Limits:** none published. ALASTOR uses once a day.
- **Credit:** none required. ALASTOR names the source.

### Quad9: use where possible

- **Terms:** "Quad9 is completely free for everyone!" Large organisations are asked to get in touch first ([FAQ](https://quad9.net/support/faq/)). No separate terms page was found.
- **What it does:** a blocked domain answers "does not exist" (NXDOMAIN). ALASTOR must compare with an unfiltered lookup before it says "blocked".
- **Technical limit:** Quad9 dropped HTTP/1.1 on [2025-12-15](https://quad9.net/news/blog/doh-http-1-1-retirement/). A test over HTTP/1.1 returned error 505. The site needs PHP cURL with HTTP/2; otherwise show "not checked", never "clean".
- **Limits:** none published. ALASTOR uses once a day.

### Google Web Risk: owner's key, for business sites

- **Terms:** [Google Cloud service terms, section 48](https://cloud.google.com/terms/service-terms). Results "must not be redistributed" ([overview](https://docs.cloud.google.com/web-risk/docs/overview)).
- **Cost:** 100,000 lookups a month free, then $0.50 per 1,000 ([pricing](https://cloud.google.com/web-risk/pricing)). One check a day is about 30 a month per address.
- **Credit and warning, required:** link "Advisory provided by Google" to the [advisory page](https://docs.cloud.google.com/web-risk/docs/advisory), and show: "Google works to provide the most accurate and up-to-date information about unsafe web resources, but cannot guarantee that its information is comprehensive and error-free: some risky sites may not be identified, and some safe sites may be identified in error."
- **Freshness:** a warning may be shown only until the expiry time in the answer, or 30 minutes if there is none. After that, say "Google listed this site at 14:05; check again", not "this site is listed".

### Google Safe Browsing: owner's key, private sites only

- **Terms:** "for non-commercial use only (meaning 'not for sale or revenue generating purposes')" ([usage limits](https://developers.google.com/safe-browsing/v4/usage-limits), [terms](https://developers.google.com/safe-browsing/terms)). A shop, a company site or a site with adverts must use Web Risk.
- **Credit, warning and 30-minute rule:** as for Web Risk. Use words such as "suspected" and "possible". Google's credit must not appear on warnings that come from elsewhere.
- **Limits:** a default quota per Google project. No cost.
- **Without a key:** ALASTOR can show a plain link to Google's [Safe Browsing site status page](https://transparencyreport.google.com/safe-browsing/search) and to Search Console. It must not read those pages automatically.

### VirusTotal: owner's key, private sites only

- **Terms:** "The Public API must not be used in commercial products or services" and "must not be used in business workflows that do not contribute new files" ([public and premium API](https://docs.virustotal.com/reference/public-vs-premium-api)). A business needs a premium contract.
- **Limits:** 500 requests a day, 4 a minute.
- **Privacy:** send only a file's SHA-256 hash. Never upload a file: it could hold passwords or customer data.
- **Credit:** no required text found. ALASTOR shows "Source: VirusTotal" with a link.

### URLhaus, ThreatFox, MalwareBazaar: owner's key, private sites only

- **Terms:** signed-in users "may access the Platforms for not-for-profit purposes"; business use "may require a paid subscription" ([terms](https://abuse.ch/terms-of-use/)).
- **Key:** a free Auth-Key, required for every request.
- **Limits:** use must stay at volumes "reasonably expected for non-commercial or non-profit purposes"; files at most every 5 minutes.
- **Credit:** no required text found. ALASTOR shows "Source: URLhaus, abuse.ch".

### Do not use

- **Spamhaus domain list (DBL):** the free DNS service is for non-commercial use, and "queries originating from large shared hosting environments are not accepted" ([policy](https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/)). Most WordPress sites are on shared hosting.
- **SURBL:** "Any product or service which makes use of our intelligence must have a valid SDS usage agreement" ([policy](https://surbl.org/usage-policy)). That is a paid contract.
- **Sucuri SiteCheck:** its [terms](https://sucuri.net/terms/) prohibit automated access and its [Scanning API](https://docs.sucuri.net/scanning-api/) is paid. Both pages could not be opened from here and were read only as search extracts. A plain link that the owner clicks is fine.

---

## Vulnerabilities

### WPVulnerability: use, main source

- **Terms:** CC0 1.0. "You can copy, modify, distribute and use the data, including for commercial purposes, without asking permission and without conditions." ([licence](https://www.wpvulnerability.com/license/))
- **Credit:** voluntary. ALASTOR shows their suggested text, linked: "Vulnerability data from WPVulnerability".
- **Limits:** no hard limit. About 50 calls a day per site is normal; above 5,000 a day they ask for sponsorship ([FAQ](https://www.wpvulnerability.com/faq/)). ALASTOR asks once a day per installed plugin and theme, and stores the answer.
- **Caution:** each record also quotes short descriptions from Patchstack, Wordfence and WPScan. The project relies on the right to quote, and says each source "keeps its own terms and licenses". ALASTOR uses only the **affected versions, CVE number, severity and links**, and writes its own sentence. It must not store or show the quoted descriptions.
- **Privacy:** the service sees the plugin and theme names and the server's IP address. It says it does "not store any kind of statistics".
- **Name:** a text link is fine; the logo needs permission.

### OSV: use, second source

- **Terms:** open data. Records converted from the CVE list and NVD are Creative Commons Attribution 4.0 ([data page](https://google.github.io/osv.dev/data/)).
- **Credit:** "Vulnerability data from OSV.dev (CC BY 4.0)", plus the CVE notice below.
- **Limits:** none on the API ([API page](https://google.github.io/osv.dev/api/)). No key.
- **WordPress coverage:** not described in the documentation, but present. The WordPress file held 32,777 records, dated 2022 to 2026. Older holes are missing. OSV had 4 records for Contact Form 7; WPVulnerability had 11.
- **Do not send the version number.** Tested on 2026-12-28: asking about Contact Form 7 version 5.8.3 returned nothing, although OSV's own record says 5.8.3 is affected. **Ask by name only and compare versions inside ALASTOR**, or real holes will be missed.
- **Wrong matches exist:** one Contact Form 7 record (CVE-2025-14842) has a version range that does not fit that plugin. Show OSV-only results with lower confidence.
- **Names:** use `WordPress:Plugin`, `WordPress:Theme` and `WordPress:Core`. PHP libraries inside a plugin can be checked with `Packagist`.
- **Privacy choice:** the whole WordPress file (31 MB) can be downloaded, so nobody learns which plugins are installed.

### CISA Known Exploited Vulnerabilities: use

- **Terms:** CC0 1.0: "You may use this data in any legal manner" ([licence](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt)). The CISA logo and DHS seal must not be used, and no endorsement implied.
- **Credit:** none required. ALASTOR shows "Source: CISA Known Exploited Vulnerabilities catalog".
- **Limits:** none published. The file is about 2 MB. ALASTOR uses once a day.
- **Use:** marks a known hole as "used in real attacks". It covers all software, 1,867 entries when read, so few are WordPress plugins.

### NVD: use

- **Terms:** public US government service ([terms](https://nvd.nist.gov/developers/terms-of-use), read as a search extract because the page needs a browser).
- **Notice, requested:** "This product uses the NVD API but is not endorsed or certified by the NVD."
- **Limits:** 5 requests in 30 seconds without a key, 50 with a free key ([start page](https://nvd.nist.gov/developers/start-here), search extract). A key is personal and must not be shared.
- **Rule:** changed content must not be credited to NVD.
- **Use:** only to add detail to a CVE number already found. Too slow to check every plugin.

### CVE text

The CVE Program allows copying and distribution "provided that you reproduce MITRE's copyright designation and this license in any such copy" ([terms](https://www.cve.org/Legal/TermsOfUse)). Wherever ALASTOR shows CVE text, from any source, it shows "CVE © The MITRE Corporation" with that link, and the licence text goes in the third-party notices file.

### Wordfence Intelligence: owner's key

- **Terms:** free "for personal and commercial use", with a broad licence to copy and distribute ([terms](https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/), [version 3 guide](https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/)). **These pages returned nothing to a normal request and were read only as search extracts. Read them in a browser before building this.**
- **Key:** required since versions 1 and 2 closed on 2026-03-09. It must not be shared or passed on, so ALASTOR cannot include one.
- **Credit, required:** a link to each vulnerability record, plus Defiant's copyright line and licence, plus MITRE's for CVE entries. All are in each record; show them as received.
- **Limits:** they exist, but no number is published. Too many requests give error 429. ALASTOR uses once a day.

### Do not use

- **WPScan:** 25 calls a day, non-commercial only. Companies that build the data into their own services "must use an Enterprise account" ([API](https://wpscan.com/api/), [pricing](https://wpscan.com/pricing/)). The [terms](https://wpscan.com/terms/) also restrict storing the data, which a plugin that keeps findings has to do.
- **Patchstack:** the API is "Custom pricing, activated on request" ([API](https://docs.patchstack.com/api-solutions/)), and vulnerability data may not be given to third parties ([terms](https://patchstack.com/terms-and-conditions/)). Linking to a public advisory is fine.

---

## Other services

### WordPress.org: use, off until the owner allows it

- **What for:** official file checksums, plugin and theme details, and update information ([API list](https://codex.wordpress.org/WordPress.org_API)).
- **Terms:** no separate terms or limits for the API were found. It is the public service every WordPress site already uses.
- **Sends:** plugin and theme names and versions, WordPress version and language, and the server's IP address ([privacy policy](https://wordpress.org/about/privacy/)). Set ALASTOR's user agent so that it does not include the site address, which WordPress adds by default.
- **Limits:** store checksums per version; they do not change.

### Pwned Passwords: use

- **Terms:** "may be used for any lawful purpose, including within commercial products and for the benefit of third parties" ([terms](https://haveibeenpwned.com/TermsOfUse)). There are "no licencing or attribution requirements" ([API](https://haveibeenpwned.com/API/v3)).
- **Credit:** welcome, not required. ALASTOR shows "Password check by Have I Been Pwned".
- **Sends:** the first 5 characters of the password's SHA-1 hash. Never the password or the full hash. Send `Add-Padding: true`.
- **Limits:** none published for this API. If it answers 429, wait as told. If it cannot be reached, let the sign-in continue and record it.
- **Not included:** searching by email address. It needs a paid key.

### Jetpack address ranges: use, only where Jetpack is connected

- **Address:** `https://jetpack.com/ips-v4.json`, eight IPv4 ranges when read on 2026-12-29. No list of IPv6 addresses was found.
- **Terms:** none are stated for the list. Its [support page](https://jetpack.com/support/how-to-add-jetpack-ips-allowlist/) publishes it so that owners can allow these addresses in their firewall, names the machine-readable form, and says that it is kept current. ALASTOR uses it for exactly that, on sites that use Jetpack.
- **Redistribution:** not granted. ALASTOR ships no copy; each site downloads its own.
- **When:** about once a week, only while Jetpack is connected and the firewall or a tripwire bans addresses by itself. Without a list, ALASTOR makes no automatic ban on such a site.
- **What it does:** keeps automatic bans away from these addresses. It gives no request any trust. Only a signature that Jetpack's own code accepts does that.

### Cloudflare API: owner's token

- **Terms:** the owner's own agreement with Cloudflare ([terms](https://www.cloudflare.com/terms/)). Giving a token to software is "at your sole risk", so ALASTOR must explain what the token can do.
- **Token:** ask for an API **token** limited to one site and the fewest permissions ([guide](https://developers.cloudflare.com/fundamentals/api/get-started/create-token/)). Never accept the Global API Key.
- **Limits:** 1,200 requests in 5 minutes per user, shared with everything else the owner uses ([limits](https://developers.cloudflare.com/fundamentals/api/reference/limits/)).
- **Cost:** none for the API. Some Cloudflare features need a paid plan.
- **Name:** say "works with Cloudflare", never "by" or "partner of".
- **IP ranges:** `https://www.cloudflare.com/ips-v4` and `ips-v6` are public and need no key. ALASTOR needs them to trust the visitor address from Cloudflare.

### Cloudflare Turnstile: owner's key

- **Free plan:** 20 widgets, 10 addresses each, unlimited checks. Suitable for "small to medium businesses" ([plans](https://developers.cloudflare.com/turnstile/plans/)).
- **Credit:** Cloudflare's branding stays on the widget in the free plan.
- **Privacy:** the visitor's browser contacts Cloudflare, which receives the IP address, TLS fingerprint, browser name and site. The site owner is the data controller ([privacy addendum](https://www.cloudflare.com/turnstile-privacy-policy/)). Load the script only on pages with a protected form.

### hCaptcha: owner's key

- **Free plan:** Basic is free "for websites and applications" ([pricing](https://www.hcaptcha.com/pricing)). No ban on business sites was found. Pro costs $99 to $139 a month.
- **Notice, recommended:** "This site is protected by hCaptcha and its Privacy Policy and Terms of Service apply", with links ([FAQ](https://docs.hcaptcha.com/faq)). The owner should also name it in the site's privacy policy; ALASTOR can suggest that text.
- **Privacy:** the visitor's browser contacts hCaptcha, which acts as data processor.

Both are options. A check that contacts nobody must be the default.

---

## Addresses for the Privacy screen

Each module declares its address with `Http::allow()`. This table was compared with the code of version 1.0.0 on 2026-12-28. It covers the data sources and services on this page. Message services, a webhook, backup storage and the optional address for rule packs (`github.com` with `release-assets.githubusercontent.com`, if it is ever set to GitHub) are in [PRIVACY.md](../../PRIVACY.md).

| Address | Sent | How often | Starts when |
|---|---|---|---|
| `api.wordpress.org`, `downloads.wordpress.org`, `core.svn.wordpress.org`, `plugins.svn.wordpress.org`, `themes.svn.wordpress.org` | Names and versions of WordPress, plugins and themes, the language, and the name of a single file. In the full check-up WordPress itself also asks for updates and sends the address of the site | Daily, weekly in the full check-up, and on request | Only after the owner allows it in the setup or under Settings > General |
| `www.wpvulnerability.net` | Plugin and theme names, and the WordPress version | Daily | Vulnerability checks on |
| `api.osv.dev` | Plugin and theme names | Daily | Vulnerability checks on |
| `www.cisa.gov` | Nothing | Daily | Vulnerability checks on |
| `download.db-ip.com` | Nothing | Monthly | Country features on |
| `iptoasn.com` | Nothing | Every two weeks | Network data on |
| `www.spamhaus.org` | Nothing | Daily | That list on |
| `cinsscore.com` | Nothing | Daily | That list on |
| `check.torproject.org` | Nothing | Every 6 hours | Tor option on |
| `security.cloudflare-dns.com` | The site's own domain name | Daily | Reputation check on |
| `api.pwnedpasswords.com` | First 5 characters of a password hash | When a password is set or used | Password check on |
| `api.cloudflare.com` | The owner's token and chosen changes | On request, and every 15 minutes if a blocked address has to be added or removed | Token added |
| `challenges.cloudflare.com` | Visitor's IP address and browser details | On the login page | Turnstile keys added |
| `js.hcaptcha.com`, `api.hcaptcha.com` | Visitor's IP address and browser details | On the login page | hCaptcha keys added |
| `webrisk.googleapis.com`, `safebrowsing.googleapis.com` | The site's own address | Daily | Key added |
| `api.abuseipdb.com` | The owner's key. No visitor address: version 1.0.0 only downloads the list and has no reporting | Daily | Key added |

"Nothing" still means the service sees the server's IP address, as with any web request.

The plugin does not contact any other source that is allowed above: NVD, Quad9, IPdeny, IP2Location, MaxMind, VirusTotal, abuse.ch, Wordfence Intelligence and the Cloudflare address list are not used in version 1.0.0.

## Attacker lists and privacy law

An IP address can be personal data. These lists are stored on the owner's own server and used to protect it. The owner decides, and remains responsible for the site's privacy policy. ALASTOR should offer text for it, show how long blocked addresses are kept, and delete them on time.

## Open questions

1. **RIPE NCC and ARIN:** may free software used on business sites use the delegated statistics files? Only needed if DB-IP is ever dropped.
2. **blocklist.de:** is a daily download by many independent sites acceptable?
3. **Spamhaus:** is naming "Spamhaus DROP" in the readme's list of outside services acceptable, given the ban on promotional use of the name?
4. **DShield:** which applies to business sites, the "ok for commercial purposes" sentence or the non-commercial licence?
5. **Wordfence Intelligence:** the full current terms, the request limit, and the exact credit must be read in a browser.
6. **Sucuri and NVD:** current terms must be read in a browser to confirm the extracts.
7. **OSV:** its WordPress data is not in its documentation, so it could change without notice.
8. **"Business site":** Google and VirusTotal do not define every case, such as a personal blog with adverts. ALASTOR should advise the business option when in doubt.
9. **Jetpack address ranges:** no licence is stated. Ask Automattic whether a weekly download by a firewall plugin is fine.
10. **Before release:** a qualified lawyer should review this list for the countries where ALASTOR is offered.

## How to keep this current

Before each release, open every link for an approved source, compare the quoted sentence, and update the date at the top. If the permission is gone, remove the source from ALASTOR in that release.
