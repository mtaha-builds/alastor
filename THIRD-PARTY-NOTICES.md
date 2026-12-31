# Work of others in ALASTOR

ALASTOR is Copyright (C) 2026 Muhammad Taha and released under GPL-2.0-or-later. The parts below were made by other people. They belong to them and stay under their own licences. Thank you to all of them.

Checked on 28 December 2026, for version 1.0.0. The same text is in the source repository and in the plugin.

## In the plugin

### Instrument Sans

The typeface of the screens. Two files, `instrument-sans-*.woff2`, unchanged from the package `@fontsource-variable/instrument-sans` 6.0.0.

- Copyright 2022 The Instrument Sans Project Authors (https://github.com/Instrument/instrument-sans)
- Licence: SIL Open Font License, Version 1.1. Full text: `assets/fonts/OFL-instrument-sans.txt` in the plugin folder

### JetBrains Mono

The typeface for file paths and code. Two files, `jetbrains-mono-*.woff2`, unchanged from the package `@fontsource-variable/jetbrains-mono` 6.0.1.

- Copyright 2020 The JetBrains Mono Project Authors (https://github.com/JetBrains/JetBrainsMono)
- Licence: SIL Open Font License, Version 1.1. Full text: `assets/fonts/OFL-jetbrains-mono.txt` in the plugin folder

The Open Font License allows both typefaces to be part of a program. They stay under that licence and are not under the GPL. Nobody may sell them by themselves.

### webpack

The build tool webpack writes a small piece of its own start-up code into `admin/build/index.js`. Licence: MIT.

```text
Copyright JS Foundation and other contributors

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
'Software'), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED 'AS IS', WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

### Known security holes from OSV.dev

The file `includes/Vulnerability/rules/known.json` contains vulnerability data from [OSV.dev](https://osv.dev).

- Credit: Vulnerability data from OSV.dev, converted CVE data
- Licence: [Creative Commons Attribution 4.0 International (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/). The data comes without any warranty. OSV.dev does not endorse ALASTOR
- Changed by ALASTOR: only entries for WordPress and for widely used plugins and themes were taken. Each was shortened to the CVE number, the affected versions, the score and the dates, compared with WordPress.org, and converted to another form. Unclear entries were left out
- The dates of use in real attacks come from the CISA Known Exploited Vulnerabilities catalog (CC0 1.0). The versions and scores were compared with the NVD. This product uses the NVD API but is not endorsed or certified by the NVD

## Used, but not in the plugin

- **WordPress, React and the `@wordpress` packages.** ALASTOR uses the copies that come with your WordPress.
- **Tools that build and test ALASTOR.** They run on a developer's computer. Their names and licences are in the licence inventory of the source repository, `docs/security/licence-inventory.md`.

## Data from others

**Apart from the list of known holes above, none of this data is part of the plugin.** If the owner of a site switches one on, that site downloads its own copy from the source. The terms were read on 28 December 2026.

| Source | Terms | Credit |
|---|---|---|
| DB-IP IP to Country Lite | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) | [IP Geolocation by DB-IP](https://db-ip.com). ALASTOR converts the list to a form it can search faster |
| IPtoASN | [PDDL 1.0](https://opendatacommons.org/licenses/pddl/1-0/), public domain | Data: [IPtoASN](https://iptoasn.com/). ALASTOR converts the list to a form it can search faster |
| Spamhaus DROP | [Free to use, not to pass on](https://www.spamhaus.org/blocklists/drop-fair-use-policy/) | Data: Spamhaus DROP, © 2026 The Spamhaus Project SLU. The date of the list is shown in ALASTOR |
| CINS Army list | [Free to use](https://cinsscore.com/) | Data: CINS Army list, Sentinel IPS |
| Tor exit list | [CC0](https://metrics.torproject.org/collector.html) | Data: The Tor Project |
| AbuseIPDB, with the owner's key | [AbuseIPDB terms](https://www.abuseipdb.com/legal). The free plan is for non-commercial use only | Data: [AbuseIPDB](https://www.abuseipdb.com) |
| WPVulnerability | [CC0](https://www.wpvulnerability.com/license/) | Vulnerability data from [WPVulnerability](https://www.wpvulnerability.com). ALASTOR uses only versions, CVE numbers, severity and links |
| OSV | [CC BY 4.0](https://google.github.io/osv.dev/data/) for the converted CVE data | Vulnerability data from [OSV.dev](https://osv.dev). ALASTOR keeps only the parts it needs. A part of it comes with the plugin in `includes/Vulnerability/rules/known.json`: shortened, compared with WordPress.org and converted by ALASTOR |
| CISA Known Exploited Vulnerabilities | [CC0](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt) | Source: CISA Known Exploited Vulnerabilities catalog. CISA does not endorse ALASTOR |
| Pwned Passwords | [Have I Been Pwned terms](https://haveibeenpwned.com/TermsOfUse) | Password check by [Have I Been Pwned](https://haveibeenpwned.com) |
| Google Web Risk and Safe Browsing, with the owner's key | [Web Risk](https://cloud.google.com/terms/service-terms), [Safe Browsing](https://developers.google.com/safe-browsing/terms). Safe Browsing is for non-commercial use only | Advisory provided by Google |
| Cloudflare 1.1.1.1 for Families | [Cloudflare terms](https://www.cloudflare.com/website-terms/) | Source: Cloudflare |

### CVE

CVE numbers come from the CVE Program. ALASTOR does not copy the descriptions of the sources and writes its own sentences. CVE © [The MITRE Corporation](https://www.cve.org/Legal/TermsOfUse).

> **CVE Usage:** MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE™). Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy.
>
> **Disclaimers:** ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN PROVIDED BY MITRE ARE PROVIDED ON AN "AS IS" BASIS AND THE CONTRIBUTOR, THE ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE MITRE CORPORATION, ITS BOARD OF TRUSTEES, OFFICERS, AGENTS, AND EMPLOYEES, DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT THE USE OF THE INFORMATION THEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.
