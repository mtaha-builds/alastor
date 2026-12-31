# Benchmark of the malware scanner and the firewall

Measured on 2026-12-28. "Before" is rule set `66d1763a029e`, "now" is rule set `87beba67d9c0`, after the corrections of that evening. Repeat it after every change of the rules: a table from old rules says nothing about new ones.

## In short

| Question | Before | Now |
|---|---|---|
| False alarms in unchanged code: WordPress 7.2 and 25 popular plugins, 30,176 files | 2 files (one critical, one high) | **0** |
| Harmless samples in PHP, as first written | 27 of 34 | 34 of 34 |
| The same samples in disguise, all forms together | 169 of 245 | **240 of 245** |
| Disguise: dangerous names kept in a list | 2 of 12 | 10 of 12 |
| Disguise: comments between the parts of the code | 10 of 33 | 33 of 33 |
| Other samples: scripts, database text, file places, server files | 27 of 35 | 30 of 35 |
| Ordinary requests the firewall would block | 1 of 21 | 0 of 21 |
| Hostile looking requests it would block | 31 of 32 | 32 of 32 |
| Time to check 1,000 files, on a busy computer | about 7 s | about a tenth more (see 3) |
| Added time of the firewall for an ordinary request (rough) | about 41 ms without PHP's code cache | not measured again |

**The rise from "before" to "now" is not a measure of quality.** The corrections were made for exactly these samples, by people who could see them. A test that the rules were fitted to can only show that nothing broke. New samples from somebody else are needed to learn anything more.

**Later change, not in the tables.** On 2026-12-29 the scanner learned to follow values from a request into mail, login and outgoing requests, also one step into a function of the same file. A run of the PHP samples alone then reported 242 of 245, and 33 of 34 for the value passed through two variables. The makers of the rules knew these samples. The other measurements on this page have not been repeated with these rules.

New limits of these rules: a mail counts only when the recipient and the words both come from the visitor. A permission check or a one-time form key (nonce) clears a place that sends mail or data. A function whose name says that it checks a login clears a login. Malware that copies such a check is missed.

**Second later change, not in the tables.** On 2026-12-30 rules were added for a typed login password that leaves the site or is written to a file, for card details written to a file, for two hidden links with a typical spam word, for hidden links in PHP files, and for encoded program code in a setting. Unknown scripts in settings and widgets are compared with the check before and shown as information. These rules were run against ordinary packages from WordPress.org and gave no new alarm there. Their makers had seen the samples that were missed before.

Limits of these rules: values are followed inside one file only. A password or card number that goes through an object, another file or an encoded address can be missed. A service for signing in that sends the password to its own server is reported too, because the code looks the same.

**This does not prove that ALASTOR finds real malware.** The samples were written for this test by the makers of ALASTOR, after reading the rules. Real malware changes every day and is written to avoid scanners. Nobody has yet compared ALASTOR with other scanners on the same real files. Until that is done, no percentage from this page may be used in advertising.

## Method

The tools are in `tools/benchmark/`. They load the rules through the same PHP classes as a scan and write nothing to the site's findings.

```
set ALASTOR_TEST_WP=C:/path/to/site          a test site with ALASTOR, never a real site
set ALASTOR_BENCH_DIR=<an empty folder outside the repository>
php false-alarms.php 50        repeat until it says "Finished", then: php false-alarms.php report
php detection.php
php firewall.php
php firewall.php http http://localhost/alastor-dev
```

Computer: Windows 10, XAMPP, PHP 8.2.12, memory limit 256 MB, PHP's code cache (OPcache) off. Other programs were building and testing at the same time, so all times are higher and less steady than on a quiet server.

### 1. False alarms

Each package was downloaded from wordpress.org, unpacked, checked and deleted before the next one. Nothing in it was run. Every file is checked under the path it would have in a site. Before each run a control file must be reported; otherwise the run stops.

| Package | Version | Files | Seconds | Findings |
|---|---|---|---|---|
| WordPress with its default themes | 7.2 | 4,124 | 39.8 | 0 |
| Classic Editor | 1.7.0 | 6 | 0.2 | 0 |
| Contact Form 7 | 6.2.7 | 185 | 0.8 | 0 |
| Akismet | 5.7.2 | 47 | 2.4 | 0 |
| Yoast SEO | 29.1 | 2,014 | 7.5 | 0 |
| WooCommerce | 11.4.1 | 5,701 | 40.0 | 0 |
| Elementor | 4.4.4 | 3,716 | 23.9 | 0 |
| File Manager | 8.0.7 | 916 | 3.2 | 0 |
| Code Snippets | 4.2.0 | 652 | 3.4 | 0 |
| Sucuri Security | 2.8.2 | 232 | 1.0 | 0 |
| Query Monitor | 4.2.0 | 161 | 0.8 | 0 |
| WPCode | 2.4.3 | 202 | 2.0 | 0 |
| Wordfence | 9.2.1 | 638 | 8.0 | 0 |
| Duplicator | 5.3.1 | 1,990 | 9.4 | 0 |
| UpdraftPlus | 1.26.17 | 1,604 | 18.7 | 0 (before: 1 critical) |
| Better Search Replace | 1.4.11 | 53 | 0.4 | 0 |
| Limit Login Attempts Reloaded | 3.4.14 | 522 | 2.5 | 0 |
| Redirection | 5.10.1 | 197 | 0.7 | 0 |
| WP Mail SMTP | 4.11.0 | 1,094 | 5.1 | 0 |
| Really Simple Security | 9.8.5 | 741 | 2.6 | 0 |
| Advanced Editor Tools | 5.10.1 | 62 | 0.2 | 0 |
| WP Super Cache | 3.1.7 | 93 | 0.8 | 0 |
| Autoptimize | 3.1.18 | 81 | 0.5 | 0 (before: 1 high) |
| Advanced Custom Fields | 6.8.13.1 | 645 | 5.1 | 0 |
| W3 Total Cache | 2.11.1 | 4,179 | 24.6 | 0 |
| LiteSpeed Cache | 7.9.6 | 321 | 1.6 | 0 |

All 26 packages were checked again with the present rules, in the same versions and with the same number of files. The column "Seconds" is from the run before the change, because the new run did six packages at the same time. For the new run the packages were unpacked once, checked with the same function as in `false-alarms.php`, and then deleted.

The two earlier false alarms and what was changed:

- `updraftplus/central/host.php` line 116, rule AL-PHP-105. The request names a method of one fixed object. The rule now leaves out calls in which the object or class is fixed, because a visitor cannot reach any PHP function that way.
- `autoptimize/classes/autoptimizeCriticalCSSSettingsAjax.php` line 95, rule AL-PHP-107. The rule now leaves out a write when the same function checked both a nonce and a permission before it and the path starts with fixed text. If one of the three is absent, it is still reported. Malware that copies all three is missed by this rule.

Not checked by the rules: 3 files of WordPress itself are larger than 5 MB, the standard limit (`block-editor.js`, `editor.js` and `script-modules/vips/worker.min.js` in `wp-includes/js/dist/`). A scan now counts such a file as checked when its checksum is the one published by wordpress.org. If wordpress.org cannot be reached or the checksum differs, the file is still listed as not checked. This benchmark leaves these files out.

Limits: these plugins are well made and well known. Small, old or paid plugins, whose code is often stranger, were not tested. The database was not part of this test.

### 2. Detection of harmless samples

The samples exist only in memory and are never run. Every PHP sample starts with `return;`, encoded blocks hold the text "inert sample", and addresses end in `.invalid`. "Reported" means at least one finding of medium severity or higher.

| Form of the PHP samples | Before | Now |
|---|---|---|
| As first written | 27 of 34 | 34 of 34 |
| Extra spaces and new lines | 27 of 33 | 33 of 33 |
| Comments in between | 10 of 33 | 33 of 33 |
| Mixed capital and small letters | 24 of 31 | 31 of 31 |
| Value passed through two variables | 26 of 34 | **31 of 34** |
| Pushed far to the right by 2,000 spaces | 27 of 34 | 34 of 34 |
| Inside a class in a longer file | 26 of 34 | 34 of 34 |
| Dangerous names kept in a list | 2 of 12 | **10 of 12** |

A form is left out where it does not change a sample or would not be valid PHP, so the totals differ.

**Still missed:**

| Sample | Reason |
|---|---|
| Sign-in without a password, spam mailer and copy of the checkout, when the request is first put in another variable | These rules compare text and do not follow values |
| Other text for search engines, and code that adds itself to other files, when function names are kept in a list | The same |
| A plain script from an unknown address (script file, database, and as a script tag) | Not reported on purpose: honest services look the same |
| A new file with a name like a WordPress file | Task of the file comparison with wordpress.org, which this test does not cover |
| A new PHP file in the main folder | Reported only as "low", counted as missed |

What was changed: `assert` and `create_function` are followed like `eval` (AL-PHP-101); comments in odd places are ignored by the quick pre-check and by the text rules, with the right line numbers; saved downloads pass the pre-check (AL-PHP-113); names in a list are put back before the check; the size limit of AL-PHP-208 rose from 20 KB to 400 KB. New rules: code kept in the database (AL-PHP-114), a picture loaded as PHP (AL-PHP-115), the complete checkout form sent away (AL-PHP-209), a plugin that hides itself (AL-PHP-210), scripts with a shuffled word list (AL-JS-307) and links hidden by a style sheet (AL-HTML-314).

Six of these rules are new and have met only the packages above. Plugins for code snippets, plugins that agencies hide from customers, and scripts that a company has scrambled itself can be reported although they are honest. The texts of the findings say so.

### 3. Speed and memory of the scanner

The table is from before the change:

| | Per 1,000 files | Total |
|---|---|---|
| All kinds of files | 6.8 s | 30,176 files, 487 MB, 206 s |
| PHP and server files only (quick scan) | 8.2 s | 19,870 files, 171 MB |

- Old and new rules one after the other on UpdraftPlus, Autoptimize and Wordfence (2,323 files, two runs each): 15.5 s before, 17.2 s now on average, about a tenth more.
- Highest memory use: 68 MB with the present rules (67 MB before), of which about 43 MB is WordPress with ALASTOR before the first file. It depends on the largest file, not on the number of files.
- Slowest file: 4.0 s for the small file `wp-admin/credits.php`. That is most likely the computer waiting (disk, antivirus), not the rules. It shows how rough these times are.
- Not included: listing the files, saving results in the database, and the database scan. Unchanged files are skipped in later scans, so those are faster. That was not measured.

### 4. Firewall

**Verdicts**, for a visitor who is not signed in, with blocking on:

- Ordinary requests: 0 of 21 would be blocked (before: 1). A comment that asks how to add a `<script>` tag to a theme is now noted, not blocked, because WordPress cleans comments itself (AL-FW-XSS-001). A script tag with typical script code in it is still blocked there, and in every other field the tag alone is enough. A comment that mentions `../wp-config.php` is noted too. Questions about SQL, names with apostrophes, long texts and a password full of odd signs pass.
- Hostile looking requests: 32 of 32 would be blocked (before: 31). New is the rule for backup copies such as `/wp-config.php.bak` (AL-FW-LFI-007). These are well-known textbook strings; a careful attacker writes others. ALASTOR starts in monitor mode, where nothing is blocked.

**Time of the rules alone**, measured inside PHP, median of 60 runs for each request, with the present rules: 0.53 ms for ordinary and 0.64 ms for hostile looking ones. The slowest was a JSON body with 180 values, 18 ms. Reading the rule file takes most of the time: with it, the home page costs 2.8 ms, once per request.

**In real requests** to the test site (from before the change, not measured again), medians of 9 ordinary and 9 hostile looking requests, each sent with the firewall on and off:

| | Ordinary | Hostile looking |
|---|---|---|
| Whole check, repeated inside the request | 11 ms | 47 ms (with the log entry) |
| Difference between firewall on and off | 41 ms | 342 ms |
| More memory | 0.5 MB | 0.5 MB |

These numbers are weak. The site needed 0.35 s to reach the same point without the firewall, single requests varied by more than the effect, and there were only 18 pairs. An earlier run of 9 ordinary pairs even gave a negative difference (-67 ms), and one with 18 ordinary pairs gave 46 ms. Without OPcache PHP also has to translate the firewall's files on every request, which a normal server does not. Measure again on a quiet server with OPcache on before giving anyone a number.

Upload requests were tested only inside PHP. The second start of the firewall from the must-use folder was not measured.

## What has to follow

1. Have somebody else write new samples, without showing them to the makers of the rules, and run everything again.
2. Test paid and little-known plugins for false alarms.
3. Let someone outside the project compare ALASTOR with other scanners on the same real malware, in a closed-off laboratory.
4. Measure speed on an ordinary web host.
