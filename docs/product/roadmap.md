# Roadmap

What comes after version 1.0, and why in this order.

This is a plan, not a promise. It has no dates. A release is finished when its goals are met, not when a day arrives. The order can change when real sites teach us something. What ALASTOR can do **today** is in the [feature matrix](feature-matrix.md), and nothing on this page should be read as a present feature. If a part of this plan is already in the feature matrix, it has been built early. Its release is then about trying it on real sites and having it checked.

ALASTOR stays free in every release, with every feature ([what that means](free-forever.md)).

## Why trust comes first

Version 1.0 has many features and little experience. It has not yet run on many real sites, no outside expert has checked it, and its detection rate has not been measured. More features would not change that. So the first three releases are about proof:

1. It does no harm.
2. It finds what it should.
3. Somebody else has checked.

Only then come easier switching and tools for people with many sites.

Until release 3 is done, please do not use ALASTOR as the only protection of an important site.

## The five releases

### Release 1: proven on real sites

**Goal:** the owner of a normal site can install ALASTOR without fear that it breaks the site, slows it down or locks anybody out.

**What it brings**
- A trial on 5 to 10 real sites of different kinds: a blog, a shop, a membership site, a site on cheap shared hosting. Each owner agrees in writing and has a backup outside ALASTOR.
- Fixes for everything the trial shows.
- Published speed measurements: time and memory added to each page, and the time for a full scan, on named types of server.
- A list of hosts, caches, shops and form plugins that were tried, with known problems.
- Tests with every supported version of PHP and WordPress, and with the next one before it comes out.
- A plan for bad updates: small first group, how to stop, how to go back.

**How we measure success** (goals, not results)
- At least four weeks on each trial site.
- No outage caused by ALASTOR.
- Every lock-out solved by the owner alone within 10 minutes.
- Every scan either finishes or says clearly what it did not read.
- Less than 1 normal request in 10,000 marked as an attack.
- Less than 5 milliseconds added to a page in at least half of all cases, and less than 20 milliseconds in 95 of 100.

**What it needs**
- People: one developer, and one person who talks to the trial owners each week.
- Keys: none.
- Money: a few small hosting accounts for the speed tests.

### Release 2: detection you can measure

**Goal:** ALASTOR finds current malware, and everybody can see how well.

**What it brings**
- A test collection of real malware from cleaned sites, given with permission. It is kept on a separate, isolated computer and never becomes part of the plugin or the public source.
- A second collection of clean, popular plugins and themes, to count false alarms.
- A public results page for each rule version: method, number of samples, found, missed, false alarms. Bad results are shown too.
- **New detection rules every week**, signed, so that a changed file is refused. Each owner decides whether to turn the download on, and can go back to the earlier rules.
- More virtual patches for holes that are really used in attacks.
- A form to report a false alarm or a missed file. Nothing is sent without the owner seeing it first.

**How we measure success** (goals, not results)
- A first published detection rate, whatever it is. After that, better with each release on samples that the rule writers have not seen.
- Fewer than 1 serious false alarm for every 100 clean plugins.
- A rule release in at least 48 of 52 weeks. In a week with nothing new, we say so.
- A faulty rule can be withdrawn on the day it is found.

**What it needs**
- People: **one person for about one day every week, for as long as ALASTOR exists.** This is the most important need in the whole plan. Also somebody with experience in handling malware safely.
- Keys: one signing key, kept offline by the project owner, with a sealed spare.
- Money: a place to publish one small file, and a separate computer.
- A decision: a download shows the site's IP address to whoever runs the server. The privacy page has to say so, and what is kept.

### Release 3: checked by others

**Goal:** nobody has to take our word for it.

**What it brings**
- A review by independent security experts of login, firewall, quarantine, backup and rule updates. The report is published once the problems are fixed.
- A clear way to report a weakness, with a time in which we answer.
- A scan that runs **outside WordPress**, from the command line. Malware inside the site then has less chance to hide from it or to switch it off.
- Releases that anybody can rebuild from the source and compare.
- Login with passkeys, included in the same review.

**How we measure success** (goals, not results)
- No open critical or high problem from the review.
- First answer to a report within 3 working days, and a fix for a critical problem within 7 days.
- The outside scan finds a prepared, harmless test file even when the scanner inside WordPress has been switched off.
- Two people build the same release and get the same files.

**What it needs**
- People: an outside review team, and a developer for the fixes.
- Keys: a signing key for releases, separate from the one for rules.
- Money: the review is the largest cost in this plan. We need real quotes first. Grants for open source security may help.

### Release 4: easy to move to, easy to read

**Goal:** a site owner can switch to ALASTOR in one sitting, in their own language.

**What it brings**
- **Move from another security plugin in one step.** ALASTOR reads the settings it can understand (allowed and blocked addresses, login limits, excluded folders, email recipients), shows what will be taken over and what will not, and changes nothing in the other plugin. Second login steps have to be set up again, and ALASTOR says so.
- A warning when two security plugins do the same job, with the safe order for switching.
- **Safe automatic updates for known holes**, if the owner wants them: copy first, update, open the site, and go back if a page no longer works.
- Translations by people who speak the language, starting with those the trial owners ask for.

**How we measure success** (goals, not results)
- A move takes less than 10 minutes, without a lock-out, on 20 test sites.
- Nothing is taken over without being shown first.
- An update that breaks a page is undone without help in every prepared test case.
- At least three complete languages, each read by a second native speaker.

**What it needs**
- People: one developer, and two volunteers for each language.
- Keys: none.
- Money: none beyond test sites. Translation through the WordPress plugin directory requires that ALASTOR is listed there.

### Release 5: many sites, one view

**Goal:** somebody who looks after 5 to 100 sites sees in one place where to act, without giving the data to a company.

**What it brings**
- An overview that runs on **one of your own sites**. The others report to it. There is no central ALASTOR server.
- What needs attention across all sites: serious findings, known holes, old backups, rules that are out of date.
- Settings templates for groups of sites, with a preview for each site.
- Sites that watch each other and report when one cannot be reached.
- Reports for clients with the agency's own name and logo.

**How we measure success** (goals, not results)
- 50 sites connected, and the overview opens in under 2 seconds.
- A connected site can be removed at once, from either side.
- If the overview site is hacked, the attacker cannot run code on the others. An outside expert checks this before release.
- Three agencies use it for a month and keep it.

**What it needs**
- People: one developer, and three agencies that try it.
- Keys: one pair for each connected site, made by ALASTOR itself.
- Money: a second, smaller outside review.

## Ranking by value

Value is what a typical site owner gains, from 1 to 5. Work is a rough estimate in weeks for one experienced developer. **Both are our judgement, not measurements.** Waiting time, such as four weeks of trial, is not included.

| Rank | Work | Value | Weeks | Value per week | Release |
|---|---|---|---|---|---|
| 1 | Weekly signed rules (then about 1 day every week) | 5 | 2 | 2.5 | 2 |
| 1 | Independent review (our own part and the fixes) | 5 | 2 | 2.5 | 3 |
| 3 | Speed measurements and list of hosts | 4 | 2 | 2.0 | 1 |
| 3 | Safe automatic updates for known holes | 4 | 2 | 2.0 | 4 |
| 3 | Translations (preparation and three languages) | 3 | 1.5 | 2.0 | 4 |
| 6 | Trials on real sites, with fixes | 5 | 3 | 1.7 | 1 |
| 6 | Test collections and published detection rate | 5 | 3 | 1.7 | 2 |
| 8 | Move from another security plugin | 4 | 3 | 1.3 | 4 |
| 8 | Scan from outside WordPress | 4 | 3 | 1.3 | 3 |
| 8 | Reports with the agency's name | 2 | 1.5 | 1.3 | 5 |
| 11 | Passkeys | 3 | 2.5 | 1.2 | 3 |
| 12 | Sites that watch each other | 2 | 2 | 1.0 | 5 |
| 13 | Overview of many sites | 4 | 5 | 0.8 | 5 |

**Why the releases do not follow the ranking exactly**
- Trials come first, because every later release reaches more sites and could do more harm.
- Weekly rules need the test collections. Without them, a new rule could raise false alarms on every site at once.
- The review comes after the first two releases, so that the experts see code that no longer changes every day.
- Watching each other needs the overview of many sites.

## What we will not do

- A paid version, an account that you must have, or adverts.
- A central place that collects data about your sites.
- Claims that a site is completely safe. No tool can say that.
- Protection from large traffic floods, or clean-up by our own staff. A plugin cannot do the first, and the project has no team for the second.

## How you can help

- Offer a real site for the trial, with a backup that you have tested.
- Report false alarms, with the name and version of the plugin concerned.
- Translate, or check a translation.
- Look for weaknesses, and report them as described in [SECURITY.md](../../SECURITY.md).

See [CONTRIBUTING.md](../../CONTRIBUTING.md) to start.
