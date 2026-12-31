# ALASTOR

<picture>
  <source media="(prefers-color-scheme: light)" srcset="assets/readme/alastor-readme-hero-light.svg">
  <img src="assets/readme/alastor-readme-hero.svg" alt="ALASTOR, a security plugin for WordPress. A sharp metal hood with one watching eye. Below it are the name, the line Finds, explains, repairs, and a thin line of amber light." width="100%">
</picture>

**ALASTOR checks your WordPress site for malware and unwanted changes, helps you keep attackers out, and helps you clean up and recover. It is free for everyone.**

[Install](#install) · [What it does](#what-it-does) · [What it cannot do](#what-it-cannot-do) · [Privacy](#privacy) · [Locked out?](docs/product/recovery.md) · [User guide](docs/product/user-guide.md)

> **Please read this first.** This is version 1.0. It has not yet been tried on many real sites. Use it on a test site first, and then on your live site. You still need a backup that is kept somewhere else, regular updates and a good host.

## What it is

ALASTOR is a security plugin for WordPress. You install it like any other plugin. It runs on your own server and keeps its results there.

In Greek myth, Alastor is the one who pursues wrongdoers. The plugin looks for the traces an attack leaves, and for the ways someone could use next:

- **What happened:** which files changed, what was found, which requests were blocked?
- **Where someone could get in:** which doors are open, and how could someone come back?

ALASTOR shows you why it reports something and how sure it is. You decide what happens next.

<picture>
  <source media="(prefers-color-scheme: light)" srcset="assets/readme/alastor-product-overview-light.svg">
  <img src="assets/readme/alastor-product-overview.svg" alt="ALASTOR follows the trail: findings, changes and ways back in. It also guards the site: blocked requests, open doors and vulnerable parts." width="100%">
</picture>

## Free, open source, yours to copy

<picture>
  <source media="(prefers-color-scheme: light)" srcset="assets/readme/alastor-free-open-light.svg">
  <img src="assets/readme/alastor-free-open.svg" alt="ALASTOR is free: no paid version, no account, no tracking. Four linked rings stand for the freedoms of the licence: use, study, change and share." width="100%">
</picture>

- **Free.** There is no paid version. No feature is locked.
- **No account and no licence key.** Install it and use it.
- **No tracking and no ads.**
- **On as many sites as you like.** Your own shop, a client's site, a school, a company.
- **Yours to use, copy, change and share.** You do not need to ask.
- **It stays free.** Once you have a copy, the permission to use, change and share it cannot be withdrawn while you follow the licence. The plan is to keep future versions free too.

There are two things to know:

- If you give ALASTOR to others, changed or not, pass on the same freedom. Keep the copyright and licence notices, use the same licence, say what you changed, and make the source code available. The [licence](LICENSE) has the exact terms.
- If you connect ALASTOR to an outside service, for example storage for your backups, that service may have its own price. That money goes to the service, not to ALASTOR.

## What it does

### Is my site clean?

<picture>
  <source media="(prefers-color-scheme: light)" srcset="assets/readme/alastor-malware-detection-light.svg">
  <img src="assets/readme/alastor-malware-detection.svg" alt="A file is read line by line as text. Four clues stand out: a known pattern, hidden code, a file in the wrong place, and a file that differs from the official copy." width="100%">
</picture>

<!-- feature: checkup -->
**Full check-up.** One button runs the checks one after another. Then you get a list of what to do first, and ALASTOR checks again after each fix. It can also test its own protection with harmless requests. A check that did not run is never shown as fine.
<!-- /feature: checkup -->

<!-- feature: scanner -->
**Malware scanner.** ALASTOR reads the files of your site and looks for signs of malware: known malicious code, code that hides what it does, and program files in places where they do not belong, such as the uploads folder. It reads files as text and never runs them. Each finding shows the file, the reason, the evidence, and how sure ALASTOR is. A scan runs every day, and you can pause and resume it. Files that were not checked are listed. It also checks plugins and themes that WordPress installs or updates, before they are copied into place. At first it only reports. You can let it stop a package that shows a clear sign of malware.
<!-- /feature: scanner -->

<!-- feature: outside-scan -->
**Outside scan.** Checks the files from the command line without starting WordPress, so that malware inside WordPress has less chance to hide. It needs a terminal on the server, and it does not see the database. [How it works](docs/product/outside-scan.md)
<!-- /feature: outside-scan -->

<!-- feature: database -->
**Database check.** Some attacks leave no file behind. ALASTOR looks in posts, comments and settings for injected scripts and other suspicious content.
<!-- /feature: database -->

<!-- feature: vulnerabilities -->
**Known security holes.** ALASTOR compares your versions of WordPress, plugins and themes with published lists of known holes, and tells you which version fixes the problem. A plugin with a hole is a risk. It does not mean that you were hacked, and ALASTOR keeps the two apart. This check is off until you switch it on, because it sends the names of your plugins and themes to outside services. Until then ALASTOR compares only with a short list that it brings along. If you want, WordPress installs an update by itself when it closes such a hole.
<!-- /feature: vulnerabilities -->

<!-- feature: reputation -->
**Warnings about your address.** ALASTOR can check whether your site is on a public warning list, the kind that makes browsers show a red page to your visitors. It is off until you choose a service. The Google services need a key of your own.
<!-- /feature: reputation -->

### What changed?

<picture>
  <source media="(prefers-color-scheme: light)" srcset="assets/readme/alastor-file-integrity-light.svg">
  <img src="assets/readme/alastor-file-integrity.svg" alt="Files compared with their reference: one is the same, one is changed, one is missing, one was added, and one has no reference and is marked not verified." width="100%">
</picture>

<!-- feature: integrity -->
**File integrity.** After you allow it, ALASTOR compares WordPress, and plugins and themes from WordPress.org, with the official files where they exist. For everything else it can save a record of your files today and show you what is new, changed or missing later. You can see the changed lines and put an official file back. A file that cannot be verified is called unverifiable, not clean.
<!-- /feature: integrity -->

<!-- feature: activity -->
**Activity log.** Logins, new users, installed plugins, changed settings and clean-up steps, with the time, the user and the IP address. The log is sealed, so ALASTOR can tell you when somebody changed or removed entries. You choose how long it is kept.
<!-- /feature: activity -->

<!-- feature: log-export -->
**Log copies.** Send a copy of the activity log to another site of yours, your mailbox or your own log server. A comparison shows entries that were changed or deleted on the site later. Off until you add a place. [How it works](docs/product/log-export.md)
<!-- /feature: log-export -->

<!-- feature: notifications -->
**Alerts.** An email when something serious is found, when an administrator account is created, or when somebody switches ALASTOR off. Several alerts are put into one message. You choose what you want to hear about, and you can set quiet hours.
<!-- /feature: notifications -->

<!-- feature: channels -->
**Alerts in your team chat.** ALASTOR can also send alerts to Slack, Microsoft Teams, Discord, Telegram or your own webhook. Each one is off until you set it up.
<!-- /feature: channels -->

### How could someone come back?

<picture>
  <source media="(prefers-color-scheme: light)" srcset="assets/readme/alastor-persistence-light.svg">
  <img src="assets/readme/alastor-persistence.svg" alt="Eight ways back into a site that ALASTOR checks: must-use plugins, drop-in files, scheduled tasks, stored options, administrator accounts, application passwords, code in uploads, and server rules." width="100%">
</picture>

<!-- feature: persistence -->
**Ways back in.** People often clean a hacked site and find it hacked again a week later, because a back door was left open. ALASTOR checks the places where such doors hide: administrator accounts, scheduled tasks, plugins that load by themselves, server rules, settings, and program files in upload folders. If something you removed returns, ALASTOR says so.
<!-- /feature: persistence -->

<!-- feature: hardening -->
**Open doors.** A list of settings that make a site easier to attack, such as file editing in the dashboard or error messages that visitors can see. For each one you read what it helps against, what it could break, and how to undo it.
<!-- /feature: hardening -->

<!-- feature: exposure -->
**Outside view.** ALASTOR looks at your site as a stranger would: files that should not be public, the certificate, the records that protect your email, and pages that only search engines get to see. It can also publish a `security.txt` file.
<!-- /feature: exposure -->

<!-- feature: tripwires -->
**Tripwires.** Decoys that nobody has a reason to touch: user names, a file and a setting. If somebody touches one, ALASTOR tells you. An intruder can also work without touching them. [How they work](docs/product/tripwires.md)
<!-- /feature: tripwires -->

### How do I keep them out?

<!-- feature: firewall -->
**Firewall.** ALASTOR checks requests to WordPress for common attacks and can block them. It starts in monitor mode, where it only writes down what it would block. Look at that list first, then switch blocking on. You can allow or block addresses yourself. It can also start before WordPress on suitable servers. This is off at first and has a trial run that takes itself back. ALASTOR refuses it on many FastCGI and FPM hosts and says why. So far it was tested only on Windows with Apache, not at a real host.
<!-- /feature: firewall -->

<!-- feature: virtual-patches -->
**Virtual patches.** For some known plugin holes, ALASTOR has a rule that blocks the attack until you can update. At the start they only record. You can let them block before the rest of the firewall does. New rules arrive with new ALASTOR versions. They buy time and do not replace the update.
<!-- /feature: virtual-patches -->

<!-- feature: login -->
**Login protection.** ALASTOR slows down and then blocks people and programs that keep guessing passwords. This is on from the start. If you want, it also refuses passwords from known leaks or shows a CAPTCHA. Both use an outside service.
<!-- /feature: login -->

<!-- feature: two-factor -->
**Two-factor login.** A code from an authenticator app on your phone, in addition to your password. You also get recovery codes for the day you lose the phone. If you allow it, people without an app can get a code by email. That is weaker than an app or a passkey, because whoever can open the mailbox can read the code.
<!-- /feature: two-factor -->

<!-- feature: approval -->
**New accounts.** Look at accounts that visitors create before they can log in. Off until you switch it on.
<!-- /feature: approval -->

<!-- feature: live -->
**Live view.** See the requests that reach WordPress right now, with shortened addresses and without contents. Off until you start it, and it ends by itself. It does not see pages from a cache.
<!-- /feature: live -->

<!-- feature: passkeys -->
**Passkeys.** Log in with your fingerprint, your face or a security key. Your fingerprint stays on your device and never reaches the site. Your site needs HTTPS. [How it works](docs/product/passkeys.md)
<!-- /feature: passkeys -->

<!-- feature: devices -->
**Known devices.** See who is logged in and where, end those logins, and get an alert when somebody logs in from a new device.
<!-- /feature: devices -->

<!-- feature: session-guard -->
**Session guard.** Notices when a login cookie is suddenly used from another browser or network, and can ask for the password again. It can also ask before important changes, such as a new administrator. At first it only watches. [How it works](docs/product/session-guard.md)
<!-- /feature: session-guard -->

<!-- feature: networks -->
**Network rules.** See which internet companies your logins come from, and refuse some of them. Off until you switch it on. [How it works](docs/product/session-guard.md#networks)
<!-- /feature: networks -->

<!-- feature: bots -->
**Bot protection.** Limits programs that send too many requests or behave like attack tools. The limit on the number of requests is off until you set it. Search engines should be let through, so check the list of blocked requests after you switch it on.
<!-- /feature: bots -->

<!-- feature: countries -->
**Country rules.** Block countries that you do not do business with. A country is worked out from the IP address. That is sometimes wrong, and a VPN gets around it. Off until you switch it on.
<!-- /feature: countries -->

<!-- feature: threat-lists -->
**Public address lists.** Compare visitors with public lists of attacker addresses. The comparison happens on your own server. Off until you switch a list on. A list can contain an innocent address.
<!-- /feature: threat-lists -->

<!-- feature: edge -->
**Your Cloudflare account.** If you use Cloudflare, ALASTOR can switch on its "under attack" mode and block addresses there. You need your own account and token.
<!-- /feature: edge -->

<!-- feature: spam -->
**Spam check.** Looks at comments, registrations, and forms of Contact Form 7, WPForms and the account page of WooCommerce on your own server, without a puzzle. At first it only watches. No comment is deleted by ALASTOR. [How it decides](docs/product/spam.md)
<!-- /feature: spam -->

### What do I do if I was hacked?

<picture>
  <source media="(prefers-color-scheme: light)" srcset="assets/readme/alastor-incident-response-light.svg">
  <img src="assets/readme/alastor-incident-response.svg" alt="The suspicious file goes to an encrypted vault, the official file takes its place on the site, and a record keeps the evidence, the approval, the change and the result." width="100%">
</picture>

<!-- feature: incidents -->
**Incidents.** ALASTOR puts the findings, the evidence and the order of events in one place and takes you through the next steps: contain, clean, check again.
<!-- /feature: incidents -->

<!-- feature: expert-help -->
**Guide and case file.** A step-by-step guide for a hacked site, and a file with the facts that you can give to a specialist. You choose what goes in. ALASTOR sends it to nobody by itself.
<!-- /feature: expert-help -->

<!-- feature: incident-desk -->
**Incident desk.** A ticket for the clean-up: records before and after, a case file that a helper you trust can read with a link and a code, final checks and a statement. The people do the work. ALASTOR has no staff. [How it works](docs/product/incident-desk.md)
<!-- /feature: incident-desk -->

<!-- feature: lockdown -->
**Lockdown.** Close the login for everyone but you while you clean the site. Visitors who are not logged in can still see your pages. Customers cannot log in while it is on. It ends when you end it, or by itself after 24 hours unless you change that.
<!-- /feature: lockdown -->

<!-- feature: cleanup -->
**Clean-up.** Move a malicious file into quarantine, put the official file back, or remove injected code. You see what will change before it happens. ALASTOR saves an encrypted copy first, so you can undo a mistake. Afterwards it opens your home page and login page. If one of them stopped working, it puts the old file back. Nothing is removed without your approval.
<!-- /feature: cleanup -->

<!-- feature: reports -->
**Reports.** A summary of up to one year for yourself, a client or your host: what was checked, what was found and what was resolved. Make one when you need it, or have it sent by email every week or month.
<!-- /feature: reports -->

### Can I get my site back?

<!-- feature: backups -->
**Backup and restore.** Make copies of your database and files, check that a copy is intact, and restore from it. A backup is made of ordinary `.tar.gz` and `.sql.gz` files, so you can open it without ALASTOR. You can encrypt it with a passphrase. Each backup says whether harmful code was found in it, and you can go back to the last clean one. You first see what is newer and will be lost. New or well hidden code can be missed.
<!-- /feature: backups -->

<!-- feature: backup-storage -->
**Your own storage.** Keep a copy somewhere other than your web server. If the server is lost, so is everything on it. ALASTOR can send backups to storage that you choose, over S3, SFTP or FTPS. Your provider may charge for the space.
<!-- /feature: backup-storage -->

### Can I look after several sites?

<!-- feature: fleet -->
**Several sites.** One of your sites shows the state of the others and, if you allow it, tells you when one does not answer. The owner of each site decides what the hub may see and do, and can disconnect at any time. There is no server in between. [How it works](docs/product/fleet.md)
<!-- /feature: fleet -->

<!-- feature: switch -->
### Do I have to start from zero?

**Switch to ALASTOR.** ALASTOR can read some settings of five other security plugins, such as blocked addresses and login limits. You see each value first and can undo the import. Nothing in the other plugin is changed. [What is taken over](docs/product/switch.md)
<!-- /feature: switch -->

The [feature matrix](docs/product/feature-matrix.md) lists every feature with its limits.

## How it works

<picture>
  <source media="(prefers-color-scheme: light)" srcset="assets/readme/alastor-security-workflow-light.svg">
  <img src="assets/readme/alastor-security-workflow.svg" alt="The ALASTOR workflow is a loop: scan, detect, investigate, approve, clean, verify, watch. Up to approve, ALASTOR only reads. After that, it makes the change you approved and keeps a copy first." width="100%">
</picture>

1. **Scan.** Checks run in small steps in the background. You can close the browser.
2. **Detect.** Everything that needs a look becomes a finding. It says how serious the problem would be and how sure ALASTOR is. Those are two different things.
3. **Investigate.** Open the finding and read the reason, the evidence, and what the check could not see.
4. **Approve.** ALASTOR shows what an action would change. You say yes or no.
5. **Clean.** A copy is saved first. Every step goes into the activity log.
6. **Verify.** Run the check again to see whether the problem is gone.
7. **Watch.** If it comes back later, ALASTOR opens the finding again and tells you.

<picture>
  <source media="(prefers-color-scheme: light)" srcset="assets/readme/alastor-architecture-light.svg">
  <img src="assets/readme/alastor-architecture.svg" alt="ALASTOR works inside your server and keeps findings, log, recovery copies and settings there. Three ways lead out: public sources, your inbox and your storage. There is no ALASTOR server." width="100%">
</picture>

For developers:

- ALASTOR is PHP inside WordPress with a React admin screen. It needs no outside library on the server.
- Every feature is a module of its own. If one module fails, it is skipped and listed in Diagnostics, and the site keeps running.
- Rules are data files that you can read. ALASTOR never loads program code for its rules.
- The build contract is in [docs/architecture/CONTRACT.md](docs/architecture/CONTRACT.md).

## What it cannot do

No security product can promise that a site is safe. These are the limits of this one.

- **It is new.** Version 1.0 has little experience on real sites, no outside expert has checked it, and nobody has measured how much malware it finds.
- **It does not find all malware.** It finds signs that its rules know. A scan without findings means that these checks found nothing. It does not prove that the site is clean.
- **It can be wrong.** A normal file can look suspicious. That is why you see the evidence and make the decision.
- **It works inside WordPress.** It cannot see the rest of your server, other sites on it, or your hosting account.
- **It does not stop floods of traffic.** A plugin sees a request only after it has reached your server. Large attacks have to be stopped by your host or by a service in front of your site.
- **It is not a team of people.** Nobody is on call. If your shop handles payments or personal data and was hacked, get professional help and ask what the law requires of you.
- **It does not replace updates, good passwords or a backup in another place.**

## Install

<picture>
  <source media="(prefers-color-scheme: light)" srcset="assets/readme/alastor-installation-light.svg">
  <img src="assets/readme/alastor-installation.svg" alt="Four steps: download the ZIP file, upload it in WordPress, activate it, run the first scan. No account and no licence key." width="100%">
</picture>

1. Download `alastor.zip` from the [releases page](../../releases).
2. In WordPress, go to **Plugins > Add New Plugin > Upload Plugin** and choose the file.
3. Select **Install Now**, then **Activate**.
4. Open **ALASTOR** in the menu and run the first scan.
5. Read [how to get back in if you are locked out](docs/product/recovery.md) before you switch on blocking or two-factor login. It takes two minutes.

The green **Code** button on GitHub gives you the source code, not the finished plugin. For a site, use `alastor.zip`.

The [user guide](docs/product/user-guide.md) takes you through the first day.

### Requirements

| | |
|---|---|
| WordPress | 6.5 or newer |
| PHP | 8.2 or newer, with the sodium extension |
| Permission | An administrator. On a multisite network, a super admin |
| Disk space | Enough for safe copies, and for backups if you keep them on the server |

Your host can tell you the PHP version. In WordPress it is under **Tools > Site Health > Info > Server**. If WordPress or PHP is too old, ALASTOR does not start and tells you why. It does not check for the sodium extension at the start. **Diagnostics** shows whether it is there.

## Privacy

- ALASTOR stores its results in your own database and on your own server.
- There is no ALASTOR server. Nothing about your site is sent to the author.
- Some checks ask an outside service, for example WordPress.org for the official checksums after you allow it. It can contact only the services on its list: those that a check needs, and those that you set up yourself. The **Privacy** screen shows each one, its purpose, and when it was last contacted.
- The activity log contains usernames and IP addresses. In many countries that is personal data, and your own privacy policy should mention it. You set how long the log is kept.

The full text is in [PRIVACY.md](PRIVACY.md).

## Questions and answers

**Is it really free? Where is the catch?**
There is none. No paid version, no trial, no limit on scans or sites.

**Can I use it for clients, or in a business?**
Yes. You can charge for your work, too.

**Can somebody else sell ALASTOR?**
The licence allows people to charge for a copy or for a service around it. They have to pass on the same rights. You never need to pay for it, because this copy is free.

**I am locked out. What now?**
Open [the recovery page](docs/product/recovery.md). You can get back in by email, or through the files of your site at your host.

**My site is on a managed host, such as WordPress.com. What is different?**
ALASTOR starts more carefully there: a quick scan once a week, no automatic bans and no decoy file. If PHP cannot write into the WordPress folder, ALASTOR makes no backups. Use those of your host. Some hosts do not allow every security plugin, so ask yours first.

**Will it slow down my site?**
Every plugin takes some time. The firewall and login protection do a little work on requests, and scans use your server while they run. Scans work in short steps with a limit on time and memory. We give no number, because it depends on your server.

**Can I use it together with another security plugin?**
You can, but do not let two plugins do the same job. Two firewalls or two login protections can get in each other's way. Switch that part off in one of them.

**Will it block my customers?**
It could, as every firewall can. Start in monitor mode, place a test order, look at what would have been blocked, and then decide.

**My site is behind a proxy or a CDN. Is that a problem?**
Tell ALASTOR the addresses of the proxy under **Settings > General**. Otherwise all visitors seem to come from one address, and one attacker could get everybody blocked.

**I found a file called alastor.php in another plugin. Is that ALASTOR?**
No. This plugin lives in `wp-content/plugins/alastor`. If you switch on the early start of the firewall, it also adds one file, `wp-content/mu-plugins/alastor-firewall.php`. The start before WordPress, also off at first, adds `alastor-start.php` in the main folder and a folder `alastor-early-…` in `wp-content`. An attacker can give a file any name. Treat such a file as suspicious and look at it in the scanner.

**What happens to my data when I delete the plugin?**
It stays, unless you chose under **Settings > General** that it should be removed. Deactivating keeps your settings, findings, logs, safe copies and backups. It removes only its own helpers: the early start of the firewall, the lines of the start before WordPress and the decoys of the tripwires.

**Does it make my site comply with a law or a standard?**
No. It can help with parts of that work. It is not a certificate and not legal advice.

## Report a security hole

If you find a security hole in ALASTOR, please do not post it in public first. Use [private reporting](../../security/advisories/new) in this repository. [SECURITY.md](SECURITY.md) explains what to send.

For other problems, open an [issue](../../issues). Leave out passwords, keys, customer data and the address of a hacked site.

## Contribute

You can help with translations, bug reports, better rules, tests and clearer text. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and the [developer setup](docs/development/setup.md).

Please send only work that is yours to share under the GPL. Do not send code, rules or pictures from products whose licence does not allow it, and never send live malware.

## Licence and copyright

Copyright (C) 2026 Muhammad Taha.

ALASTOR is free software. You can redistribute it and change it under the terms of the GNU General Public License, version 2 or, if you prefer, any later version. See [LICENSE](LICENSE).

ALASTOR is shared in the hope that it is useful, but **without any warranty**. The licence explains what that means.

The typefaces Instrument Sans and JetBrains Mono are included under the SIL Open Font License. They belong to their authors, and their licences are in [plugin/alastor/assets/fonts](plugin/alastor/assets/fonts). The origin and licence of every font, picture and package is listed in the [licence inventory](docs/security/licence-inventory.md).

WordPress is a trademark of the WordPress Foundation. ALASTOR is an independent project and is not connected with or endorsed by the WordPress Foundation. It is also not connected with any other product or company of the same or a similar name.

Created by Muhammad Taha.
