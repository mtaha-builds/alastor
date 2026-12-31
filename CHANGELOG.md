# Changelog

This file lists what changed in each version of ALASTOR. The newest version is at the top.

Version numbers have three parts, for example 1.2.3. The last part rises for fixes, the middle part for new features, and the first part when something changes that you need to act on.

## 1.0.1 (2026-12-31)

### Fixed

- The malware scanner reported "Calls a function named by a visitor" for a normal helper that reads form fields, when the helper had a test with a question mark inside. It no longer does. Real cases are still found.
- The malware scanner now also follows the first part of the short form `a ?: b`. Harmful code could hide there.
- The overview warned that ALASTOR cannot reach the owner by email when WordPress runs on the owner's own computer (`localhost`, `127.0.0.1`, names that end in `.test`, or a private address with the environment type `local`). Such a computer normally sends no email. On every other site the warning stays.
- The automated tests for the auto-update decision used a WordPress test site that had turned auto-updates off at the server level. The decision function returned nothing in that state, so the tests could not see the real rule. The test site no longer sets that switch. The decision itself, and auto-updates on real sites, are unchanged.
- The automated tests for the list of known vulnerable plugins named a theme that the newest WordPress ships with. Older WordPress used the earlier name, which the tests now accept too.

### Changed

- Dark and light mode have their own button at the top of every screen. The small arrow beside it still has the choice "Same as this device".
- The samples of harmful code in the automated tests are now put together only while a test runs. Some virus scanners stopped the download of the source because of them. The plugin itself was never affected.

## 1.0.0

First release. It has not yet been tried on many real sites. Please use it on a test site first, and keep a backup somewhere else.

### Checks

<!-- feature: checkup -->
- Full check-up: runs the checks in order, lists what to do first, checks again after a fix, and tests the protection with harmless requests.
<!-- /feature: checkup -->

<!-- feature: outside-scan -->
- Outside scan from the command line, without starting WordPress.
<!-- /feature: outside-scan -->

- Malware scanner for files, with reason, evidence and confidence for each finding. It follows values from a request into mail, login and outgoing requests, also one step into a function of the same file. <!-- feature: scanner -->
- Check of plugins and themes before the installation. It reports at first and does not stop anything unless you choose that. <!-- feature: scanner -->
- Check of posts, comments and settings for injected content. <!-- feature: database -->
- File integrity: official files where they exist, your own saved record for the rest, a comparison of changed lines, and a way to put the official file back. <!-- feature: integrity -->
- Check of the places where an attacker can leave a way back in. <!-- feature: persistence -->
- Alerts in plain words: what happened, how serious it is, what to do now, and a link. A warning about many wrong passwords for an administrator. The overview says when an email could not be sent.
- File changes stand in the activity log, one entry for each check. <!-- feature: activity -->
- Known security holes in WordPress, plugins and themes. Outside services are off at the start; a short built-in list is used until then. <!-- feature: vulnerabilities -->
- WordPress can install an update by itself when it closes a known hole. Off at the start. <!-- feature: vulnerabilities -->
- Signs before an update, an update with a copy, a look at the front page, the login and the checkout before and after it, and a button to go back to the version before. The check after usual updates is off at the start. <!-- feature: vulnerabilities -->
- The state of ALASTOR on the Site Health page of WordPress.
- List of risky settings, with help to change them and undo the change. <!-- feature: hardening -->
- Check for public warnings about your address. Off at the start. <!-- feature: reputation -->
- Outside view: public files, certificate, mail records, pages shown only to search engines, `security.txt` and content policy. <!-- feature: exposure -->

<!-- feature: tripwires -->
- Tripwires: decoy user names, a decoy file and a decoy setting that report when somebody touches them.
<!-- /feature: tripwires -->

### Protection

- Firewall with a monitor mode and a blocking mode. After a week without a wrong hit it suggests blocking. It never switches by itself. <!-- feature: firewall -->
- Optional start of the firewall before WordPress, with a test, a trial run and automatic undo. Off at first, not possible at many FastCGI and FPM hosts, and tested only on Windows with Apache. <!-- feature: firewall -->
- 46 virtual patches for known holes in 33 plugins and one theme, with a switch that lets them block while the firewall only records. <!-- feature: virtual-patches -->
- Limit on login attempts, with an optional check for leaked passwords and an optional CAPTCHA. <!-- feature: login -->
- Two-factor login with an authenticator app and recovery codes. <!-- feature: two-factor -->
- Live view of requests, new accounts wait for your approval, and a code by email as the second login step, which is weaker than an app or a passkey. All three are off at the start. <!-- feature: live -->
- List of logins and devices, with an alert for a new device. <!-- feature: devices -->
- Bot protection. <!-- feature: bots -->
- Country rules. Off at the start. <!-- feature: countries -->
- Public lists of attacker addresses. Off at the start. <!-- feature: threat-lists -->
- Help with your own Cloudflare account: "under attack" mode and blocked addresses. <!-- feature: edge -->
- Signed rule packs that you can install from a file. A download is built in, but no address is set yet. A downloaded pack waits three days or for your decision. <!-- feature: rule-updates -->

- Session guard: notices a login cookie that is used from another browser or network, and can ask for a confirmation before important changes. At first it only watches. <!-- feature: session-guard -->
- Rules for whole networks, such as hosting companies. Off at the start. <!-- feature: networks -->
- Log copies outside the site, with a comparison. Off at the start. <!-- feature: log-export -->

<!-- feature: passkeys -->
- Passkeys: log in with a fingerprint, a face or a security key.
<!-- /feature: passkeys -->

<!-- feature: spam -->
- Spam check for comments, registration, Contact Form 7, WPForms and the account page of WooCommerce. At first it only watches.
<!-- /feature: spam -->

### After an attack

- Incidents with evidence, order of events and next steps. <!-- feature: incidents -->
- Step-by-step guide for a hacked site, and a case file for a specialist. <!-- feature: expert-help -->
- Quarantine, official file restore and removal of injected code, with a preview, a safe copy, and a check that the site still opens. <!-- feature: cleanup -->
- Lockdown: closes the login for everyone but the owner during a clean-up. <!-- feature: lockdown -->
<!-- feature: incident-desk -->
- Incident desk: tickets, records before and after a clean-up, a case file that a helper reads with a link and a code, final checks and a statement.
<!-- /feature: incident-desk -->
- Reports for up to one year, on demand or by email every week or month. <!-- feature: reports -->
- Backup and restore, with a check of the copy and optional encryption. <!-- feature: backups -->
- Each backup says whether harmful code was found in it, and one button goes back to the last clean one, with a preview of what will be lost. <!-- feature: backups -->
- Backups to your own storage over S3, SFTP or FTPS. <!-- feature: backup-storage -->

### The basics

<!-- feature: fleet -->
- Several sites in one place: one of your sites shows the state of the others, without a server in between.
- The hub can look whether connected sites answer and how long their certificate is valid. Both sides have to allow it.
<!-- /feature: fleet -->
<!-- feature: switch -->
- Switch to ALASTOR: takes over some settings of five other security plugins, with a preview and undo.
<!-- /feature: switch -->

- Findings with severity, confidence, status and history. A finding that returns is marked.
- Activity log with a retention time that you set, sealed so that later changes show.
- Email alerts and a daily or weekly summary, with quiet hours.
- Alerts through Slack, Microsoft Teams, Discord, Telegram or a signed webhook. <!-- feature: channels -->
- Ways back in for a locked-out owner: a one-time link by email, `wp alastor unlock`, and `ALASTOR_DISABLE`.
- Commands for scripts: `--fail-on` for checks, `--format=json` and `--folder` for a scan, and `wp alastor settings export`.
- Background jobs that work in short steps and continue after an interruption.
- A list of every outside service that ALASTOR can contact.
