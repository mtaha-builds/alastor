# Feature matrix

This is the one list that says what ALASTOR does. The README, the user guide and the plugin directory page must not promise more than this page.

**Every feature is free.** There is no column for plans, because there are none.

## Status

| Status | Meaning |
|---|---|
| Tested | The automated tests of the project cover this behaviour. That is not the same as years of use on real sites |
| Built | The code is there. No automated test covers it yet |

Version 1.0 has not yet been tried on many real sites.

## Features

"Contacts" says whether the feature asks an outside service. The exact addresses are in [PRIVACY.md](../../PRIVACY.md). "On at the start" is the state right after installation. On a managed host that ALASTOR recognises, for example WordPress.com, it starts more carefully: a quick malware scan once a week instead of a full one every day, no automatic bans and no decoy file. Where PHP cannot write into the WordPress folder, it makes no backups.

### Is my site clean?

| Feature | Screen | Contacts | On at the start | Limits | Status |
|---|---|---|---|---|---|
| Full check-up <!-- feature: checkup --> | Full check-up | Only what the single checks ask | Yes, weekly | Runs the other checks in order. "Fine" means that they found nothing they know | Tested |
| Harmless tests of the protection <!-- feature: checkup --> | Full check-up | Your own site and your mail service | When you start them | Shows that a part reacts, not that it stops every attack | Tested |
| Malware scanner for files <!-- feature: scanner --> | Malware scanner | WordPress.org, only for very large files of WordPress and after you allow it | Yes, daily at 3:00 | Finds signs that its rules know. Program files over 5 MB (can be changed) and unreadable files are listed as not checked | Tested |
| Check of plugins and themes before the installation <!-- feature: scanner --> | Malware scanner | No | Reports from the start, stopping is off | At most about 15 seconds for each package, then it says that only a part was checked. Not for language packs, WordPress itself or files copied by FTP. A wrong alarm can stop an update if stopping is on | Tested |
| Pause and resume a scan <!-- feature: scanner --> | Malware scanner | No | When you use it | Goes on from the last saved step | Tested |
| Scheduled scans <!-- feature: scanner --> | Malware scanner | No | Yes, daily | Needs WordPress background tasks or a server cron job | Built |
| Outside scan, without WordPress <!-- feature: outside-scan --> | Outside scan, command line | WordPress.org, only with `--online` | When you run it | Needs a terminal on the server. Does not see the database | Tested |
| Database check <!-- feature: database --> | Database, Malware scanner | No | Yes, with the scan | Options, posts, post fields and comments. Normal embedded code can look suspicious | Tested |
| Known security holes <!-- feature: vulnerabilities --> | Vulnerabilities | WPVulnerability, OSV, CISA | No | Only published holes. Paid plugins are often missing | Tested |
| Built-in list of known holes <!-- feature: vulnerabilities --> | Vulnerabilities | No | Yes | Short, and as old as the plugin or the rule pack. Used where OSV gave no current answer | Tested |
| Updates against known holes <!-- feature: vulnerabilities --> | Vulnerabilities | WordPress loads the update from its usual place | No | Only published holes, and only when an update is offered. Themes and plugins that are not active have no automatic way back | Tested with sample packages |
| Signs before an update <!-- feature: vulnerabilities --> | Vulnerabilities > Updates, Plugins and Updates pages of WordPress | No | No | Only what the site knows already. No sign does not mean no risk | Tested with sample packages |
| Update with a copy, and go back <!-- feature: vulnerabilities --> | Vulnerabilities > Updates | WordPress loads the update from its usual place. The site opens its own pages | When you press the button. The check after usual updates is off at first | Opens a few pages without a login and places no order. Puts files back, not the database | Tested with WooCommerce and sample packages |
| State on the Site Health page | Tools > Site Health | No | Yes | Shows stored results only | Tested |
| Warnings about your address <!-- feature: reputation --> | Site reputation | Cloudflare DNS, Google Web Risk or Safe Browsing | No | The Google services need your own key, and Safe Browsing is only for sites that do not earn money. Shows the entry. Cannot remove it | Tested |

### What changed?

| Feature | Screen | Contacts | On at the start | Limits | Status |
|---|---|---|---|---|---|
| Official checksums, WordPress <!-- feature: integrity --> | File integrity | WordPress.org, after you allow it | No. The setup asks. Then daily at 4:00 | Without an answer from WordPress.org the files are not called clean | Tested |
| Official checksums, plugins <!-- feature: integrity --> | File integrity | WordPress.org, after you allow it | No. The setup asks. Then daily | Only plugins from WordPress.org, and only where checksums exist | Tested |
| Themes against the official package <!-- feature: integrity --> | File integrity | WordPress.org, after you allow it | No. The setup asks. Then daily | Only themes from WordPress.org. Packages up to 100 MB | Tested |
| Your own saved record <!-- feature: integrity --> | File integrity | No | Yes, for parts without official files | Shows changes since that day. Does not prove that the files were clean. Unknown PHP files directly in the main folder are listed at the first check | Tested |
| Watch of important files <!-- feature: integrity --> | File integrity | No | Yes, hourly | Only the files on the list, for example `wp-config.php` and `.htaccess` | Tested |
| Compare the changed lines <!-- feature: integrity --> | File integrity | WordPress.org for the official file | When you open it | Text files up to 2 MB | Tested |
| Activity log <!-- feature: activity --> | Activity log | No | Yes | Records only what WordPress and ALASTOR can see. Kept for 90 days by default | Tested |
| Seal that shows changed log entries <!-- feature: activity --> | Activity log | No | Yes, checked weekly | Shows a change, cannot prevent it. New entries are sealed once an hour | Tested |
| Alerts by email <!-- feature: notifications --> | Notifications | Your mail service | Yes | "Sent" does not prove that the email arrived | Tested |
| Alerts to Slack, Teams, Discord, Telegram or a webhook <!-- feature: channels --> | Notifications | The service you set up | No | The service can read the messages | Tested |
| Daily or weekly summary <!-- feature: notifications --> | Notifications | Your mail service | Weekly | As above | Built |

### How could someone come back?

| Feature | Screen | Contacts | On at the start | Limits | Status |
|---|---|---|---|---|---|
| Ways back in <!-- feature: persistence --> | Return paths | No | Yes, daily. A short check hourly | WordPress only. Not server cron jobs, other sites or FTP accounts | Tested |
| Findings that return are marked | Findings | No | Yes | Compares the same rule and the same object | Tested |
| Open doors <!-- feature: hardening --> | Hardening | Your own site | The check runs daily. No setting is changed | Some settings can be changed only by the host | Tested |
| Outside view: open files, certificate, mail records, pages shown only to search engines <!-- feature: exposure --> | Outside view | Your own site and DNS | Yes, weekly | Looks from your own server, so a block at another place can stay unseen | Tested |
| `security.txt` and content policy <!-- feature: exposure --> | Outside view | No | No | A strict content policy can break pages. Look at the reports first | Tested |
| Tripwires <!-- feature: tripwires --> | Tripwires | No | Yes, reports only | An intruder can work without touching one. Files are compared every 15 minutes | Tested |

### How do I keep them out?

| Feature | Screen | Contacts | On at the start | Limits | Status |
|---|---|---|---|---|---|
| Firewall, monitor mode <!-- feature: firewall --> | Firewall | No | Yes | Sees only requests that reach WordPress | Tested |
| Firewall, blocking <!-- feature: firewall --> | Firewall | No | No | Can block a normal request. No protection from traffic floods | Tested |
| Start before WordPress <!-- feature: firewall --> | Firewall | No | No | Apache with PHP as module or CGI. FastCGI or FPM with a settings cache only after you allow it, so not at many hosts. Not on nginx, LiteSpeed or a WordPress network | Tested on one Windows computer, not on a real host |
| Allow and block addresses <!-- feature: firewall --> | Firewall | No | No entries | Attackers can change their address | Tested |
| Virtual patches <!-- feature: virtual-patches --> | Firewall | No | Yes, in the mode of the firewall. An own switch lets them block earlier (off) | 46 patches. Most holes have none. Two need the early start. They do not replace the update | Tested |
| Signed rule packs from a file <!-- feature: rule-updates --> | Rule updates | No | No | Somebody has to make and sign the pack | Tested |
| Download of signed rule packs <!-- feature: rule-updates --> | Rule updates | The address that is set, only after you turn it on | No. A pack waits three days or for your decision | **No address is set.** The project does not offer one yet | Tested with a server on the same computer, not with GitHub |
| Limit on login attempts <!-- feature: login --> | Login security | No | Yes: 10 failures for an address or 20 for an account in 15 minutes | People who share an address can block each other | Tested |
| Check for leaked passwords <!-- feature: login --> | Login security | Have I Been Pwned | No | Knows only published leaks | Tested |
| CAPTCHA on the login page <!-- feature: login --> | Login security | Cloudflare Turnstile or hCaptcha | No | Needs your own key. The service sees the visitor | Tested |
| Two-factor login <!-- feature: two-factor --> | Login security, user profile | No | Available. Nobody has to use it | Each user has to set it up. You can require it for roles | Tested |
| Code by email as the second step <!-- feature: email-step --> | Login security, user profile | Your mail service | No | Weaker than an app or a passkey. Whoever can open the mailbox can read the code | Tested |
| Approval of new accounts <!-- feature: approval --> | New accounts | Your mail service | No | Accounts from a purchase in a shop do not wait. Not in a WordPress network | Tested |
| Live view <!-- feature: live --> | Live view | No | No | Sees only requests that reach WordPress. Ends by itself after at most a week | Tested |
| Passkeys <!-- feature: passkeys --> | Passkeys, user profile | No | Available. The button appears with the first passkey | Needs HTTPS and a browser that supports them | Tested |
| Known devices and open logins <!-- feature: devices --> | Login security | No | Yes | A cleared cookie makes a known device look new | Tested |
| Session guard <!-- feature: session-guard --> | Session guard | No | Watches only | Notices a stolen login cookie by sudden differences. A thief with the same browser in the same network can stay unseen | Tested |
| Rules for networks <!-- feature: session-guard --> | Networks | IPtoASN | No | Many people can share a network. The list has gaps, and a VPN hides the real network | Tested |
| Bot protection <!-- feature: bots --> | Firewall | DNS, only for the search engine check | Decoy addresses and the limit on probing: yes, in the mode of the firewall. Limit on requests and search engine check: no | A slow bot that behaves like a person can pass | Tested |
| Spam check for comments and registration <!-- feature: spam --> | Spam check | No | Watches only | No check finds all spam | Tested |
| Spam check for Contact Form 7, WPForms and the account page of WooCommerce <!-- feature: spam --> | Spam check | No | Watches only | Never refuses a contact form for its text alone. Other forms need a developer | Tested |
| Country rules <!-- feature: countries --> | Countries and lists | DB-IP | No | The country is an estimate. A VPN gets around it | Tested |
| Public lists of attacker addresses <!-- feature: threat-lists --> | Countries and lists | Public address lists, CINS Army, Tor, AbuseIPDB | No | A list can contain an innocent address. AbuseIPDB needs your own key | Tested |
| Your own Cloudflare account <!-- feature: edge --> | Network protection | Cloudflare | No | Needs an account and a token of your own. Tested with prepared answers, not with every plan | Tested |

### What do I do if I was hacked?

| Feature | Screen | Contacts | On at the start | Limits | Status |
|---|---|---|---|---|---|
| Incidents <!-- feature: incidents --> | Incident response | No | When needed | Organises the work. Does not replace an expert | Tested |
| Step-by-step guide and case file <!-- feature: expert-help --> | Hacked site help | No | When needed | ALASTOR has no staff and sends the file to nobody by itself. You hand it over, or show it to a helper you invite | Tested |
| Incident desk: tickets, records before and after, helper, final checks, statement <!-- feature: incident-desk --> | Incident desk | Your mail service, for reminders and invitations | When needed | A statement says what was checked. It is no guarantee that the site is clean | Tested |
| Quarantine and restore <!-- feature: cleanup --> | Findings, Quarantine | No | When needed | Needs write access and free disk space. Not for `wp-config.php` or files that WordPress needs to run | Tested |
| Put the official file back <!-- feature: cleanup --> | Findings, File integrity | WordPress.org | When needed | Only for WordPress, and for plugins and themes from WordPress.org | Tested |
| Remove injected code <!-- feature: cleanup --> | Findings | No | When needed | Only one exact block that ALASTOR can point to, in files up to 2 MB | Tested |
| Take a change back when the site stops opening <!-- feature: cleanup --> | Findings | Your own site | Yes | Looks at the home page and the login page only | Tested |
| Lockdown <!-- feature: lockdown --> | Incident response | No | No | Customers cannot log in while it is on. Ends by itself after 24 hours unless you change that. Code that writes to the database directly is not stopped | Tested |
| Reports as web page, CSV or JSON <!-- feature: reports --> | Reports | No | When needed | At most one year. Findings can name files and accounts | Tested |
| Reports by email <!-- feature: reports --> | Reports | Your mail service | No | "Sent" does not prove that the email arrived | Tested |

### Can I get my site back?

| Feature | Screen | Contacts | On at the start | Limits | Status |
|---|---|---|---|---|---|
| Backup of database and files <!-- feature: backups --> | Backups | No | No | Needs disk space. Large sites need more time | Tested |
| Check a backup <!-- feature: backups --> | Backups | No | When needed | Shows that the copy is intact, not that the site will run | Tested |
| See whether a backup is clean, and check what is in it <!-- feature: backups --> | Backups | No | Yes, after each new backup of the whole site | Uses the rules of the malware scan. New or well hidden code can be missed | Tested |
| Go back to the last clean backup <!-- feature: backups --> | Backups, overview, incidents | Your own site | When needed | Newer orders and posts are lost. Files added since then stay and have to be looked at | Tested |
| Restore <!-- feature: backups --> | Backups | Your own site | When needed | Newer orders and posts are lost when the database is restored | Tested |
| Encryption with a passphrase <!-- feature: backups --> | Backups | No | No | A lost passphrase cannot be replaced | Tested |
| Your own storage: S3, SFTP, FTPS <!-- feature: backup-storage --> | Backups | Your own provider | No | The provider may charge for it. Files are encrypted only when encryption is on. Not tried with every provider | Built |

### The basics

| Feature | Screen | Contacts | On at the start | Limits | Status |
|---|---|---|---|---|---|
| Findings with severity and confidence | Findings | No | Yes | A finding is not proof of an attack | Tested |
| Background jobs in short steps | On each screen | Your own site | Yes | Some hosts block requests from a site to itself. Then WordPress background tasks do the work | Tested |
| Take over settings from another security plugin <!-- feature: switch --> | Switch to ALASTOR | No | When needed | Reads five plugins. Two-factor keys, country blocks and firewall rules are not taken over | Tested |
| Several sites in one place <!-- feature: fleet --> | Many sites | Your other sites. The hub asks WordPress.org after you allow it | No | The hub shows what the sites report, and malware on a site can send false reports. Each site needs ALASTOR. At most 500 sites. A task waits for the next contact, up to 15 minutes | Tested |
| Does the site answer? <!-- feature: fleet --> | Many sites | Your other sites that allow it | No | Depends on the scheduled tasks of the hub, so a report can be late or wrong. If the hub is down, nobody is told | Tested on a local site |
| Copy of the activity log elsewhere <!-- feature: log-export --> | Log copies | The place you set up | No | Shows missing or changed entries. Cannot show an entry that was never written or was changed before it was sent. Not tried with every service | Tested |
| Recovery link by email | Login page | Your mail service | Yes | Lifts blocks. Does not replace the password | Tested |
| `ALASTOR_DISABLE`, `ALASTOR_FIREWALL_DISABLE` | `wp-config.php` | No | Not set | No protection while they are set | Built |
| `wp alastor` commands | Command line | No | Yes | Needs WP-CLI on the server | Built |
| Export and import settings | Settings | No | When needed | Passwords and keys are left out | Tested |
| List of outside services | Privacy | No | Yes | Lists connections made by ALASTOR, not by other plugins | Built |
| Export and erase personal data through the WordPress tools | Tools | No | Yes | Covers the records of a user account. Records with only an IP address, findings, incidents, reports and backups are not searched. Erasing removes the name and IP address. What happened stays in the log | Built |
| Multisite | All | No | Super admins only | Not tried on many networks. Some settings, such as an own login address, are not available there | Built |

## Who may use it

All screens need the permission `alastor_manage`. Administrators have it. On a multisite network only super admins do. Users set up their own second login step in their profile, if that feature is on. <!-- feature: two-factor -->

## Not part of ALASTOR

These are things that a plugin cannot do, or that need people and servers. ALASTOR does not claim them.

| Not included | Why | What helps |
|---|---|---|
| Protection from large traffic floods | The traffic has already reached your server | Your host, or a service in front of your site |
| A content delivery network | Needs servers in many places | A provider of your choice |
| People who clean your site for you | Needs a team | Your host or a specialist |
| A look at the whole server | A plugin sees only what WordPress may see | Your host |
| Updates of the rules between versions | The project runs no server for rules. ALASTOR can load signed rules only from an address that you set yourself | Keep ALASTOR up to date |
| A certificate or proof of compliance | ALASTOR is a tool, not an auditor | A qualified adviser |

## Update this page

When you add or change a feature, change its row in the same pull request. Name the limit first and the benefit second. Set "Tested" only when a test proves it.
