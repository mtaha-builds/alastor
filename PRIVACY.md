# Privacy

**In short:** ALASTOR runs on your own server and keeps its data there. There is no ALASTOR server. The author, Muhammad Taha, receives nothing: not your data, not your address, not even the fact that you use ALASTOR. There is no tracking, no advertising and no account.

Some features have to ask an outside service. This page lists each one, what it receives, and how to stop it.

It describes version 1.0.1. The **Privacy** screen in ALASTOR shows the same for your own site: what is stored, for how long, and which addresses ALASTOR may contact.

- [What is stored on your site](#what-is-stored-on-your-site)
- [What leaves your site](#what-leaves-your-site)
- [Cookies](#cookies)
- [See, export and delete](#see-export-and-delete)
- [If you run the site](#if-you-run-the-site)
- [If you visit a site that uses ALASTOR](#if-you-visit-a-site-that-uses-alastor)

## What is stored on your site

All of it is in the database of your site or in a closed folder on your server. Only people with the ALASTOR permission can open it in WordPress: administrators, or super admins on a network. There is one exception: a helper whom you invite can read the case file you chose for that person, with a link and a code. <!-- feature: incident-desk --> Your host and anyone with access to the server or the database can read it too, except for the parts that are encrypted.

| What | Why | How long |
|---|---|---|
| **Activity log:** what was done, to what, when, the user name and the IP address. This can include titles of posts, names of files and plugins, and the old and new value of important settings, such as the administration email address. Values of settings that look like a password or key are left out. If somebody types a name that does not exist at the login, only its first 2 characters are kept. Common names such as `admin` are kept whole | Shows who did what | 90 days. You can choose 7 to 730. At most 500,000 entries |
| **Findings:** file paths, names of settings and accounts, and short excerpts. Known kinds of passwords and keys are removed first | Lets you review what was found | Open ones stay. Resolved ones, and dismissed ones that no check sees any more, go after 180 days. You can choose 30 to 1,825 |
| **Quarantine and safe copies:** files that ALASTOR changed or removed, encrypted. They can contain anything the original contained | Lets you undo a change | Until you delete them |
| **Incidents and evidence:** notes, steps, and the names of the administrators who worked on them <!-- feature: incidents --> | Shows what happened and what was done | Until you delete ALASTOR with its data |
| **Reports:** numbers, findings and important events. The event list leaves out user names and visitor addresses. Findings can name files and accounts <!-- feature: reports --> | Lets you look back | The newest 100 |
| **Backups:** your database and files, so everything on your site, including data of customers <!-- feature: backups --> | Lets you go back. ALASTOR also reads each new backup of the whole site by itself, on your server, to look for harmful code. You can switch that off | Manual ones until you delete them. Automatic ones by number: 7 scheduled, 5 before updates, 3 before a restore. You can change this |
| **Delivery log:** subject and result of each message. A message that could not be sent is also kept, encrypted, for up to 3 days <!-- feature: channels --> | Shows whether warnings went out | 60 days. You can choose 7 to 365 |
| **Addresses of administrators:** the IP address of each administrator who is logged in | Keeps ALASTOR from locking you out | Counts for 12 hours. Removed at logout or the next time an administrator opens the dashboard |
| **History of checks:** when they ran, who started them, and the result | Shows what was checked | The newest 200 |
| **Your decisions to dismiss a finding:** the reason you entered and who dismissed it. They stay even after the finding itself is deleted | Keeps the finding out of the list if it is seen again | Until the finding opens again, for example after the end date you set |
| **Errors inside ALASTOR:** where and when. Known kinds of passwords and keys are removed first | Helps to find faults | The newest 50 |
| **Time of the last contact** with each outside service | You see it on the **Privacy** screen | Until ALASTOR is deleted with its data |
| **Small notes in user profiles,** such as light or dark, saved filters, a locked account, or that a password is known from a leak | Makes the features work for each user | Until they change, or the user or ALASTOR with its data is deleted |
| **Short-lived counters** that limit attempts, some with a hash of an IP address | Stops floods of requests | Minutes to about a day |
| **Your settings.** Passwords, keys and tokens for other services are encrypted, and so are the addresses for messages to Slack, Teams, Discord and your own webhook | Makes ALASTOR work the way you want | Until you change them |
| **Answers from outside services** | Avoids asking again | About a week, longer where a feature says so |

### More, by feature

The numbers are the ones ALASTOR starts with. You can change most of them.

| Feature | What is stored | How long |
|---|---|---|
| **Login security** <!-- feature: login --> | Each login attempt: user name, IP address, browser, time and result. Of a name that does not exist, only the first 2 characters. Common names such as `admin` are kept whole | 30 days. You can choose 1 to 365 |
| | Counters of failed attempts for an IP address or an account | Until a lock is over and the last failed attempt is a week old |
| | Two-step login: the secret (encrypted) and recovery codes (only as hashes) | Until the user switches it off |
| | Code by email as the second step (off at first): a mark that it is on, a keyed hash of the code, and a count of the messages sent <!-- feature: email-step --> | The hash up to 20 minutes, the count for a week, the mark until it is switched off |
| | Known devices: browser, IP address, first and last use, and a hash of the cookie. At most 20 for each user | One year after the last login |
| **Firewall** <!-- feature: firewall --> | Only requests that match a rule or are too large to check completely: IP address, page, browser, user number, and, if a rule matched, a short part of the suspicious text. The firewall does not store normal visits. A virtual patch stores the same entry, without the text that was sent, apart from the address | 30 days, at most 50,000 entries. You can choose 1 to 365 days |
| | Blocked IP addresses | Until the block is over and at least a week old. Permanent ones until you remove them |
| **Start before WordPress** (off until you switch it on) <!-- feature: firewall --> | A copy of your firewall lists, banned addresses, the addresses of signed-in administrators and a fingerprint of each open sign-in of people who may write posts. For a request that matched a rule: IP address, page and browser, without the suspicious text | The copy: until you switch it off. The requests: until WordPress runs the next time, then they move into the firewall log. Both lie in a closed file in `wp-content` on your server. Nothing is sent anywhere |
| **Live view** (off at first) <!-- feature: live --> | While it is on, each request that reaches WordPress: time, page, names of the fields in the address without their values, answer, duration, shortened IP address, name of the browser or bot, and whether somebody was signed in. No form contents, cookies or user names. At most 2,000 requests | 15 minutes to 24 hours, as you choose. Everything is deleted when the view ends |
| **New accounts** (off at first) <!-- feature: approval --> | A mark on an account that waits or was refused, and since when | Until you approve or delete the account |
| **Country rules and address lists** (off at first) <!-- feature: geo --> | Requests that match a rule: IP address, country, page and time | 14 days. You can choose 1 to 90 |
| | A keyed hash of the IP address of a user who confirmed a login with a code from an email. At most 20 | 30 days |
| **File integrity** <!-- feature: integrity --> | Paths, sizes, dates and hashes of files, and the history of changes | 180 days for changes. The newest 10 saved states |
| | Encrypted copies of important files, such as `wp-config.php` and `.htaccess` | Until newer copies replace them, or ALASTOR is deleted with its data |
| **Malware scanner** <!-- feature: scanner --> | Path, size, dates and hash of files, and short pieces of suspicious code | The newest 30 scans |
| | Name, version, time and result of plugins and themes that were checked before the installation, and the suspicious places | At most 20. New ones replace old ones, stopped packages last |
| **Return paths and administrator accounts** <!-- feature: persistence --> | A list of administrators with name, email address and role, scheduled tasks, some settings, and hashes of files. Encrypted copies for undoing a change | Until ALASTOR is deleted with its data |
| **Outside view** <!-- feature: exposure --> | Reports from browsers about blocked content, if you switch them on: blocked domain and page, no IP address. At most 300 | Until you clear them |
| **Site reputation** <!-- feature: reputation --> | The answers of the services about your own site | 400 days |
| **Network protection** <!-- feature: edge --> | Your Cloudflare token (encrypted), the name of your site there, and the addresses that ALASTOR blocked there | Until you disconnect. Removed blocks: 30 days |
| **Guide for cleaning a site** <!-- feature: expert-help --> | Which steps are done, who did them, and your notes | Until you end the guide |
| **Rule packs,** if you install one <!-- feature: rule-updates --> | Detection rules only, nothing about people | The pack in use, up to 5 earlier ones, and downloaded ones that wait |
| **Known holes** (off at first) <!-- feature: vulnerabilities --> | The answers about your plugins and themes | Until the next check |
| **Updates against known holes** (off at first) <!-- feature: vulnerabilities --> | Name, versions, time and result of such updates. Nothing about people | The last 50 |
| **Updates with a copy** <!-- feature: vulnerabilities --> | Name, versions, time, who started it, and the answers of a few pages of your site. For three days after an update also errors that stopped PHP, with file and page | The last 30. Copies for 30 days unless you change it |
| **Public address lists** (off at first) <!-- feature: threat-lists --> | The downloaded lists, as files on your server | Until the next download, or until you switch the list off |
| **Passkeys** <!-- feature: passkeys --> | A public key, its ID, the name the user gave it, a counter, the times of adding and last use, and the last IP address. No fingerprint and no picture of a face. While somebody logs in with one, a one-time value and the IP address | Until the passkey or the user is removed. The one-time value: 5 minutes |
| **Tripwires** <!-- feature: tripwires --> | IP address, browser, time, and which decoy was touched | 90 days, at most 20,000 entries |
| **Session guard** <!-- feature: session-guard --> | For each session: browser, operating system, last IP address, country and network, and a keyed hash of a cookie. No pages that were visited | Until the session ends |
| | Unusual sessions and confirmations: user name, IP address, browser, country, network, reasons and time | 30 days. You can change this |
| **Several sites** <!-- feature: fleet --> | On the site you chose as the hub: reports, file checksums and tasks of the connected sites | Until you remove the site there. Daily numbers and file changes 400 days, tasks 180 days |
| | If you switch on "Does the site answer?" on the hub: for each site that allows it, the time, the kind of answer and the status number of each look, and the end of the certificate <!-- feature: fleet --> | 30 days, or until the site takes the right back |
| **Spam check** <!-- feature: spam --> | Number, points and reasons of a comment that looks like spam, and keyed hashes of the texts. For registrations and forms only the reasons and a short-lived email domain, counted for each day, and a keyed hash of the message. Not who sent it or what it said | 60 days. You can change this |
| | People you allow: a keyed hash and a shortened form of the email address <!-- feature: spam --> | Until you remove the entry |
| **Switch to ALASTOR** <!-- feature: switch --> | The values taken over from another plugin, so that you can undo it | The last 20 imports |
| **Outside scan** <!-- feature: outside-scan --> | The result you import: file names, times and counts | Until the next import |
| **Full check-up** <!-- feature: checkup --> | Results and numbers of findings | The last 10 check-ups |
| **Network rules** (off at first) <!-- feature: networks --> | Matches are stored in the log of the country rules | 14 days. You can choose 1 to 90 |
| **Log copies** (off at first) <!-- feature: log-export --> | The places, with encrypted keys, and which entry was sent when | Places until you remove them. Sent entries 7 days, refused ones 30 days |
| | On a site that keeps copies for others: their log entries, with names and IP addresses if you chose that there <!-- feature: log-export --> | 365 days. You can change this |
| **Many sites** (off at first) <!-- feature: fleet --> | On a connected site: address and keys of the hub, and its last 100 tasks | Until you disconnect |
| **Incident desk** <!-- feature: incident-desk --> | Tickets, notes, statements, and records of the site before and after a clean-up, with accounts and their email addresses | Until you delete the ticket |
| | A helper you invite: name, email address and answers. For each visit the time, IP address and browser <!-- feature: incident-desk --> | IP address and browser 90 days, the rest until you delete the ticket |
| | The case file for a helper <!-- feature: incident-desk --> | Until the invitation ends, 14 days at most. If ALASTOR is switched off then, until it runs again |

**`security.txt`,** if you switch it on, publishes the contact details you enter. Everybody can read them.

**About passwords.** ALASTOR does not record what is typed into the password field, and does not store whole requests or forms. If somebody types a password into the field for the user name, the logs keep only its first 2 characters. One case can still put a password into a log: it is part of the short text that the firewall found suspicious. If that happens, change the password.

## What leaves your site

Every service below also sees the IP address of your server, because no connection works without it. ALASTOR introduces itself as "ALASTOR" with its version number, and does not add the address of your site. There is one exception: when the full check-up asks WordPress to look for updates, WordPress sends that request in its own way, with the address of your site. <!-- feature: checkup -->

### By email, from the start

ALASTOR sends email through WordPress, so it travels the same way as your other site mail. It goes to the administration address of your site until you enter others.

- **Alerts** for serious findings and important events, and a **weekly summary**. They contain the address of your site, titles, file paths, user names and IP addresses.
- **A recovery link,** only when somebody asks for one on the login page. It goes only to an administrator.
- **A code for logging in,** only if you use a country rule that asks for one. It goes to the user who logs in and names the IP address. <!-- feature: geo -->
- **A code as the second login step,** only if you switch this on and the user chooses it. It goes to the address of the account and holds the code, the address of your site and the IP address of the person who signs in. <!-- feature: email-step -->
- **A message that an account was approved,** only if you approve new accounts yourself. It goes to the owner of the account. You can switch it off. <!-- feature: approval -->
- **Reports,** only if you ask for them. <!-- feature: reports -->

**Stop it:** switch the messages off under **Notifications**.

### To WordPress.org, only after you allow it

| When | What is sent |
|---|---|
| You open the preview of a repair with the official file <!-- feature: cleanup --> | Name and version of WordPress, the plugin or the theme, and the file name. For WordPress itself, also the language |
| ALASTOR compares your files with the official ones: once a day, in the weekly full check-up, and when you start a check <!-- feature: integrity --> | Names and versions of WordPress, plugins and themes, and the language. For a single file, also its name. Left out are plugins and themes that WordPress.org did not know when WordPress last looked for updates, and those whose header names another update address (`Update URI`). A part that WordPress has not asked about yet is included |
| The malware scanner meets a file of WordPress that is too large to read. The scan runs once a day at first <!-- feature: scanner --> | The version and language of WordPress |
| The full check-up asks WordPress to look for updates: once a week, and when you start it <!-- feature: checkup --> | What WordPress always sends when it looks for updates. This includes the address of your site, the names and versions of WordPress, plugins and themes, the language, the versions of PHP and the database, and the number of users |
| You start the outside scan with `--online` <!-- feature: outside-scan --> | The version and language of WordPress |

The addresses are `api.wordpress.org`, `downloads.wordpress.org`, `core.svn.wordpress.org`, `plugins.svn.wordpress.org` and `themes.svn.wordpress.org`. This is off until you allow it in the setup or under **Settings > General > Compare my files with WordPress.org**. **Stop it:** switch this off. ALASTOR then refuses every contact with WordPress.org. Only the outside scan has its own option, `--online`.

Nothing about your visitors is sent. WordPress also contacts WordPress.org by itself, for example to look for updates. ALASTOR does not control that. [Privacy policy](https://wordpress.org/about/privacy/)

### Only after you switch it on

Each of these is off until you switch it on. To stop it, switch it off again.

| Service | When | What is sent |
|---|---|---|
| **WPVulnerability** (`www.wpvulnerability.net`) <!-- feature: vulnerabilities --> | Once a day | Names of your plugins and themes, and the WordPress version. [Privacy](https://www.wpvulnerability.com/privacy/) |
| **OSV** (`api.osv.dev`), run by Google <!-- feature: vulnerabilities --> | Once a day | Names of your plugins and themes. [Privacy](https://policies.google.com/privacy) |
| **CISA** (`www.cisa.gov`), a US government agency <!-- feature: vulnerabilities --> | Once a day | Nothing about your site. [Privacy](https://www.cisa.gov/privacy-policy) |
| **DB-IP** (`download.db-ip.com`) <!-- feature: geo --> | About once a month | Nothing about your site or visitors. The country is looked up on your own server. [Privacy](https://db-ip.com/privacy.php) |
| **IPtoASN** (`iptoasn.com`) <!-- feature: session-guard --> | About every two weeks | Nothing about your site or visitors. The network is looked up on your own server |
| **Spamhaus DROP** (`www.spamhaus.org`) <!-- feature: threat-lists --> | Once a day | Nothing about your site or visitors. [Privacy](https://www.spamhaus.org/privacy-notice/) |
| **CINS Army** (`cinsscore.com`) <!-- feature: threat-lists --> | Once a day | Nothing about your site or visitors |
| **Tor exit list** (`check.torproject.org`) <!-- feature: threat-lists --> | Every 6 hours | Nothing about your site or visitors |
| **AbuseIPDB** (`api.abuseipdb.com`), with your own key <!-- feature: threat-lists --> | Once a day | Your key. No addresses of visitors. [Privacy](https://www.abuseipdb.com/privacy) |
| **Cloudflare DNS** (`security.cloudflare-dns.com`) <!-- feature: reputation --> | Once a day | The domain of your site. [Privacy](https://www.cloudflare.com/privacypolicy/) |
| **Google Web Risk or Safe Browsing** (`webrisk.googleapis.com`, `safebrowsing.googleapis.com`), with your own key. Google allows Safe Browsing only for sites that do not earn money <!-- feature: reputation --> | Once a day | The address of your site and your key. [Privacy](https://policies.google.com/privacy) |
| **Jetpack** (`jetpack.com`), the published list of its address ranges, only while Jetpack is connected and the firewall or a tripwire bans addresses by itself <!-- feature: firewall --> | About once a week | Nothing about your site or visitors. [Privacy](https://automattic.com/privacy/) |
| **Have I Been Pwned** (`api.pwnedpasswords.com`) <!-- feature: login --> | When somebody logs in or sets a password | The first 5 characters of a hash of the password. Never the password or the user name. [Privacy](https://haveibeenpwned.com/Privacy) |
| **Cloudflare Turnstile** (`challenges.cloudflare.com`) or **hCaptcha** (`js.hcaptcha.com`, `api.hcaptcha.com`), with your own key <!-- feature: login --> | When somebody opens the login page or logs in | **This one involves visitors.** Their browser loads a script from the service, which sees their IP address and details of the browser. Your server also sends the IP address and the answer to the test. [Turnstile](https://www.cloudflare.com/turnstile-privacy-policy/), [hCaptcha](https://www.hcaptcha.com/privacy) |
| **Cloudflare** (`api.cloudflare.com`), with your own token <!-- feature: edge --> | When you connect, read the settings again or change something there, when "under attack" mode ends by itself, and every 15 minutes if a blocked address has to be added or removed there | Your token, the changes, and the IP addresses to block. [Privacy](https://www.cloudflare.com/privacypolicy/) |

A page that a country rule blocks shows a link to DB-IP, because its licence asks for that. Nothing is loaded from there unless the visitor clicks the link.

ALASTOR can also load new detection rules, but no address for them is set. Until a new version of ALASTOR or somebody who runs your server adds one, nothing is contacted. After that it is still off until you switch it on under **Rule updates**. A downloaded pack waits three days or for your decision before it is used. Nothing about your site or its visitors is sent. As with any web request, the other server sees the IP address of yours. If the address is on GitHub (`github.com`), the file comes from `release-assets.githubusercontent.com`, which sees it too. [Privacy](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement) <!-- feature: rule-updates -->

ALASTOR brings along a short list of known holes. It is read on your server only and asks nobody. <!-- feature: vulnerabilities -->

### Only after you set it up

Nothing in this table is contacted until you enter an address or a key. To stop it, switch it off or remove the address or key.

| Service | What is sent |
|---|---|
| **Slack** (`hooks.slack.com`), **Microsoft Teams** (`*.api.powerplatform.com`, `*.logic.azure.com`, `*.webhook.office.com`), **Discord** (`discord.com`, `discordapp.com`), **Telegram** (`api.telegram.org`), or **your own webhook** <!-- feature: channels --> | The same as in an alert by email: the address of your site, titles, file paths, user names and IP addresses. Privacy policies: [Slack](https://slack.com/trust/privacy/privacy-policy), [Microsoft](https://www.microsoft.com/privacy/privacystatement), [Discord](https://discord.com/privacy), [Telegram](https://telegram.org/privacy) |
| **Your storage for backups** (S3, SFTP or FTPS) <!-- feature: backup-storage --> | Your backups, with everything in them. ALASTOR asks you to switch encryption on. Without it, nothing is sent until you confirm that the backups may leave unencrypted. The privacy policy of your provider applies |
| **Another site of yours, as the hub** <!-- feature: fleet --> | Open findings, versions, names of plugins and themes, known holes, times of checks and backup, and protection settings. If you allow it, also names, sizes and checksums of code files. If you allow it, the hub also opens your home page up to every 15 minutes and notes whether it answered |
| **Your connected sites, if this site is the hub** (off at first) <!-- feature: fleet --> | The hub opens the home page of each site that allows it. The site sees the IP address of the hub, like that of any visitor. Nothing about you or your visitors is sent |
| **The places for a copy of the activity log** <!-- feature: log-export --> | The entries of the log. You choose for each place whether user names and IP addresses go along. By email you can choose to send only numbers and checksums |
| **A helper you invite** <!-- feature: incident-desk --> | The helper reads the case file on your site with a link and a code. You see the case file before. Only if you send it by email does a copy leave your site |

### To places of your own

Nothing here is contacted until you connect a site, add a place or invite somebody.

- **Your hub:** every 15 minutes the address and versions of this site, open findings with title and place, plugins and themes, known holes, times of checks and backup, and protection settings. If you allow it, also names, sizes and checksums of code files, never their content. **Many sites** shows the exact report before you connect. If you allow the contact with WordPress.org on the hub, it asks there for the checksums of the versions of WordPress and plugins on the connected sites, without saying which site has them. <!-- feature: fleet -->
- **The place for your log copies:** the entries of the activity log. User names are left out and IP addresses are shortened, unless you choose otherwise. A name can still stand in other text, such as the title of a page. **Log copies** shows the exact text first. <!-- feature: log-export -->
- **Emails of the incident desk:** reminders and messages for the person in charge, the invitation for a helper, the fingerprint of a record and, only if you send it, a copy of the case file. <!-- feature: incident-desk -->

### DNS lookups

Like every program that uses the internet, your server asks its name server for addresses. ALASTOR also looks up the name of your own site, for example to see whether it is behind Cloudflare, and uses DNS for two checks:

- **Records of your own domain** that protect your email (SPF and DMARC), once a week. <!-- feature: exposure -->
- **Search engines:** whether a visitor who claims to be a search engine really is one. This looks up the IP address of that visitor. It is off until you switch it on, and the result is kept for 7 days. <!-- feature: firewall -->

### To your own site

ALASTOR opens pages of your own site, for example to continue a long check or to see whether the site still works after a repair. These requests stay between your site and itself. If your site is behind a service such as a CDN, they can pass through it.

To see whether a hacked site shows search engines something else, the outside view opens a page once as a normal visitor, once as if it came from a Google search, and once under the name of the Google search robot. Google is not contacted for this. <!-- feature: exposure -->

### What never leaves

Apart from backups to a storage that you chose, ALASTOR does not send your files or your database to anyone. A log copy with names, or a case file that you send to a helper, can contain the name or IP address of a user. Both leave the site only after you set them up. It never sends a password of a user. It sends a key or token only to the service it belongs to. An alert can name a file, a user or an IP address, but does not contain the file.

Nothing is sent to the author of ALASTOR.

## Cookies

| Name | Who gets it | What for | How long |
|---|---|---|---|
| `alastor_recovery` | Only an administrator who used a recovery link | Lifts the block in that browser | 30 minutes |
| `alastor_device_` and 12 characters <!-- feature: login --> | Everybody who logs in | Recognises the device, so that ALASTOR can warn about an unknown one | 1 year |
| `alastor_browser_` and more characters <!-- feature: session-guard --> | Users whose sessions are watched, at first those who can edit content or manage the site | Recognises the browser in which a session began. A random value | 1 year |
| `alastor_helper` <!-- feature: incident-desk --> | Only a helper you invited, after entering the code | Keeps the helper signed in to the case file | Until the browser is closed |
| `alastor_passkey` <!-- feature: passkeys --> | Somebody who starts to log in with a passkey | Connects the request with this browser | 5 minutes |
| `alastor_second_step` <!-- feature: login --> | A user with two-step login | Connects the two steps | 10 minutes |

People who only read your site get no cookie from ALASTOR. If you switch on Turnstile or hCaptcha, that service can set its own on the login page.

The browser of a person who uses the ALASTOR screens also remembers whether they chose light or dark. The choice is saved in their WordPress profile too. The screens load no fonts, scripts or pictures from other companies.

## See, export and delete

- **See:** the **Privacy** screen lists what is stored and every address ALASTOR may contact, with the time of the last contact.
- **Save as a file:** the activity log, the findings, the firewall log, reports, reports about an incident, the case file for a specialist and your settings. The activity log and the firewall log contain IP addresses. The settings can contain addresses that you entered, but no passwords, keys or tokens. ALASTOR does not know what happens to a file after you save it, so delete it when you no longer need it.
- **Delete some of it:** the activity log, resolved findings, reports, the delivery log and the history of checks under **Privacy > Delete stored records**. Stored files are deleted under **Quarantine**, backups under **Backups**. The logs of the login, the firewall and the country rules go by age: set fewer days. The log of tripwires always keeps 90 days.
- **Delete all of it:** switch on **Delete everything when ALASTOR is deleted** under **Settings**, then delete the plugin. This removes the tables, the settings, the stored files and the backups on this server. Copies in your own storage and messages that were already sent stay where they are.
- **Without that switch, the data stays** when you delete the plugin, so that a mistake does not cost you your quarantine.

### When a person asks for their data

ALASTOR takes part in **Tools > Export Personal Data** and **Tools > Erase Personal Data** in WordPress.

- **Export** returns what ALASTOR has stored under the user account: entries of the activity log about what the person did and what was done to the account, the login log, known devices, entries of the firewall log, the records of the session guard, passkeys, and the entry in the list of administrators.
- **Erase** removes the user name, the user number, the IP address and the browser from the logs, and deletes the known devices. What happened stays in the log.
- **Some things stay after an erasure:** passkeys, because the person logs in with them (only the last IP address is removed), the entry in the list of administrators while the account has these rights, the session guard's record of a session that is still open, and a lock of the account that is still in force. WordPress shows a message that says so.
- Both also cover the records of the spam check. <!-- feature: spam -->

Both have limits:

- They find a person by the email address of the user account. Somebody without an account is not found, except in the spam check. <!-- feature: spam -->
- Records with only an IP address are not included: blocked addresses, the log of country rules, tripwires, and visitors in the firewall log who were not logged in. Many people can share an address, so ALASTOR cannot know whose record it is. These records go when their time is over.
- The records of the session guard and the tickets of the incident desk are not included yet. The record of the session guard goes when its time is over. Copies of the log at another place have to be erased there. <!-- feature: session-guard -->
- Findings, incidents, reports, files you saved, sent messages and backups are not searched. They can contain a user name or an IP address.

## If you run the site

You decide what ALASTOR records, so in most countries you are the one responsible for this data, not the author of ALASTOR. An IP address is personal data in many places. Before you start:

1. Mention ALASTOR in your privacy policy. WordPress offers a text under **Settings > Privacy > Policy Guide**.
2. Keep the log only as long as you need it.
3. If you switch on a CAPTCHA, mention that service too. In some countries you need the consent of the visitor first.
4. Tell your staff that logins and changes are recorded, if your law asks for that.
5. Switch encryption on before you send backups to another company. Check whether you need a contract with that company.

## If you visit a site that uses ALASTOR

The site is run by its owner, not by the author of ALASTOR. The author has no access to it and cannot see, change or delete data about you. Please ask the owner of the site.

## When you contact the project

Reports and comments on GitHub are public, unless you use the private form for security holes. They are stored by GitHub under [its own privacy statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement).

## Changes to this page

If a new version of ALASTOR stores or sends something else, this page and the [changelog](CHANGELOG.md) say so in the same version.
