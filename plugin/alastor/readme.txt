=== ALASTOR ===
Tags: security, malware, firewall, two-factor, backup
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 8.2
Stable tag: 1.0.1
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Malware scanner, file changes, firewall, login protection, clean-up and backup. Free, with no paid version, no account and no tracking.

== Description ==

This is version 1.0. It has not yet been tried on many real sites. Use it on a test site first. You still need a backup kept somewhere else, regular updates and a good host.

ALASTOR checks your WordPress site for malware and unwanted changes, helps you keep attackers out, and helps you clean up and recover. It runs on your own server. It shows you why it reports something and how sure it is. You decide what happens next.

= Free, open source, yours to copy =

* No paid version, no locked feature, no account, no tracking and no ads.
* Use, copy, change and share it under the GPL, on any number of sites, also for clients.

A service that you connect, for example storage for backups, may have its own price.

= Is my site clean? =

<!-- feature: checkup -->
* **Full check-up.** Runs the checks one after another and lists what to do first.
<!-- /feature: checkup -->
<!-- feature: outside-scan -->
* **Outside scan.** Checks the files from the command line without starting WordPress.
<!-- /feature: outside-scan -->
* **Malware scanner.** Looks for known malicious code, hidden code and program files in the wrong place. Files are read as text and never run. Plugins and themes are also checked before they are installed or updated. At first this only reports.
* **Database check.** Looks for injected scripts in posts, comments and settings.
* **Known security holes.** Compares your versions with published lists and names the version that fixes a hole. The outside lists are off until you switch them on.
* **Warnings about your address.** Checks public warning lists. Off until you choose a service.

= What changed? =

* **File integrity.** Compares files with the official ones from WordPress.org after you allow it, and with your own saved record for the rest.
* **Activity log.** Logins, users, plugins, settings and clean-up steps.
* **Alerts.** By email, and through Slack, Microsoft Teams, Discord, Telegram or a webhook.

= How could someone come back? =

* **Ways back in.** Checks administrator accounts, scheduled tasks, plugins that load by themselves, server rules and upload folders.
* **Open doors.** Lists risky settings, with the benefit, the risk and the way to undo each change.
* **Outside view.** Looks for files that should not be public, and checks the certificate and mail records.
<!-- feature: tripwires -->
* **Tripwires.** Decoys that tell you when somebody touches one.
<!-- /feature: tripwires -->

= How do I keep them out? =

* **Firewall.** Checks requests for common attacks. It starts in monitor mode, which only records. It can also start before WordPress, off at first. Many FastCGI and FPM hosts are not suitable for that, and it was tested only on Windows with Apache.
* **Virtual patches.** Rules against attacks on some known plugin holes until you can update.
* **Updates against known holes.** Lets WordPress install such an update by itself. Off at first.
* **Update with a way back.** Shows warning signs before an update, saves the version before, looks at your main pages and the checkout, and goes back with one button.
* **Login protection.** Slows down and blocks people and programs that guess passwords.
* **Two-factor login.** With an authenticator app and recovery codes. If you allow it, also a code by email, which is weaker than an app or a passkey.
* **New accounts.** Approve accounts that visitors create. Off at first.
<!-- feature: passkeys -->
* **Passkeys.** Log in with a fingerprint, a face or a security key. Needs HTTPS.
<!-- /feature: passkeys -->
* **Live view.** Shows the requests that reach WordPress right now. Off until you start it, and it ends by itself.
* **Known devices.** See and end logins, and get an alert for a new device.
<!-- feature: session-guard -->
* **Session guard.** Notices when somebody else uses your login cookie. At first it only watches.
<!-- /feature: session-guard -->
* **Bot protection.** Limits programs that behave like attack tools.
* **Country rules and address lists.** Off until you switch them on.
* **Your Cloudflare account.** Block addresses there, with your own token.
<!-- feature: spam -->
* **Spam check.** For comments, registrations, Contact Form 7, WPForms and the account page of WooCommerce. At first it only watches.
<!-- /feature: spam -->

= What do I do if I was hacked? =

* **Incidents and guide.** Findings, evidence and next steps in one place, and a file with the facts for a specialist.
* **Clean-up.** Quarantine a file, put the official file back, or remove injected code. You see the change first, and a safe copy is saved.
* **Lockdown.** Close the login for everyone but you.
<!-- feature: incident-desk -->
* **Incident desk.** A ticket for the clean-up, with a helper you invite and final checks. ALASTOR has no staff.
<!-- /feature: incident-desk -->
* **Reports.** What was checked, found and resolved.

= Can I get my site back? =

* **Backup and restore.** Copy your database and files, check a copy, and restore from it. With encryption and your own storage if you want. You see whether harmful code was found in a backup, and can go back to the last clean one.
<!-- feature: switch -->

= Do I have to start from zero? =

* **Switch to ALASTOR.** Takes over some settings of five other security plugins, with a preview and undo.
<!-- /feature: switch -->

= Can I look after several sites? =

<!-- feature: fleet -->
* **Several sites.** One of your sites shows the state of the others. If you allow it, it also tells you when one of them does not answer. There is no server in between.
<!-- /feature: fleet -->
<!-- feature: log-export -->
* **Copy of the activity log.** Sends the log to a place that you choose.
<!-- /feature: log-export -->

= What it cannot do =

* It does not find all malware. A scan without findings does not prove that a site is clean.
* It can be wrong. That is why you see the evidence and decide.
* It works inside WordPress and cannot see the rest of your server.
* It cannot stop large floods of traffic.
* It does not replace updates, good passwords or a backup in another place.

= Privacy =

ALASTOR stores its results in your own database and on your own server. Nothing about your site is sent to the author. The logs contain user names and IP addresses. The questions below say which personal data is stored and for how long.

== External services ==

There is no ALASTOR server, and ALASTOR contacts no outside service before you allow it, enter an address or switch a function on that needs it. It can contact only the services below. The Privacy screen in the plugin shows the purpose and the last contact of each one. Every service also sees the IP address of your server. From the start, alerts go by email to the administration address of your site, through the mail function of WordPress.

= WordPress.org =

Used for the official checksums and official copies of files, so that changed files can be found and repaired. Off until you allow it in the setup or under Settings > General. Then contacted once a day by the file integrity check, by the malware scanner when a file of WordPress is too large to read, and when you open the preview of a repair. A hub of several sites also asks for the versions on its connected sites, without naming the sites. The outside scan asks only with `--online`. Sent: the version and language of WordPress, the names and versions of plugins and themes, and for a single file its name. Plugins and themes that WordPress.org does not list are left out as soon as WordPress has looked for updates once. Those whose header names another update address are always left out. Nothing about your visitors.

WordPress itself looks for updates twice a day, with or without ALASTOR. If you allowed the contact, the full check-up asks WordPress to do that once more. WordPress sends that request in its own way, which includes the address of your site, the versions of PHP and the database, and the number of users.

Hosts: api.wordpress.org, downloads.wordpress.org, core.svn.wordpress.org, plugins.svn.wordpress.org, themes.svn.wordpress.org
[Website](https://wordpress.org/), [privacy](https://wordpress.org/about/privacy/)

= The name server (DNS) of your host =

Like every program that opens an address, ALASTOR asks the name server that your server uses. It also looks up the public mail records (SPF and DMARC) of your own domain, once a week with the outside view. If you switch on the check for false search engines, it looks up the IP address of a visitor who claims to be one. The terms of your host apply.

= Slack, Microsoft Teams, Discord, Telegram and your own webhook =

Used to send you alerts. All are off until you enter an address or a token. Sent with each alert: the name and address of your site, titles, severity, file paths, user names, IP addresses and time.

Hosts: hooks.slack.com, *.api.powerplatform.com, *.logic.azure.com, *.webhook.office.com, discord.com, discordapp.com, api.telegram.org, and the address of your own webhook.

* Slack: [terms](https://slack.com/terms-of-service), [privacy](https://slack.com/trust/privacy/privacy-policy)
* Microsoft Teams: [terms](https://www.microsoft.com/servicesagreement), [privacy](https://www.microsoft.com/privacy/privacystatement)
* Discord: [terms](https://discord.com/terms), [privacy](https://discord.com/privacy)
* Telegram: [terms](https://telegram.org/tos), [privacy](https://telegram.org/privacy)

= Known security holes: WPVulnerability, OSV and CISA =

Used to find known holes. Off until you switch it on, then once a day. Until then ALASTOR compares only with a short list that comes with it, and asks nobody. Sent to WPVulnerability (www.wpvulnerability.net): the names of your plugins and themes, and the WordPress version. Sent to OSV (api.osv.dev, run by Google): the names of your plugins and themes. Sent to CISA (www.cisa.gov): nothing about your site.

* WPVulnerability: [terms of use of the data](https://www.wpvulnerability.com/license/), [privacy](https://www.wpvulnerability.com/privacy/)
* OSV: [terms](https://policies.google.com/terms), [privacy](https://policies.google.com/privacy)
* CISA: [licence of the list](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt), [privacy](https://www.cisa.gov/privacy-policy)

= Warnings about your address: Cloudflare DNS and Google =

Used to see whether your site is on a warning list. Each one is off until you switch it on, then once a day. Sent to Cloudflare DNS (security.cloudflare-dns.com): the domain of your site. Sent to Google Web Risk (webrisk.googleapis.com) or Google Safe Browsing (safebrowsing.googleapis.com): the address of your site and your own key. Google allows Safe Browsing only for sites that do not earn money.

* Cloudflare: [terms](https://www.cloudflare.com/website-terms/), [privacy](https://www.cloudflare.com/privacypolicy/)
* Google: [terms](https://policies.google.com/terms), [privacy](https://policies.google.com/privacy)

= Country data: DB-IP =

Used for country rules. Off until you switch them on, then about once a month. Host: download.db-ip.com. Sent: nothing about your site or visitors. The country is looked up on your own server. A page that a country rule blocks shows a link to DB-IP, because its licence asks for that. [Terms](https://db-ip.com/tos.php), [privacy](https://db-ip.com/privacy.php)

= Network data: IPtoASN =

Used to work out the network of an address, for the session guard and rules for networks. Off until you switch it on, then about every two weeks. Host: iptoasn.com. Sent: nothing about your site or visitors. The network is looked up on your own server. The list is in the public domain. [Website](https://iptoasn.com/)

= Public address lists: Spamhaus, CINS Army, Tor and AbuseIPDB =

Each list is off until you switch it on. Spamhaus (www.spamhaus.org), CINS Army (cinsscore.com) and AbuseIPDB (api.abuseipdb.com) once a day, Tor (check.torproject.org) every 6 hours. Sent: nothing about your site or visitors. AbuseIPDB also gets your own key.

* Spamhaus: [terms](https://www.spamhaus.org/blocklists/drop-fair-use-policy/), [privacy](https://www.spamhaus.org/privacy-notice/)
* CINS Army: [website](https://cinsscore.com/). It has no separate page with terms for the list.
* Tor: [licence of the list](https://metrics.torproject.org/collector.html), [privacy](https://www.torproject.org/about/privacy_policy/)
* AbuseIPDB: [terms](https://www.abuseipdb.com/legal), [privacy](https://www.abuseipdb.com/privacy)

= Address ranges of Jetpack =

Used so that automatic bans never cut the connection of Jetpack. Contacted about once a week, only while Jetpack is connected and the firewall or a tripwire bans addresses by itself. Host: jetpack.com. Sent: nothing about your site or visitors. [Terms](https://wordpress.com/tos/), [privacy](https://automattic.com/privacy/)

= Leaked passwords: Have I Been Pwned =

Used to refuse passwords from known leaks. Off until you switch it on. Host: api.pwnedpasswords.com. Contacted when somebody logs in or sets a password. Sent: the first 5 characters of a hash of the password, never the password or the user name. [Terms](https://haveibeenpwned.com/TermsOfUse), [privacy](https://haveibeenpwned.com/Privacy)

= CAPTCHA: Cloudflare Turnstile or hCaptcha =

Used on the login page. Off until you choose one and enter your own key. The browser of everybody who opens the login page loads a script from the service, which sees the IP address and details of the browser. Your server sends the IP address and the answer to the test. Hosts: challenges.cloudflare.com, or js.hcaptcha.com and api.hcaptcha.com.

* Turnstile: [terms](https://www.cloudflare.com/website-terms/), [privacy](https://www.cloudflare.com/turnstile-privacy-policy/)
* hCaptcha: [terms](https://www.hcaptcha.com/terms), [privacy](https://www.hcaptcha.com/privacy)

= Your Cloudflare account =

Used only after you enter your own token. Host: api.cloudflare.com. Sent: your token, the changes you make, and the IP addresses to block. Contacted when you connect, read or change something there, when "under attack" mode ends by itself, and every 15 minutes if a blocked address has to be added or removed. [Terms](https://www.cloudflare.com/terms/), [privacy](https://www.cloudflare.com/privacypolicy/)

= Download of new rules =

No address is set, so nothing is contacted. If a later version of ALASTOR brings one, or you enter an address and a key in wp-config.php, it stays off until you switch it on under Rule updates. Then once a day. A downloaded pack waits three days or for your decision before it is used. Sent: nothing about your site or its visitors. As with any web request, the other server sees the IP address of yours. If the address is on GitHub, the hosts are github.com and release-assets.githubusercontent.com. [Terms](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service), [privacy](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement)

<!-- feature: fleet -->
= Your other sites, if this site is a hub =

If the owner of the hub switches it on and the owner of a connected site allows it, the hub opens the home page of that site up to every 15 minutes. It sends no data about the site or its visitors. It keeps the time, the status number and the end of the certificate for 30 days.

<!-- /feature: fleet -->
= Your own backup storage =

Used only when you choose a storage in the backup settings (S3, SFTP or FTPS). Sent: the backup files, which contain your database and your files. Without encryption, nothing is sent until you confirm that the backups may leave unencrypted. You choose the provider, and its terms and privacy policy apply.

<!-- feature: fleet -->
= Your own other sites =

Nothing is contacted until you connect a site. If you connect this site to a hub of yours, it reports there every 15 minutes. Sent: the address and versions of this site, open findings with title and place, plugins and themes, known holes, times of checks and backup, protection settings, and, if you allow it, names, sizes and checksums of code files. Both sites are yours, so no other company is involved.

<!-- /feature: fleet -->
<!-- feature: log-export -->
= The place for your log copies =

Used only when you add a place: a site of yours, a mailbox, a webhook, a syslog server, Slack, Discord, Microsoft Teams or S3 storage. Sent: the entries of the activity log. User names are left out and IP addresses are shortened unless you choose otherwise. You choose the place, and its terms and privacy policy apply.

<!-- /feature: log-export -->
== Installation ==

1. In WordPress, go to Plugins > Add New Plugin > Upload Plugin and choose `alastor.zip`.
2. Select Install Now, then Activate.
3. Open ALASTOR in the menu and run the first scan.
4. Before you switch on blocking or two-factor login, read "I am locked out. What now?" below.

ALASTOR needs WordPress 6.5 and PHP 8.2 or newer, with the sodium extension. If WordPress or PHP is too old, ALASTOR does not start and tells you why. Diagnostics shows whether the sodium extension is there.

== Frequently Asked Questions ==

= Is it really free? =

Yes. There is no paid version, no trial, and no limit on scans or sites.

= I am locked out. What now? =

You have several ways back in:

1. Open `wp-login.php?alastor_recovery=1` on your site and enter the email address of your administrator account. ALASTOR sends a link that works once and for 30 minutes. It lifts the block. You still log in with your password and your second step.
2. If you lost your phone, or the email with the code does not arrive, use one of your recovery codes.
3. If you have WP-CLI, run `wp alastor unlock` or `wp alastor recovery-link`.
4. If nothing else works, add this line to `wp-config.php`, above the line that says "stop editing": `define( 'ALASTOR_DISABLE', true );`. All protection stops, and you can log in with your password. Remove the line when you are done.

= Which personal data does ALASTOR store? =

All of it stays on your server, unless you set up one of the services above. The times are those at the start. You can change most of them.

* Activity log: user name, IP address and what was done. 90 days.
* Login log: user name, IP address, browser and result. 30 days. Known devices of each user: one year after the last login.
* Two-factor login: the encrypted secret and hashes of codes. Code by email: a keyed hash for up to 20 minutes and a count of messages for a week. Passkeys: public key, name and last IP address.
* Firewall: IP address, page, browser and a short part of the suspicious text of requests that matched a rule. 30 days. With the start before WordPress, a closed file also holds the blocked addresses, the addresses of signed-in administrators and a fingerprint of each open sign-in of people who may write posts, until you switch it off.
* Blocked addresses: until a week after the block ends, in your Cloudflare account 30 days after it was lifted. Addresses of administrators who are logged in: 12 hours. Addresses of visitors who claim to be a search engine, if you check them: 7 days.
* Live view, while it is on: page, shortened IP address and name of the browser. At most 24 hours.
* New accounts: a mark on an account that waits or was refused, until you decide.
* Country rules, address lists and networks: IP address, country and page. 14 days. A keyed hash of the address of a user who confirmed a login by email: 30 days. Tripwires: IP address, browser and decoy. 90 days.
* Session guard: browser, IP address, country and network of a session until it ends. Unusual ones 30 days.
* Spam check: reasons and keyed hashes of texts and allowed email addresses. 60 days, allowed ones until you remove them.
* Administrators: name, email address and role, until ALASTOR is deleted with its data.
* Incidents and tickets: names of the people who worked on them, and name, email address, IP address and browser of a helper you invite. Until you delete them, IP address and browser of a helper 90 days.
* On a site that keeps log copies of your other sites: their entries. 365 days.
* Findings, reports and settings taken over from another plugin can name accounts and addresses. Backups and safe copies hold everything that the original held.

The export and erase tools of WordPress cover the records of a user account in the main logs, not every record in this list. The Privacy screen names the details.

= Can the start before WordPress break my site? =

It changes a settings file of your server, so it is a risk, and it is off at first. ALASTOR tests your server before, writes no line that counts without its file, and takes the change back if you do not confirm it within 15 minutes. It refuses on nginx, on LiteSpeed, on a WordPress network, and on FastCGI and FPM hosts that keep such settings in memory. Many hosts do. It was tested only on Windows with Apache. Way back: delete `alastor-start.php` over FTP.

= Is a code by email as good as an app? =

No. Whoever can open your mailbox can read the code and also reset your password. It helps against people who only know the password. Use an app or a passkey when you can.

= Will it slow down my site? =

Every plugin takes some time. On a page that a visitor who is not signed in only reads, the parts of ALASTOR that this page does not need wait until something uses them. Scans work in short steps with a limit on time and memory. How much you notice depends on your server.

= Will it block my customers? =

It could, as every firewall can. Start in monitor mode, place a test order, look at what would have been blocked, and then decide. After a week without a wrong hit ALASTOR suggests switching blocking on. It never does that by itself.

= Can I use it together with another security plugin? =

You can, but do not let two plugins do the same job. Switch the firewall or the login protection off in one of them.

= My site is behind a proxy or a CDN. =

Enter the addresses of the proxy under Settings > General in ALASTOR. Otherwise all visitors seem to come from one address.

= A finding is wrong. What do I do? =

Open the finding, read the evidence, and dismiss it with a reason. ALASTOR remembers that. If you are not sure, ask the developer of the plugin or theme before you delete a file.

= Does it work on multisite? =

Only super admins can manage ALASTOR on a network.

= What happens to my data when I delete the plugin? =

It stays, unless you chose under Settings > General that it should be removed. Deactivating keeps your settings, findings, logs, safe copies and backups. It removes only its own helpers: the early start of the firewall, the lines of the start before WordPress and the decoys of the tripwires.

= Which files and folders does ALASTOR write? =

* One folder with safe copies and backups, with a random name. It lies outside the web folder where the server allows that, or else in `wp-content`, closed to visitors. The uploads folder is not used for safe copies, because its files can be opened by everybody.
<!-- feature: tripwires -->
* One decoy folder with a random name in `wp-content`, as long as the tripwire for files is on. It holds made-up data.
<!-- /feature: tripwires -->
* A test file with a random name for a moment, when a check has to see how your server treats such files: in the folder for safe copies, or in the uploads folder to see whether programs can run there. It only prints a word or a sum and is deleted at once.
* `.maintenance` in the WordPress folder while you restore a backup.
* `wp-content/mu-plugins/alastor-firewall.php`, only when you switch on the early start of the firewall.
* `alastor-start.php` and a few lines in `.htaccess` or `.user.ini`, all in the folder of WordPress, and a closed file with a copy of the firewall lists in `wp-content`. Only when you switch on the start before WordPress. The lines are removed when you switch it off or deactivate the plugin. On servers that keep PHP settings in memory, `alastor-start.php` can stay behind. It then does nothing, and you can delete it.
* `wp-config.php` and `.htaccess`, only when you confirm a change. You see it first, a copy is saved, and you can undo it. The change stays when you deactivate the plugin. It is undone if you chose that your data is removed when you delete it.
* Files that you choose to repair, restore or remove, after a preview.

ALASTOR writes nothing into its own folder.

= Where is the source code? =

The PHP code is in the plugin. The source of the admin screens is in the folder `admin/src`. To build them, run `npm ci` and `npm run build`.

= Is ALASTOR connected with WordPress or with other products of a similar name? =

No. WordPress is a trademark of the WordPress Foundation. ALASTOR is an independent project.

== Changelog ==

= 1.0.1 =
* The malware scanner no longer reports a normal helper that reads form fields as "Calls a function named by a visitor".
* The malware scanner finds harmful code behind the short form "a ?: b".
* No warning about email on the overview when WordPress runs on your own computer.
* A button for dark and light mode at the top of every ALASTOR screen.

= 1.0.0 =
* First release: checks, firewall and login protection, clean-up, reports and backup.
<!-- feature: passkeys -->
* Passkeys.
<!-- /feature: passkeys -->
<!-- feature: tripwires -->
* Tripwires.
<!-- /feature: tripwires -->
<!-- feature: switch -->
* Take over settings from another security plugin.
<!-- /feature: switch -->
<!-- feature: outside-scan -->
* Outside scan from the command line.
<!-- /feature: outside-scan -->
<!-- feature: checkup -->
* Full check-up.
<!-- /feature: checkup -->
<!-- feature: spam -->
* Spam check.
<!-- /feature: spam -->

== Upgrade Notice ==

= 1.0.1 =
Removes a false alarm of the malware scanner.

= 1.0.0 =
First release.
