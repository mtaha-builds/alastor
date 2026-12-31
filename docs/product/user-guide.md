# ALASTOR user guide

This guide is for the person who runs the site. You do not need to know how to program.

**Were you hacked just now?** Go straight to [I was hacked](#i-was-hacked).
**Locked out?** Go to [Every way back in](recovery.md).

- [The first day](#the-first-day)
- [The overview](#the-overview)
- [Findings](#findings)
- [Is my site clean?](#is-my-site-clean)
- [What changed?](#what-changed)
- [How could someone come back?](#how-could-someone-come-back)
- [How do I keep them out?](#how-do-i-keep-them-out)
- [I was hacked](#i-was-hacked)
- [Backups](#backups)
- [Alerts and summaries](#alerts-and-summaries)
- [Settings](#settings)
- [Commands for WP-CLI](#commands-for-wp-cli)
- [Remove ALASTOR](#remove-alastor)
- [Words used in ALASTOR](#words-used-in-alastor)

## The first day

Take about half an hour. The order matters: first look, then lock.

1. **Read [the recovery page](recovery.md).** Know how to get back in before you lock anything.
2. **Make a backup.** Use ALASTOR, your host or another tool. Keep one copy away from the web server.
3. **Run the first scan.** It can take a while on a large site. You can close the browser.
4. **Look at the findings**, the most serious first. Do not delete anything yet. See [Findings](#findings).
5. **Install the updates** for WordPress, plugins and themes. Old versions with known holes are a common way in.
6. **Save a record of your files** once you believe the site is clean. ALASTOR compares with it later.
7. **Leave the firewall in monitor mode for a week.** Place a test order, send your contact form, and look at what would have been blocked.
8. **Switch on two-factor login** for your own account, and keep the recovery codes in a safe place.
9. **Send a test alert** to be sure that emails arrive.

After that, ALASTOR needs about five minutes of your time a week: read the summary, look at new findings, install updates.

## The overview

The first screen has two sides.

- **What happened** shows findings, changed files and blocked requests.
- **Where someone could get in** shows open doors, parts with known holes, possible back doors.

Under them you see what to do next. ALASTOR gives no score. A number such as 87 out of 100 would sound exact and mean little.

Look at the times as well. A check from last month says nothing about today. If a check has not run, ALASTOR says so and does not call the site clean.

## Findings

A finding is something that needs a look. It is not proof of an attack.

Each finding answers two different questions:

- **How serious would it be?** Critical, high, medium, low or info.
- **How sure is ALASTOR?** Confirmed, high, medium or low.

"Critical, low confidence" means: probably harmless, but check it, because it would be bad if it were true.

### Read a finding

1. **What:** the file, account, setting or request.
2. **Why:** the reason ALASTOR reports it.
3. **Evidence:** the lines or values. Passwords and keys are hidden.
4. **Limits:** what the check could not see.
5. **What to do:** the advice, and the actions that ALASTOR can do for you.

### Decide

| You think | Do this |
|---|---|
| It is harmless | Dismiss it and write down why. You can let the dismissal end after some time |
| I am not sure | Mark it as being looked into. Ask the developer of the plugin or theme, or your host |
| It is bad | Open [I was hacked](#i-was-hacked) before you delete anything |
| It is fixed | Run the check again. ALASTOR closes the finding when it no longer sees the problem |

If a problem comes back after it was solved, ALASTOR opens the finding again and counts how often it returned. Take that seriously. It often means that a back door is still open.

### Common false alarms

- Paid plugins that hide their code to protect it.
- Cache plugins that write program files.
- Backup and file manager plugins that can run commands.
- Your own changes, or those of your developer.

## Is my site clean?

<!-- feature: checkup -->
### Full check-up

One button runs the checks one after another and lists what to do first. It also runs once a week by itself. A check that did not run is shown as not run, never as fine. [How it works](checkup.md)
<!-- /feature: checkup -->

<!-- feature: outside-scan -->
### Outside scan

Checks the files from the command line, without starting WordPress. You need a terminal on the server. [How it works](outside-scan.md)
<!-- /feature: outside-scan -->

<!-- feature: scanner -->
### Malware scanner

The scanner reads files as text and compares them with its rules. It never runs them.

- **Quick scan:** the places that are attacked most.
- **Full scan:** all files that ALASTOR can read.

Scans can run on a schedule. You can pause, continue or stop them. If the server stops in the middle, the scan goes on from the same point.

After a scan, look at the number of files that were **not** scanned, for example because they were too large or could not be read. ALASTOR lists them. They are not clean, they are unknown.

You can leave out folders, for example a large archive. Leave out as little as possible, because attackers like folders that nobody looks at.

### A plugin was stopped

ALASTOR also looks at plugins and themes before WordPress installs or updates them. At first it only reports. It stops a package only when you chose **Stop** in the settings of the scanner, and only for a clear sign of malware.

Open **Malware scanner**. Look at the reasons in the list of checked plugins and themes. If you know the author and trust the file, choose **Allow once** and install the package again within one hour. The permission counts only for exactly the same files. If you are not sure, get the plugin from WordPress.org or from its author.

A wrong alarm can also stop a security update. Language packs, WordPress itself, files copied by FTP and plugins with an installer of their own are not checked before the installation. One package is checked for about 15 seconds at most. If that is not enough, ALASTOR says that it read only a part, and the package is installed when nothing was found there.
<!-- /feature: scanner -->

<!-- feature: database -->
### Database check

Injected scripts and links often sit in posts, widgets or settings and not in files. This check looks for them. It only reads. A repair is a separate step that you have to approve.

Normal content can look suspicious here too, for example a tracking code or a video that you added yourself.
<!-- /feature: database -->

<!-- feature: vulnerabilities -->
### Known security holes

ALASTOR compares the versions on your site with published lists of known holes. This check is off until you switch it on under **Vulnerabilities**. For each match you see where the information comes from, which versions are affected, and which version fixes it.

- **There is an update:** make a backup, then install it.
- **There is no update:** switch the plugin off and look for another one, above all if it has been removed from WordPress.org.
- **You cannot update now:** see whether ALASTOR has a [virtual patch](#virtual-patches), and plan the update.

Before you switch it on, ALASTOR compares only with a short list that comes with the plugin or with a rule pack. This asks nobody. The same list helps later, when a service cannot be reached or a name is private. A plugin that is not in this list still counts as "Not checked".

Not every hole is on a public list. Paid plugins are often missing.

**Updates by themselves.** Under **Vulnerabilities > Settings** you can let WordPress install an update when it closes a known hole: only holes used in real attacks, or also those of high severity. This is off at first, because an update can change how a page looks. Switch on "Save what an update replaces" in the backup settings before you use it. WordPress goes back by itself when an active plugin stops the site (WordPress 6.6 and newer), but not for themes or plugins that are not active, and not when a page only looks wrong. Look at your site after such an update.

**Before an update.** **Vulnerabilities > Updates** lists the updates that wait, with what the site knows about each: a big version step, a needed PHP or WordPress version, whether it is marked as tested with your WordPress and WooCommerce, whether your shop uses it, files changed by hand, the age of your last backup and the free space. The answer is **No warning signs**, **Look before you update** or **Update soon: this closes a known hole**. None of them promises that nothing goes wrong. The same answer stands on the Plugins and Updates pages of WordPress.

**Update with a copy.** ALASTOR saves the files of the version before, and the database if you choose it. It opens the front page, the login, a post, and with WooCommerce a product, the shop, the cart and the checkout, with one product in the cart of a visitor who does not exist. Then WordPress installs the update, and ALASTOR opens the same pages again. No order is placed. If a page stops working, if the checkout form is missing or if a payment method is gone, ALASTOR says so and sends an alert. If a page could not be checked, ALASTOR names it and does not call the update checked. This is always so for the checkout of a shop without a simple product that has a price and is in stock. The admin area is opened only up to the login. Try an order yourself after an update of your shop: ALASTOR does not test paying.

**Go back to the version before.** Each update with a copy has this button. It puts the files back and removes files that only the newer version had. Then ALASTOR compares every file with the copy and names those that differ. If the session guard asks for confirmations, it asks here too, because an old version can have a known hole. The database stays as it is. Some plugins change their tables during an update, and then the version before may complain. If you saved the database too, you can restore it under **Backups**, but orders, comments and posts since then are lost. The version before can have a known hole; ALASTOR names it if it knows one. Go back only until you know the cause, then update. If the login or the admin area no longer opens after an update with a copy, ALASTOR goes back by itself.

Copies are kept for 30 days and up to 2,000 MB. You can change both on the same page. The numbers in the backup settings do not count for these copies. You can also switch on the check for updates you make in the usual way and for automatic ones. Such an update has a way back only when "Save what an update replaces" is on in the backup settings.

While such an update waits, the Plugins page of WordPress shows "Auto-updates enabled" for that plugin without a link to switch it off. Use the setting in ALASTOR.

On a multisite network, WordPress installs updates only from the main site. Set it there.
<!-- /feature: vulnerabilities -->

<!-- feature: reputation -->
### Warnings about your address

Search engines and browsers keep lists of dangerous sites. If your site is on one, visitors see a warning before they see your shop.

ALASTOR can check such lists under **Site reputation**. It is off until you choose a service. If your address is listed: clean the site first, then ask the owner of the list for a new check. ALASTOR cannot remove the entry for you.
<!-- /feature: reputation -->

## What changed?

<!-- feature: integrity -->
### File integrity

ALASTOR compares your files in two ways:

1. **With the official checksums.** A checksum is a kind of fingerprint of a file. WordPress.org publishes them for WordPress and for plugins in its directory. For themes from WordPress.org, ALASTOR compares with the official package. If yours differs, the file was changed.
2. **With your own record.** For paid plugins and themes, your own code and other files, ALASTOR saves the fingerprints of today and compares with them later.

Your own record only shows what changed **since then**. If the site was already infected on that day, the malware is part of the record. Save it only when you believe that the site is clean.

The main folder is different, because ALASTOR knows which PHP files WordPress has there. The first check lists every other PHP file that lies directly in it. Accept the ones you know. Files in folders beside WordPress become part of the record without such a list.

A new plugin or theme without official checksums gives one message. It names up to 10 of its PHP files and says how many more there are.

An unknown PHP file that holds only comments does nothing. In WordPress, and in plugins and themes with official files, it is still listed, with the level low. If code is added later, the level rises. An `index.php` that only keeps a folder of a plugin or theme from being listed, and translation files, are shown as minor differences.

A theme that came with WordPress can differ a little from the same version in the theme directory. Both are official, so ALASTOR accepts both.

| ALASTOR says | It means |
|---|---|
| Changed | The content differs |
| New | The file was not there before, or is not part of the official version |
| Missing | The file should be there and is not |
| Unverifiable | There is nothing to compare with. This is not the same as clean |

Many changes at once after an update are normal. A changed file on a day when nobody worked on the site is not.

For files that you let ALASTOR watch, it keeps an encrypted copy to show the changed lines. These copies appear under **Quarantine** as "For comparison". You cannot delete them there, because the check would lose what it compares with. They go when the file is no longer watched or when you save a new record.
<!-- /feature: integrity -->

<!-- feature: activity -->
### Activity log

Who did what, when, and from which address. Use it to answer questions such as "Who created this administrator?" You can search, filter and export it as CSV or JSON. The buttons above the list show only logins, file changes, plugins and updates, users, or settings. An update shows the old and the new version.

Each file check that saw a change writes one entry with the number of files and the first names. The entry leads to the full list.

ALASTOR seals the entries every hour and checks the seal once a week. If somebody changed or deleted entries in the database, the check shows it. The seal cannot stop a change, and an attacker with full control of the server could get around it.

The log contains usernames and IP addresses. Keep it only as long as you need it. The standard is 90 days.
<!-- /feature: activity -->

<!-- feature: log-export -->
### Log copies

An intruder often deletes the traces. Under **Log copies** you can keep a copy of the activity log outside the site and compare the two. [How it works](log-export.md)
<!-- /feature: log-export -->

## How could someone come back?

<!-- feature: persistence -->
### Ways back in

Open **Return paths**. After a break-in, attackers often leave a second door open. ALASTOR goes through the places in WordPress where that is possible:

- administrator accounts, and accounts with more rights than usual
- application passwords
- scheduled tasks
- plugins that load by themselves (must-use plugins and drop-ins)
- settings that load code or change addresses
- rules in `.htaccess`
- program files in upload folders
- scripts from other websites in settings and widgets. The first check only makes a list. A new address after that is shown as information, because statistics, chat and payment services work the same way

Go through the list and ask of each entry: do I know this? A name that looks official proves nothing.

ALASTOR cannot see scheduled tasks of the server itself, other sites in the same hosting account, or your FTP accounts. Look at those in your hosting panel.
<!-- /feature: persistence -->

<!-- feature: hardening -->
### Open doors

This is a list of settings that make a site easier or harder to attack. Each entry says what the change helps against, what it could break, and how to undo it.

Change one thing at a time and look at your site after each change. Not every open item is a fault. An app may need XML-RPC, for example.
<!-- /feature: hardening -->

<!-- feature: exposure -->
### Outside view

ALASTOR looks at your site from your own server as a stranger would: files that should not be public, the certificate, the records that protect your email, and pages that only search engines get to see. A block at another place can stay unseen.
<!-- /feature: exposure -->

<!-- feature: tripwires -->
### Tripwires

Decoys that nobody has a reason to touch. If somebody touches one, ALASTOR tells you. At first it only reports and blocks nobody. [How they work](tripwires.md)
<!-- /feature: tripwires -->

## How do I keep them out?

<!-- feature: firewall -->
### Firewall

The firewall checks requests that reach WordPress.

1. Start in **monitor mode**. ALASTOR writes down what it would block and blocks nothing.
2. Use the site as a customer would: search, fill the cart, pay, log in, send the form.
3. Look at the list. If a normal request is on it, make an exception for that rule and that address.
4. Switch **blocking** on when the list looks right. After a week without a wrong hit ALASTOR suggests this step on the firewall page and on the overview. It never switches by itself, and you can put the suggestion away.

A normal text that only quotes a line of PHP or SQL, for example a question in a contact form, is written down but not refused. Quoted code that could do harm is still refused, so some questions of programmers are stopped. Make an exception for that form if you need one.

You can allow or block single addresses. Be careful with whole ranges.

The firewall sees only requests that reach WordPress. Pictures and pages that a cache delivers directly do not pass through it.

### Start before WordPress

Normally the firewall starts inside WordPress. It cannot see a program file that somebody opens directly, for example one in the folder of a plugin. With this option PHP asks the firewall first.

It is off at the start, because it changes a settings file of your server. Find it under **Firewall > Settings**.

1. Make a backup and have your FTP access ready.
2. Click **Test and switch on**. ALASTOR tries the change in a folder of its own. If your server is not suitable, it says why and changes nothing.
3. A trial run of 15 minutes begins. Open your site, send a form, visit the shop, log in.
4. Click **Keep it**. If you do nothing, everything is taken back.

**If your site should not open:** delete the file `alastor-start.php` in the main folder over FTP. Then nothing starts early any more. If your PHP runs as FastCGI, first delete the lines from `BEGIN ALASTOR EARLY` to `END ALASTOR EARLY` in `.user.ini` and `.htaccess`, wait 5 minutes, then delete the file.

**Where it does not work.** ALASTOR refuses on nginx, on LiteSpeed, on a WordPress network and on managed hosts that it knows. So far this option was tested only on Windows with Apache, not on Linux and not at a real host.

Many hosts run PHP as FastCGI or FPM and keep such settings in memory for some minutes. ALASTOR refuses there too. If the start file vanished suddenly, the site could be down for that time. If you accept that risk, add `define( 'ALASTOR_EARLY_FASTCGI', true );` to `wp-config.php`. Before you put back an old copy of such a site or move it, switch the option off and wait 10 minutes.

On some servers it covers only the main folder. The screen says so.
<!-- /feature: firewall -->

<!-- feature: virtual-patches -->
### Virtual patches

A virtual patch stops the known attack on one hole in one plugin. It works while an affected version is active. When you have updated, it sleeps.

There are 46 patches, for 33 plugins and one theme. Most holes have none. You find the list under **Firewall > Rules > All virtual patches**. Update the plugin anyway: only the update closes the hole.

- **At the start the patches only record,** like the rest of the firewall. To let them block while the firewall still records, switch on **Firewall > Settings > Virtual patches block even while the firewall only records**.
- **Side effects.** Some patches switch off a small function of the plugin until you update. The rules page says which one, and you can set each patch to *Only record* or *Off*.
- **Two patches need the early start** (Post SMTP before 3.6.1 and WP Fastest Cache before 1.2.2). These holes open before the firewall normally starts. ALASTOR tells you when this is the case on your site.
- Administrators are not checked.
<!-- /feature: virtual-patches -->

<!-- feature: login -->
### Login protection

After several wrong passwords, ALASTOR makes the visitor wait, and then blocks for a while. The address of an administrator who is logged in is not blocked automatically.

In a shop or office, everybody may share one IP address. If a colleague types the wrong password several times, others can be blocked too. Allow the address of your office if that happens, but only if it is a fixed one.
<!-- /feature: login -->

<!-- feature: two-factor -->
### Two-factor login

A stolen password is then no longer enough.

1. Install an authenticator app on your phone. Any app that supports the common six-digit codes works.
2. In ALASTOR, open **Login security** and choose two-factor login for your account.
3. Scan the picture and enter the code.
4. Save the recovery codes in a password manager or on paper.

The code depends on the time. If your codes are refused, check that the clock of your phone sets itself automatically.

**No app?** Under **Login security** you can allow a code by email, for everybody except administrators or for all. The code has eight digits and works for 10 minutes. This is weaker than an app or a passkey: anyone who can open the mailbox can read the code and also reset the password. It does stop people who only know the password. Save the recovery codes, because you need them when an email does not arrive. If you do not allow it any more, people who already use it keep it until they change to an app.
<!-- /feature: two-factor -->

<!-- feature: approval -->
### New accounts

If visitors can create accounts on your site, you can look at each account before its first login. Open **New accounts** and select **Switch on**. Accounts that exist already are not affected, and accounts that you create yourself never wait. In a WooCommerce shop, accounts made during a purchase do not wait. Switching this off opens the accounts that wait or were refused, so delete the ones you do not want first. It is not available in a WordPress network.
<!-- /feature: approval -->

<!-- feature: live -->
### Live view

See which requests reach WordPress, how long they take and what the answer is. It is off until you start it, ends after the time you choose, and then deletes its records. It does not see pictures, styles or pages from a cache. While it is on, mention it in your privacy policy; ALASTOR shows a text for this under Privacy.
<!-- /feature: live -->

<!-- feature: passkeys -->
### Passkeys

With a passkey you log in by fingerprint, face or security key. It works only on the real address of your site, so a fake login page cannot use it. Your site needs HTTPS.

Add a second passkey on another device, so that you are not stuck if one breaks.
<!-- /feature: passkeys -->

<!-- feature: devices -->
### Logins and known devices

See where your account is logged in and end logins that you do not know. If you see one: log out all devices, change your password, and check the activity log.

A "new device" alert also appears after you clear your cookies or use another browser.
<!-- /feature: devices -->

<!-- feature: session-guard -->
### Session guard and networks

Whoever copies your login cookie is logged in as you. The session guard notices when a session suddenly looks different, and can ask for the password again. At first it only watches. [How it works](session-guard.md)
<!-- /feature: session-guard -->

<!-- feature: bots -->
### Bot protection

Limits programs that send many requests in a short time or behave like attack tools. Check afterwards that your payment service, your search engine traffic and your uptime monitor still get through.
<!-- /feature: bots -->

<!-- feature: countries -->
### Country rules

Open **Countries and lists**. Block countries for the whole site or only for the login. Think before you block:

- Customers travel.
- Payment services and search engines come from other countries.
- The country of an IP address is an estimate.
- An attacker can use a VPN.

Blocking the login only is often enough. Do not block the country that you are in.
<!-- /feature: countries -->

<!-- feature: threat-lists -->
### Public address lists

In **Countries and lists** you can also compare visitors with public lists of attacker addresses. Each list is off until you switch it on. A list can contain an innocent address, so watch first.
<!-- /feature: threat-lists -->

<!-- feature: edge -->
### Your Cloudflare account

Under **Network protection** you can enter a token of your own Cloudflare account. ALASTOR can then switch on "under attack" mode and block addresses there.
<!-- /feature: edge -->

<!-- feature: spam -->
### Spam check

Looks at comments, registrations, and forms of Contact Form 7, WPForms and the account page of WooCommerce on your own server. At first it only watches. ALASTOR deletes no comment. Other forms are not checked by themselves. [How it decides](spam.md)
<!-- /feature: spam -->

## I was hacked

Stay calm. Work in this order. The biggest mistake is to delete things too early.

1. **Do not delete anything yet.** You need the traces to find out how they got in.
2. **Tell your host.** Many hosts help, and they can see things that a plugin cannot.
3. **Make a backup of the site as it is now** and name it "infected". Never restore it on a live site.
4. **Close the shop for a while** if visitors are sent to other sites, or if payments may be affected.
5. **Change your passwords** from a computer that you trust: hosting, email, WordPress, database, FTP. Do it again after the clean-up.
6. **Run a full scan**, the file integrity check and the check for ways back in.

<!-- feature: incidents -->
7. **Open an incident in ALASTOR.** It collects the findings, the evidence and the order of events. Write down what you do.
<!-- /feature: incidents -->

<!-- feature: lockdown -->
   If somebody may still be using a stolen account, switch on the **lockdown**. Everyone except you is logged out and cannot log in again until you end it. Visitors can still see your pages, but customers cannot log in, so end it as soon as you can.
<!-- /feature: lockdown -->

<!-- feature: cleanup -->
8. **Clean.** For each finding, ALASTOR offers what is possible:
   - **Put the expected version back** replaces the file with the official one or with your saved copy. **Remove injected code** takes out one exact block. ALASTOR shows the button that fits the finding. You see every changed line first.
   - **Move to quarantine** stores the file encrypted, where it cannot run, and removes it from the site.

   A safe copy is made before each step. ALASTOR also keeps the evidence before every action on a finding, not only these two: what was found, what the object looked like, and a copy of the file up to 10 MB. If the evidence cannot be saved, nothing is changed. Under **Quarantine** you can delete copies that you no longer need. The copies that the file check compares watched files with cannot be deleted there: they go when a file is no longer watched or its saved state is replaced. Calling something fine ("Accept") changes nothing on the site, so nothing is kept for it. Afterwards ALASTOR opens your home page and login page, and takes the change back if one of them stopped working. Then open your shop yourself and place a test order.

   After a step that solved a finding, ALASTOR starts a **return watch**. It looks at the same place again after 1 hour, 1 day and 7 days, and reports it when something came back. The times count from the last clean-up. Follow it under **Incidents > Return watch**. It needs the background tasks of WordPress, and it looks only at the places that were cleaned, not at the whole site.

   ALASTOR never moves `wp-config.php` and never removes files that WordPress needs to run. Repair `wp-config.php` by hand or ask your host.
<!-- /feature: cleanup -->

9. **Update everything**, and delete plugins and themes that you do not use.
10. **Close the way in.** Remove unknown administrators, application passwords and tasks.
11. **Scan again**, on the same day, the next day and after a week. If something returns, a door is still open.
12. **Tell the people you have to tell.** If customer data may have been read, the law in many countries requires you to report it within a short time. Ask a lawyer or your data protection authority.

**Get professional help** if the problem returns, if payments or customer data are involved, or if you are not sure. Hand over the report and the "infected" backup.

An older backup can be faster than cleaning. It must be from before the attack, and you still have to close the hole, or it will happen again. See [Backups](#backups).

<!-- feature: incident-desk -->
### Incident desk

A ticket keeps the work in order: a record of the state before and after you clean, tasks, access for a helper you trust, a list of final checks and a statement. While a ticket about a hacked site has no record, the repair buttons of ALASTOR wait. [How it works](incident-desk.md)
<!-- /feature: incident-desk -->

<!-- feature: reports -->
### Reports

A report covers up to one year. It shows which checks ran, what they found, what was resolved and what is still open. Save it as a web page that you can print, or as CSV or JSON. You can add your own name, a note and a logo, and have a report sent every week or month.

Read it before you send it. The list of events leaves out usernames and visitor addresses, but a finding can still name a file or an account.
<!-- /feature: reports -->

## Backups

<!-- feature: backups -->
### Make one

Choose the database, the files or both, and start. You can set a schedule and how many copies are kept. Without a schedule, the page **Backups** and the setup suggest one, with the size of a backup and the free space. Nothing runs until you choose **Every week** or **Every day**. A full disk can stop your site.

On some managed hosts, such as WordPress.com, PHP cannot write into the WordPress folder. A restore could not finish there, so ALASTOR makes no backups and says so. Use the backups of your host. On a server that ignores `.htaccess`, for example nginx, ALASTOR makes a backup inside the web folder only with encryption. Once a day it also tests whether a file in its folder can be opened from the web. If the test gets no clear answer, the backup settings say so. Keep encryption on then.

A backup consists of ordinary `.tar.gz` and `.sql.gz` files, unless you encrypt it. Your host or a developer can open them without ALASTOR.

A backup contains everything, customer data and passwords in scrambled form included. Switch on encryption if it leaves your server. Then store the passphrase somewhere other than the site. Nobody can open the backup without it, the author of ALASTOR included.

### Keep one somewhere else

A backup on the web server is lost together with the server, and an attacker can delete it. Download a copy regularly.

<!-- feature: backup-storage -->
ALASTOR can also send copies to your own storage over S3, SFTP or FTPS. Enter the access data, then select **Test**. ALASTOR writes a small file, reads it back and deletes it. Create a separate account for this that can reach nothing else. The provider may charge for the space.

ALASTOR checks the certificate of the storage, and refuses an address inside a private network. Two lines in `wp-config.php` change that for a storage of your own, for example a NAS in the same network:

```php
define( 'ALASTOR_BACKUP_PRIVATE_HOST', true );             // allows an address in a private network
define( 'ALASTOR_BACKUP_CA_FILE', '/path/to/my-ca.pem' );  // trusts the certificate authority in this file and no other
```

With the first line, everyone who may change the backup settings can make your server connect to machines in its own network. Use it only when you need it. The second line does not switch the check off. The file has to exist, and it counts for every storage.
<!-- /feature: backup-storage -->

### Check it

ALASTOR can check that a backup is complete and unchanged. That does not prove that your site will run from it. Only a test restore on a test site does.

### Is it clean?

Each backup says whether harmful code was found in it:

- **No harmful code was found.** Its files are the same as those the malware scan has read, or they were read in the backup. The database in the backup was read too. No serious finding was open when it was made, and none that came later was in it already. User accounts are not checked, so look at the list of administrators after you go back.
- **Made while problems were open.** Something serious was found in it, or was open when it was made. The backup page says what.
- **Not checked.** ALASTOR does not know, and the backup page says what is missing. A new backup starts like this, because only the database of the site was scanned, not the copy in the backup.

ALASTOR checks each new backup of the whole site by itself, a few minutes after it is finished. It reads the files and the database in it as text. It runs nothing, and your site stays as it is. This can take as long as a full scan. The list shows **Being checked** meanwhile, and you can stop it there. The check gives way to every backup, scan, restore and update and goes on later. After eight tries that got nowhere, or after you stopped it, it does not start again for this backup. Then open the backup and choose **Check this backup**.

After new rules arrive, ALASTOR reads the newest backup of the whole site again, at most once a day. To switch all of this off, go to **Backups > Settings > After a backup**.

ALASTOR does not check these by itself, and the backup page says why:

- a backup that is only in your storage. Nothing is fetched for a check
- an encrypted backup whose passphrase is not known on this site
- a backup with a very large database, because its posts, comments and options are copied into temporary tables for the check
- a backup for which there is not enough free disk space for these tables
- any backup while PHP has too little free memory for work in the background
- a copy of a part of the site, also one made before an update or a restore. It cannot bring the whole site back

The answer can change. When a later scan finds something, ALASTOR looks whether the same file is in the backup too. It keeps the last clean backup, also when the rules in the settings would delete it. While it is still open which one that is, the backups that may be clean stay too, up to 30. A backup of another site is never suggested. A clean answer means that no rule matched. New or well hidden code can be missed.

### Go back to the last clean backup

After a break-in this is often the shortest way. The button is on the page **Backups**, in the clean-up plan, in the guide of an incident, and on the overview when something serious is open.

1. Select **Go back to the last clean backup**. A page shows what is replaced and what is newer than the backup: orders, posts, comments and users. Form entries, bookings, subscriptions and orders of other shop plugins are not counted, but they go back too. Nothing has changed yet.
2. Export new orders first if you have a shop.
3. Confirm. ALASTOR checks the backup and then shows visitors the maintenance page until the restore ends, so that no order gets lost in between. On a large site this can take a while. The admin pages are closed for that time too, so leave the page open. It makes a safety copy of everything it replaces, and puts the files and the database back. If a step fails, everything is put back as it was.
4. Read the page that follows. Files that were added since the backup are still there, and one of them can be from an attacker. ALASTOR lists them and starts a full scan.
5. Change the passwords of all administrators and install the updates. The old passwords and the old versions are back too.

### Restore a part

1. Make a new backup of the site as it is now.
2. Choose the older backup and look at the preview.
3. Decide whether to restore the database, the files or both.
4. Confirm, and leave the page open if you can.

**In a shop:** restoring the database removes every order, customer and change since the backup was made. Export the new orders first.
<!-- /feature: backups -->

## Several sites

<!-- feature: fleet -->
**All sites in one place.** Connect your other sites to one of them and see the state of all of them there. If both sides allow it, the hub also looks whether a site answers. There is no server in between. [How it works](fleet.md)
<!-- /feature: fleet -->

<!-- feature: log-export -->
**A copy of the activity log elsewhere.** Someone who breaks in can delete the log on the site. Send a copy to another place that you choose. [How it works](log-export.md)
<!-- /feature: log-export -->

## Alerts and summaries

Open **Notifications**.

| Setting | Standard | Meaning |
|---|---|---|
| Send to | The site's admin address | You can enter several addresses |
| How many alerts | Serious and important | **Only serious**, **Serious and important** or **Everything**. The choice sets the next two rows, and you can still change them one by one |
| Findings from | High | Less serious findings only appear in ALASTOR and in the summary |
| Events | An administrator signs in from a new device, many wrong passwords for an administrator (at most once a week for each account), new administrator, a plugin or ALASTOR switched off, recovery link used, recovery code used, two-step login turned off, backup failed, an update against a known hole failed, a new account waits for approval, new rules wait | Sent even when there is no finding. You can choose others. Critical events are always sent |
| Time between messages | 10 minutes | Several alerts are put into one message |
| Quiet hours | Off | Alerts wait until the morning. Critical findings are sent anyway |
| Summary | Weekly, on Monday | Open findings and the last completed checks |

<!-- feature: channels -->
ALASTOR can also send to Slack, Microsoft Teams, Discord, Telegram or your own webhook. Create the address in that service, enter it here, and send a test. The messages contain your site's name, the titles of findings, and file names, and the service can read them. Each channel has its own lowest level, so you can send everything to a chat and only serious findings by email.
<!-- /feature: channels -->

Each alert says what happened, how serious it is and what to do now, with a link. The subject of an email leaves out the name of an account; the message holds it. One event is told once, also when two checks saw it. Harmful code in a file is told even when you already heard that the file changed. If an email could not be sent, the overview says so until one goes out again.

Send a test message. "Sent" means that WordPress handed over the email. It does not prove that it arrived, so look in your inbox. If nothing arrives, your host can help with email from the server.

## Settings

**General**

- **Appearance:** light, dark, or like your computer.
- **Work per step:** how long a background step may take. The standard is 8 seconds. Choose less if your host stops long tasks.
- **Keep the activity log for:** 90 days by default.
- **Keep closed findings for:** 180 days by default.
- **Proxy addresses:** needed when a proxy or a CDN stands in front of your site. Without it, ALASTOR sees the address of the proxy and not of the visitor. Enter only addresses that belong to your provider. Anyone else on that list could pretend to be any visitor.
- **Delete everything when ALASTOR is deleted:** off by default.

**Privacy** shows which data is stored, why, for how long, and which outside services ALASTOR can contact.

**Changing the security keys of WordPress:** let ALASTOR do it under **Hardening**. It then takes its own data along: stored passwords, two-step login, imported rules, the allowed senders of the spam check and the known addresses of the country rules. Everybody has to log in again. If you change `AUTH_KEY` or `AUTH_SALT` in `wp-config.php` by hand, ALASTOR cannot read its stored passwords and the secrets of two-step login any more. Enter the passwords again and reset two-step login for each account. An imported rule pack comes back by itself within a day. Entries in the list of allowed senders have no effect any more: remove them and add them again.

**Site Health.** Under **Tools > Site Health**, WordPress also shows open findings, the age of the last malware scan, whether ALASTOR is switched off in `wp-config.php`, and late background tasks. This page reads stored results and starts no check. Names of findings are shown only to people who manage ALASTOR. The Info tab lists versions for support. What tells about weak points is left out when you copy it.

**Diagnostics** shows whether background tasks run, where safe copies are kept, and whether a part of ALASTOR had an error. If you ask for help, look here first.

<!-- feature: rule-updates -->
### New rules

**Rule updates** shows the rule files in use and their dates. New rules come in three ways:

- **With a new version of ALASTOR.** Nothing to do.
- **From a signed file.** Add the public key of the person who signs, then choose the file. ALASTOR checks it and shows what changes.
- **By download, if a source is set.** At the moment none is set, and the screen says so. If one is set, the download is still off until you turn it on. The other server then sees the address of yours, and nothing else about your site.

**A downloaded pack never comes into use at once.** It waits, and ALASTOR tells you. Look at the changes and use it, or select **Do not use it**. If you decide nothing and the daily look is on, ALASTOR uses it in the first night after three days. If you only looked by hand, it waits until you decide.

**A new pack causes false alarms?** Choose an earlier pack under **Stored packs**, or **Use the built-in rules**. A download does not bring the same pack back. Only a newer one replaces your choice.
<!-- /feature: rule-updates -->

## Commands for WP-CLI

For people who work on the command line:

| Command | What it does |
|---|---|
| `wp alastor scan` | Starts a malware scan. With `--fail-on=high` it tells a script whether something was found: [commands for scripts](command-line.md) <!-- feature: scanner --> |
| `wp alastor run` | Works on waiting background jobs, for example from a server cron job |
| `wp alastor status` | Shows the state of each part and the number of open findings |
| `wp alastor findings` | Lists findings. Example: `--severity=high,critical --format=json` |
| `wp alastor jobs` | Lists background jobs. Pause, resume or cancel one with `--pause=<id>`, `--resume=<id>` or `--cancel=<id>` |
| `wp alastor unlock` | Lifts lockouts and automatic blocks. Add an IP address to lift only those |
| `wp alastor recovery-link` | Prints a one-time link for a locked-out administrator |
| `wp alastor settings export` | Prints all settings as a file, without passwords or keys |
| `wp alastor approvals` | Lists new accounts that wait. `wp alastor approve <name>` lets one in <!-- feature: approval --> |
| `wp alastor diagnostics` | Prints a report for support, without passwords or keys |
| `wp alastor report` | Prints a report. Example: `wp alastor report --days=30 --format=html > report.html` <!-- feature: reports --> |
| `wp alastor activity-check` | Checks the seal of the activity log <!-- feature: activity --> |
| `wp alastor quarantine restore` | Puts a file back from quarantine <!-- feature: cleanup --> |

`wp help alastor` lists all commands of your version.

## Remove ALASTOR

- **Deactivate:** protection stops, and a lockdown ends. Your data stays. The early-start file of the firewall, the lines of the start before WordPress and the decoys of the tripwires are removed. On a server that keeps PHP settings in memory, `alastor-start.php` can stay behind. It does nothing then, and you can delete it.
- **Delete:** the plugin files are removed. Your data stays, unless you switched on **Delete everything when ALASTOR is deleted** first.

If you let ALASTOR delete its data, the files in quarantine and all safe copies are deleted too. Restore what you still need first. Download your backups as well.

Before you delete the plugin, undo changes under **Hardening** that you no longer want.

## Words used in ALASTOR

| Word | Meaning |
|---|---|
| Back door | Hidden code or an account that lets an attacker return |
| Checksum | A fingerprint of a file. If one letter changes, the fingerprint changes |
| False alarm | A finding about something harmless |
| Malware | Software that does harm |
| Monitor mode | ALASTOR watches and writes down, but does not block |
| Persistence | Everything that helps an attacker to stay or return |
| Quarantine | A safe place for a suspicious file. It is encrypted there and cannot run |
| Two-factor login | A second proof in addition to the password |
| Vulnerability | A mistake in software that an attacker can use |
