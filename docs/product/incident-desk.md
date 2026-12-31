# Incident desk

From "I think my site was hacked" to a list of checks that passed. You and the people you choose do the work. ALASTOR has no staff, finds nobody for you and promises no answer from anyone. Everything here is free.

Open it under **ALASTOR > Incident desk**.

## 1. Open a ticket

Choose **New ticket**, or **Open a ticket** on the page of a finding. A ticket can also belong to an incident.

- **Priority** follows written rules: the damage you mark and the open findings in the ticket. The ticket says why. You can set another one.
- **Person in charge** is an account of this site that may open ALASTOR.
- **Due time and reminder** are yours to set. ALASTOR sets none.
- **Tasks and notes** are for you and your colleagues. Helpers from outside do not see them.
- **History** lists every change with its time and the person.

Reminders go out by email when WordPress runs its scheduled tasks. On a site with few visitors they can be late.

## 2. Make the record before you clean

A repair removes traces. The record keeps what you need to compare later:

- path, size, date and SHA-256 of every file
- accounts with rights, plugins, themes, scheduled tasks and settings that attackers like to change
- which part of the activity log existed
- a backup, if you ask for one

It holds no file contents, passwords or keys. It is sealed, so a later change to it shows. The fingerprint can go to your mailbox, because somebody with full access to the site could make a new record with a new seal.

While a ticket about a hacked site is open and has no record, the repair buttons of ALASTOR wait. Signing people out, locking accounts and the lockdown work at once. If you cannot make a record, choose **Repair without a record** and give a reason. The wait does not cover the plugin and update pages of WordPress, commands on the server or work by SFTP.

A backup from this moment contains the harmful code too. Keep it as evidence and do not restore it without cleaning.

## 3. Ask somebody for help

1. Choose **Invite a helper** and enter the name of a person you trust: a developer, your host, an agency.
2. Choose what goes into the case file, and read it. Known passwords and keys are taken out automatically, but that can miss one.
3. Open the invitation. You get a link and a code, shown once. Send them in two different ways.

The helper sees the title of the ticket, the case file and the messages between you, and can answer if you allow it. There is no WordPress account and nothing on the site can be changed. The invitation ends after 1 to 14 days, after ten wrong codes, when you close the ticket, or when you take it back. The stored case file is then deleted. What the helper has already read or saved stays with the helper.

Every visit is recorded with time, IP address and browser. An answer may contain samples of program code: the firewall lets this one field pass while the helper is signed in, and the text is only shown, never run. A firewall of your host can still refuse it. Then ask for a description in words or by email.

## 4. Final checks

This page lists what must pass after the last repair: a full scan, the comparison of program files, the places where code can hide, known holes, no open harmful finding, new administrator passwords, new security keys and a second record. A few points only you can confirm, for example that every account belongs to somebody you know. They are marked with your name.

**Start missing checks** starts the ones that have not run. Every new repair makes earlier results too old.

**Not known** means that a check ran but could not look at everything it has to, for example because WordPress.org did not answer, or that a part of ALASTOR is not running. It does not count as passed. Run it again, or look at Diagnostics.

**Make statement** writes a page with date and time: what was checked, what was not, and what remains open. You can make one at any time, also when checks have not passed. It is no guarantee that the site is clean.

## 5. Free places for help

A list with exact addresses: your host, the WordPress.org forum, the WordPress guide for hacked sites, the teams listed by FIRST, the pages of Google and Bing about warnings, and the data protection authorities in Europe. The page shows when the addresses were last checked. Never post a case file in a public forum.

## What is stored, and what leaves the site

| Data | Kept |
|---|---|
| Tickets, tasks, notes, history, statements | Until you delete the ticket |
| Records: file list, accounts with email addresses, settings, and marks that show only whether a password or key changed | Until you delete the ticket |
| Case file for a helper | Until the invitation ends, 14 days at most. If ALASTOR is switched off then, until it runs again |
| IP address and browser of a helper | 90 days in the ticket |
| Sign-in and answers of a helper in the activity log: time and IP address, without the name | As long as you set for the activity log |

Email leaves the site when you use it: reminders and notices, the link to a helper, a copy of the case file if you send one, and the fingerprint of a record. You can switch off the notices and the fingerprint. Nothing goes to the author of ALASTOR.
