# Tripwires

A tripwire is something on your site that nobody has a reason to touch. When somebody does, ALASTOR tells you. Few alarms come from tripwires, and most of them deserve a look.

Open **ALASTOR > Tripwires**. There are three. Each has its own switch.

| Tripwire | What it is | What sets it off |
|---|---|---|
| Decoy user names | Names that no account on your site has | Somebody tries to sign in with one, on the login page, over XML-RPC or with an application password |
| Decoy file | A harmless file with a random name, in a folder of its own inside `wp-content` | The file is changed or deleted, another file appears next to it, or somebody opens it over the web |
| Decoy setting | A database entry that looks like an old API key. The value is random and opens nothing | The entry is changed or deleted, or somebody sends its value to your site |

## At the start

All three report. None of them bans anybody. ALASTOR places the file and the setting when you activate it, and removes both when you deactivate it or switch the tripwire off.

Alarms appear under **Findings**, in the activity log and under **Tripwires > Alarms**. The lines there are kept for 90 days. Email follows your notification settings. A sign-in try with a decoy name has low severity, so with the usual settings it does not send an email of its own.

## Test it

Select **Test this tripwire**. ALASTOR does the real thing: it tries to sign in with a decoy name, changes the file and puts it back, or sends the value to your own site. You see for each step whether it was noticed. A test makes no alarm and bans nobody.

## Bans

Under **Tripwires > Settings** you can also ban the address behind an alarm. The firewall carries out the ban, so it must be on. A ban lasts 60 minutes unless you change that, and gets longer when the same address comes back within a week.

ALASTOR never bans a signed-in administrator, an address an administrator used in the last 12 hours, a visitor with a recovery link, or an address on your allow list. For a changed file or setting there is no visitor to ban.

Choose decoy names that nobody on your team would type by habit. A person who mistypes a name is banned too. Another website can also make a visitor's browser send a sign-in with a decoy name, so this ban can hit somebody who did nothing. If you are locked out, see [recovery.md](recovery.md).

## After an alarm

- **Sign-in with a decoy name.** Somebody is guessing. Nothing is broken. Use two-step login for administrators.
- **File or setting changed or deleted.** Ask first whether somebody cleaned up, moved the site or restored a backup. If not, run a full malware scan and open **Return paths**.
- **File opened over the web.** The visitor knew a random name. Look for a way to list your files, then scan.
- **Value of the setting sent to the site.** Somebody has read your database or a copy of it. Change the passwords of all users with rights, the database password, the WordPress salts and the keys stored in plugins.

Then select **Place a new decoy**. The old one is no longer watched after an alarm. If the file was changed, the changed copy goes to quarantine. If the old file cannot be removed, ALASTOR says where it still is.

## What tripwires cannot do

- An intruder can work without touching a decoy. No alarm does not mean that nobody is there.
- ALASTOR compares the file and the setting every 15 minutes, when WordPress runs its scheduled tasks. On a site with few visitors that can take longer. A change to the setting through WordPress is noticed at once.
- Reading the file or the setting on the server itself leaves no trace that ALASTOR can see.
- ALASTOR places no decoy file on a server that is known to ignore `.htaccess`, for example nginx, and says so on the page. If a server ignores it without ALASTOR knowing, opening the file is not noticed. The test tells you, and the page then keeps a note about it.
- What a signed-in administrator does over the web with the file or the value is not reported. A change of the file or setting is.
- A clean-up plugin can delete the setting.

## Related

- The firewall has decoy web addresses.
- **Return paths** reports new administrators, also those written straight into the database. That check runs every hour.
