# Full check-up

The check-up answers four questions in order: What is wrong? What should I do first? Is it fixed? Does my protection work?

## Run a check-up

Open **Full check-up** and press **Start check-up**. ALASTOR runs these checks one after another: malware scan, file integrity, ways back in, accounts, database, known holes, hardening, outside view, backups and updates. **With full scan** reads more files and takes longer.

You can pause, resume or stop it, and you can close the browser. If you pause one of the checks on its own page, the check-up pauses too. Each check ends with one of four results:

- **Fine**: the check ran completely and found nothing.
- **Look at it**: something small is open, or some files or parts could not be checked, for example a very large file, a plugin without official checksums, or a plugin that the list of known holes was not asked about. A backup older than 30 days is also shown this way.
- **Problem**: a finding of medium severity or higher is open, or there is no backup.
- **Not checked**: the check did not run. The reason is next to it. This is never counted as fine.

Below the results you see what changed since the check-up before. **Print** makes a paper or PDF copy.

"Fine" means that the checks found nothing they know. It does not prove that nothing is there.

## What to do

The list has a fixed order:

1. Ways back in: they can bring everything else back.
2. Active infection: it can hurt visitors now.
3. Open holes: known weak spots in plugins, themes and WordPress.
4. Weak settings.
5. Good habits, such as a fresh backup.

Each step says what is wrong, why, how sure ALASTOR is, what to do, how it affects the site, and whether it can be undone. A step changes something only after you have seen a preview and confirmed it.

A few low-risk settings can be confirmed together after one preview. Files, accounts, plugins and security keys are always confirmed one by one.

The clean-up plan under **Incidents** uses the same order. If a cleaned file comes back, look at group 1 again.

## Checked again after a fix

After each fix ALASTOR repeats the matching check. The step shows **Solved** only when that check ran completely and no longer sees the problem. **Not confirmed** means that the check did not finish, did not read the place in question, or could not read everything.

## Is it working?

These tests send harmless requests from your site to itself:

| Test | What happens |
|---|---|
| Firewall | One request with a text that looks like an attack |
| Login limit | One sign-in with an invented name |
| Decoys | One visit to an address that only attackers look for |
| Uploads folder | A file that prints a random word; it is deleted at once |
| Security headers | The home page is opened |
| Alert email | One real test message |
| Backup | The newest backup on this server is read and its hashes are compared, for up to 15 seconds |
| Recovery link | A link is created, opened without using it, and deleted |

The result is **Works**, **Does not work** or **Could not be tested**, with the reason. The tests do not ban you or your server, and they remove their entries. No test switches a protection off or makes an address trusted. If the address of your server is banned, on the allowlist, or close to the login limit, the test says "Could not be tested". They show that a part reacts, not that it stops every attack.

## Every week

By default a check-up runs once a week. You get a message only when something is worse than the time before. Change this under **Settings**.

## What ALASTOR cannot do

- Provide a place for backups outside your server.
- Change settings that only your host can change.
- Download updates of paid plugins and themes.
- Replace a specialist after a serious hack.
