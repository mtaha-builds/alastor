# Moving to ALASTOR from another security plugin

Open **ALASTOR, Switch to ALASTOR**. The page shows which other security plugin is on your site, or left settings behind, and what ALASTOR can take over from it.

ALASTOR knows the settings of these plugins: Wordfence Security, Kadence Security (earlier Solid Security and iThemes Security), All-In-One Security, Limit Login Attempts Reloaded and Sucuri Security. Their names only tell you where the settings come from. ALASTOR is not connected with these companies.

## What is taken over

| Setting | From | Goes to |
|---|---|---|
| Blocked addresses | all except Sucuri | Block list of the firewall |
| Addresses that pass the firewall | Wordfence | List of allowed addresses |
| Addresses without a login limit | all except Sucuri | Login settings |
| Login limits | all except Sucuri | Login settings |
| Folders left out of a scan | Wordfence, Sucuri | Malware scanner |
| Folders left out of the file check | Kadence, All-In-One Security | File integrity |
| Email addresses for alerts | all | Notifications |

You see every value first and choose. Before anything changes, ALASTOR shows the full list again and asks.

ALASTOR only reads. It never changes or deletes anything of the other plugin.

## What is not taken over

- **Two-step login.** The keys belong to the other plugin. Everybody has to set it up again.
- **Dangerous addresses.** The whole internet, very large ranges, private addresses, your own address and the address of your server.
- **Patterns** such as `*.php` as something to leave out of a scan. They could hide malware.
- **Blocked countries, firewall rules, lists of user names, a hidden login address, and old records.** The page says why, and where to set the same thing in ALASTOR.

Two kinds of values are never selected for you: folders to leave out, because malware can hide in them, and addresses that the other plugin only kept away from the login page, because ALASTOR would refuse every request from them.

## The safe order

1. Make a backup and check it.
2. Take the settings over. Leave the other plugin on.
3. Keep the ALASTOR firewall in monitor mode for some days and look at its list.
4. In the other plugin, switch off what it wrote outside itself (an extended firewall, a hidden login address, lines in `.htaccess`). Then deactivate it, but do not delete it.
5. Set the ALASTOR firewall to block right away. Until then it only records attacks.
6. Stay signed in, open a private window, and check that you can sign in there.
7. Set up two-step login in ALASTOR for every administrator.
8. Delete the other plugin after a week or two without problems.

While two plugins limit logins, or two firewalls run, the page warns you. If somebody is locked out in that time, look in both plugins.

## Undo

Each import is listed on the same page. **Undo** takes back only what that import added. A value you changed later stays as it is. ALASTOR keeps the last 20 imports.

## Limits

- At most 500 values per import. Import again for the rest.
- ALASTOR reads the newest 2,000 blocked addresses, 2,000 allowed addresses, 200 folders of the malware scan, 100 folders of the file check and 50 recipients. The page says so when there are more.
- A block with an end date is rounded up to whole days.
- The settings were checked against these versions: Wordfence 9.2.1, Kadence Security Basic 10.0.10, All-In-One Security 5.5.1, Limit Login Attempts Reloaded 3.4.14, Sucuri Security 2.8.2. Other versions can store them differently; ALASTOR then shows fewer values.
