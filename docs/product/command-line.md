# Commands for scripts

`wp alastor scan`, `integrity`, `vulnerabilities --check`, `checkup` and `findings` take `--fail-on=<severity>`: critical, high, medium, low or info. The command then ends with

| Number | Meaning |
|---|---|
| 0 | Nothing of this severity or worse was found, and everything was checked |
| 1 | Something was found |
| 2 | Nothing was found, but not everything was checked, or the check failed |

Without the option the commands end as before. Findings that you dismissed do not count. `findings`, `vulnerabilities` without `--check` and `integrity --list` only read stored results; they check nothing new. WP-CLI itself also ends with 1, for example when an option of `scan` is misspelled or WordPress does not start. So look at the output before you act on a 1.

A large file that the scan cannot read leads to 2. A folder that you exclude is not checked, so it also leads to 2.

To scan one folder, use `wp alastor scan --folder=<folder>`.

To look for harmful code in a backup, use `wp alastor backup scan <id>`. `wp alastor backup list` shows the answer for each backup.

A server task that scans every night and writes to you only when there is something to see:

```
15 3 * * * cd /var/www/site && { out=$(wp alastor scan --fail-on=high 2>&1) || printf '\%s\n' "$out" | mail -s "ALASTOR scan" you@example.org; }
```

`--format=json` prints a list with severity, confidence, status, rule_id, object and title. The numbers of read and unread files go to the error output.

## Update with a copy

```
wp alastor updates list
wp alastor updates run plugin:woocommerce/woocommerce.php --database --yes
wp alastor updates history
wp alastor updates undo <key> --yes
```

`run` saves the version before, updates, and opens a few pages before and after. Without `--yes` it only shows what it would do. It ends with 1 when a page that worked before does not work any more, and also when a page could not be checked. `check <key>` opens the pages again.

## Save the settings

```
wp alastor settings export > settings.json
```

Passwords, tokens and secret addresses are not in the file. It can contain email addresses and IP addresses from your settings, so keep it private. In Windows PowerShell 5, `>` writes another text format; use `cmd` or Git Bash there.

There is no command that reads the file again. A wrong setting could lock you out, so this works only on the settings screen, where you see each change first.
