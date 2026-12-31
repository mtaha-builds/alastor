# Outside scan

The outside scan checks the files of your site from the command line, without starting WordPress. Malware inside WordPress, a plugin or a theme does not run during this scan, so it has less chance to hide or to switch the scan off. It also works when ALASTOR is deactivated or the site does not open any more.

It only reads. It never changes, moves or deletes a file.

## What you need

- A terminal on the server: SSH, or the terminal in your hosting panel. If you have neither, ask your host to run the command.
- PHP 8.2 or newer for the command line.

## Run it

Open **ALASTOR, Outside scan** and copy the first command. It has the right folders for your server and looks like this:

```
php -d auto_prepend_file= /path/to/wp-content/plugins/alastor/tools/alastor-scan.php --path=/path/to/site --online
```

`--online` gets the official checksums of WordPress from api.wordpress.org. It sends the WordPress version and language, nothing else.

**If you think the site is hacked,** do not use the copy of ALASTOR inside the site. Unpack a fresh download in a folder outside the site, run `tools/alastor-scan.php` from there and keep `--path`. The scan then also compares the ALASTOR inside the site with the fresh one, if both are the same version.

## What it checks

- All files, with the same built-in rules as the malware scanner. Rules you switched off in ALASTOR are used here too. An imported rule pack is not used.
- WordPress files against the official checksums: changed, missing and unknown files.
- Its own files and rules against a file list, before it uses them.
- It also lists must-use plugins, drop-ins, PHP files in uploads, and program files changed in the last 7 days. These lists are for you to look at. An entry is not a warning by itself.

## What it cannot see

- The database: users, options, posts and scheduled tasks. Use the malware scanner for those.
- Files outside the WordPress folder, for example a `wp-config.php` one folder higher or a content folder set to another place in `wp-config.php`, and folders reached through a link. The report names these places, and the scan then never ends with 0.
- Changes in plugins and themes that match no rule. File integrity compares those with the official versions.
- Malware that no rule describes yet, and code that runs only in memory.
- A server that is taken over itself. Then PHP or the system can lie to every program on it.

"No findings" therefore does not prove that a site is clean.

## Options

| Option | Meaning |
|---|---|
| `--path=FOLDER` | The WordPress folder |
| `--online` | Get the official checksums |
| `--checksums=FILE` | Use a checksum file you downloaded, for a server without network. Address: `https://api.wordpress.org/core/checksums/1.0/?version=VERSION&locale=en_US` |
| `--no-core` | Do not compare WordPress files |
| `--exclude=PATTERN` | Leave out files or folders, for example `wp-content/cache`. `*` and `**` work. |
| `--since=7d` | For the list of changed files: `24h`, `7d` or `2026-12-01` |
| `--max-size=5` | Largest program file to read, in MB. Larger pictures, videos and archives are read in parts. |
| `--time=1800` | Stop after this many seconds. 0 means no limit. |
| `--memory=256` | Memory limit in MB |
| `--manifest=FILE` | Another file list to check ALASTOR with |
| `--json` | Write the result as JSON |
| `--quiet` | No progress |

Files that could not be read or were not completely checked are counted and named in the report. If there are more than 1,000 findings, the result keeps the most serious ones and says so.

| Exit code | Meaning |
|---|---|
| 0 | Everything was checked, WordPress files were compared with the checksums, and nothing was found |
| 1 | Something was found |
| 2 | Nothing was found but not everything was checked, or an error |

A scan that leaves out files with `--exclude`, or that does not compare WordPress files, never ends with 0. It has nothing to say about what it did not look at. The last line of the report names the reason.

## Bring the result into ALASTOR

1. Run the second command on the page. It saves the result as `alastor-result.json`, outside the site. On Windows, use the Command Prompt, not PowerShell.
2. Copy the file to your computer and choose **Import result**.
3. Delete the file. It names files of your site and shows short pieces of suspicious code.

The import runs in the background in small steps, so a large result does not stop at the time limit of the server. You can leave the page. If an import is stopped or fails, the page says so, and the result shown is still the one from before: resume it, or import the file again.

The findings appear under **Findings**. ALASTOR treats the file as untrusted: it accepts at most 3 MB, checks every entry, and takes all titles and advice from its own rules. A date in the future is replaced by the time of the import. Findings of an earlier outside scan are closed only when the new scan checked everything and does not find them again.

With WP-CLI: `wp alastor outside-import alastor-result.json`
