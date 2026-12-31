# Threat data: fresh facts and rules between plugin versions

A job on GitHub collects public vulnerability facts, adds your own new rules, signs the result and attaches it to a release. It runs in Muhammad Taha's repository. No server is needed.

**State on 2026-12-28:** tested on a computer with real sample data and a throw-away key. It has not yet run on GitHub.

## What works in the plugin today

| Pack | What is in it | Can ALASTOR 1.0.1 use it? |
|---|---|---|
| `alastor-rules.signed.json` | Built-in rule files plus your additions, and the list of known holes (CVE, slug, affected versions, score, "used in attacks since") | Yes, by import. By download too, once an address and a key are set: [rule-updates-setup.md](rule-updates-setup.md) |

- **Only one pack is in use at a time,** so the known holes travel in the same pack as the rules. The name `alastor-vulnerabilities` is made only from a copy of the plugin that has no `vulnerability/known`.
- **A site uses the list of known holes** where OSV gave no current answer: the outside checks are off, a name is private, or the service cannot be reached. Where OSV answered in the last three days, its answer counts.
- **Every built-in rule file can be updated by a pack.** `php tools/feed/feed.php check` shows a warning if that ever changes.
- **GitHub sends a download on to `release-assets.githubusercontent.com`.** ALASTOR allows this second host only when the source is on `github.com`.

## Sources

| Source | Used for | Terms |
|---|---|---|
| [OSV.dev](https://google.github.io/osv.dev/data/) | CVE, slug, versions | CC BY 4.0 for its converted CVE records. Its page does not name WordPress separately |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | "Used in attacks" | CC0 1.0 |
| [NVD](https://nvd.nist.gov/developers/terms-of-use) | Second opinion on the versions of new entries | Public service; the notice is in every pack |
| wordpress.org API | Does this slug exist, and this version? | Only the result of the comparison is kept |

The credits are written into every pack and on the release page. Do not remove them. Descriptions written by others are never copied. More in [data-sources.md](../security/data-sources.md).

## What is published, and what waits

An entry is published only when **all** of this is true:

- the slug exists on wordpress.org and is not closed;
- a wordpress.org link in the record names the same slug;
- the last affected or the fixed version is known to wordpress.org;
- NVD does not contradict it, where NVD was asked.

Everything else goes to `review.json` as "medium" or "low" and is **not** published. This happens often: in a sample of four plugins and WordPress itself, 12 of 25 entries waited, mostly because wordpress.org does not list every old version. The list is therefore never complete, and "not in the list" never means "safe".

## Set-up, about 30 minutes

You need a GitHub account, the ALASTOR repository (public, main branch called `main`) and PHP on your computer.

1. **Make the keys** in a folder outside the repository:

   ```
   php tools/alastor-rules.php keys ../alastor-keys
   ```

   Copy the public key that is shown. Keep one safe copy of `alastor-rules-secret.key` offline. Whoever has it can change the rules of every site that trusts it.
2. **Make a protected place for the key.** In the repository: Settings > Environments > New environment. Name it `threat-data`. Under "Deployment branches and tags", choose "Selected branches and tags" and add `main`.
3. In this environment, add a **secret** named `ALASTOR_RULES_SECRET_KEY`. Its value is the text inside `alastor-rules-secret.key`.
4. In the same place, add a **variable** named `ALASTOR_RULES_PUBLIC_KEY` with the public key.
5. **Recommended at the start:** tick "Required reviewers" and choose yourself. Nothing is signed until you press "Approve". Without this, runs publish by themselves.
6. **Protect `main`:** Settings > Rules. Require a pull request and the "Checks" jobs. Whoever can change `main` can publish rules.
7. **Try it.** Actions > Threat data > Run workflow, with "Sign and publish" off. Open the run and read the summary.
8. Run it again with "Sign and publish" on. The release `threat-data` appears.
9. **Check the result.** Download a pack and run:

   ```
   php tools/alastor-rules.php check alastor-rules.signed.json "<public key>"
   ```

10. **On a test site,** add the public key on the rule updates screen and import `alastor-rules.signed.json`.

The first runs compare up to 800 plugins each, so the list needs several days to fill.

If the repository uses "immutable releases", turn that off: this one release is renewed in place.

## Costs

Read on 2026-12-28. Check again before you rely on it.

| Item | Limit | Cost |
|---|---|---|
| [Standard runners, public repository](https://docs.github.com/en/billing/concepts/product-billing/github-actions) | No minute limit; a job may take [6 hours](https://docs.github.com/en/actions/reference/limits) | Free |
| Build files (artifacts) | 500 MB on the free plan. The job keeps them 5 days | Free |
| [Release files](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases) | 2 GiB a file; no limit on total size or downloads | Free |
| Environment with reviewer | Included for public repositories | Free |
| Data sources | As listed above | Free |

A **private** repository uses up paid minutes and does not get all of this.

[Two limits of the schedule](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows): runs can start late, and GitHub switches the schedule off after 60 days without activity in the repository. To turn it on again: Actions > Threat data > Enable workflow.

## News about an attack: publish a rule quickly

Before anything is signed, the job "trial" lets changed rules check WordPress and 25 plugins and measures the firewall rules. If it fails, nothing is published. See [automatic-tests.md](automatic-tests.md). A new rule therefore needs longer until it is out. On each site it then waits up to three days unless the owner says yes earlier.

The computer part should take a few minutes. The thinking part is yours, and should not be rushed.

1. **Read the original advisory,** not only the news. Note the slug, the affected versions, the fixed version and what an attack request or a dropped file looks like. Never put working attack code into the repository.
2. **Choose the kind of rule.**
   - Known affected versions: a decision in `tools/feed/reviewed.json` (see below).
   - A hole that can be closed before the update: set `firewall/patches`. Copy the form of a rule in `plugin/alastor/includes/Firewall/rules/patches.json`. The comment above `Patches::set_fits()` explains the conditions. A rule with a condition that the installed version does not know does nothing.
   - A dropped file or changed content: set `scanner/php`, `scanner/content` or `scanner/location`.
3. **Copy** `tools/feed/rules/example.json` to a new file with a clear name. Give the rule a new id, link the advisory in `source`, and set `"status": "ready"`. A rule with a pattern needs at least one text it must find and two it must not find.
4. **Test:**

   ```
   php tools/feed/feed.php check
   ```

   It refuses a rule that misses, gives a false alarm in your tests, could make a site slow, or does not fit the plugin.
   It does **not** test `when` conditions of `firewall/patches`. Try those on a test site: the attack path is stopped, and normal use of the plugin still works.
5. **Open a pull request.** Wait for the green checks. If you can, let a second person read it.
6. **Merge.** The job starts at once, skips the slow comparisons and publishes. Approve it if you set a reviewer.
7. **Check** the signed file as in step 9 of the set-up, and import it on a test site.
8. **Put the rule into the plugin** in the next version, then delete the file from `tools/feed/rules`. Do both in the same pull request.

Start a new pattern with the confidence "low" or "medium". Raise it after it has run on real sites without false alarms.

## Decide a waiting entry

1. Open the last run and download `unsigned`. Look at `review.json`. Entries used in attacks come first.
2. Open the link and the advisory. Compare the slug and the versions with the changelog on wordpress.org.
3. Add your decision to `tools/feed/reviewed.json`:

   ```json
   {
     "cve": "CVE-2026-00000",
     "kind": "plugin",
     "slug": "sample-plugin",
     "decision": "approve",
     "ranges": [ { "max": "2.0.1", "max_op": "lt" } ],
     "by": "Muhammad Taha",
     "date": "2026-12-28",
     "evidence": "https://..."
   }
   ```

   `lt` means before, `le` up to and including, `eq` only this version. Add `min` with `min_op` `ge` when older versions are safe. Use `"decision": "reject"` without ranges for a wrong match.
4. Open a pull request and merge it. An approved entry is published with **your** versions, even if a source later changes. Look at old decisions now and then.

You can also approve a CVE that no source lists yet, if the advisory of the author is your evidence.

## If something goes wrong

| Problem | What to do |
|---|---|
| A rule causes false alarms | Set its file back to `"status": "draft"` and merge. The next pack comes without it, but it also waits three days on each site. If the bad pack is less than three days old, publish the pack before it again at once: sites then drop the bad one that waits. Sites that use it already go back on the rule updates screen |
| "Only ... facts remain" | More than 30% disappeared, so the job stopped and the old pack stays. Look at the source. If it is right, delete `state.json` from the release |
| A source does not answer | The job stops or lets entries wait. The old pack stays |
| The secret key may be known to others | Delete the secret on GitHub at once. Make new keys, publish a plugin version with the new public key, and tell people to remove the old one |
| An action needs an update | Look up the full commit hash of the new version in its own repository and change it with the version comment. Never use only a tag |

## Try it on your own computer, without a key

```
php tools/feed/tests/run.php
php tools/feed/feed.php build --out=../feed-try --slugs=contact-form-7,wordpress --nvd=0
```

The folder must be new. It gets `summary.md`, `review.json`, `state.json` and the unsigned pack.
