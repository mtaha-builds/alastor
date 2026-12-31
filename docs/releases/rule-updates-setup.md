# Set up the download of new rules

For the person who publishes ALASTOR. Nothing here has been done yet: no address is set, no key exists, and nothing was published. Until you finish this page, the screen **Rule updates** says "No source for new rules is set", and ALASTOR contacts nobody for rules.

How the packs are made is in [threat-data.md](threat-data.md). This page is only about the repository, the key and switching it on.

## Decide first

- **Are you ready to look after it?** One bad pack reaches every site that has the download on. Somebody has to approve each pack and react when a rule causes false alarms.
- **GitHub sees the address of every server that asks.** You do not see these addresses. You only see how often a file was downloaded.
- **Do you want to be in the WordPress.org directory?** Its [guideline 8](https://developer.wordpress.org/plugins/wordpress-org/detailed-plugin-guidelines/) limits what a plugin may load from other servers. Packs are data and never code, but the reviewers decide. Ask them before you turn this on, or leave both values empty in the version for the directory.

It costs nothing with a public repository.

## 1. The repository

1. Make a **public** repository on your own GitHub account and put this project in it. The main branch is called `main`.
2. Protect `main`: **Settings > Rules**, require a pull request and the "Checks" jobs.
3. Turn on two-factor login for your GitHub account.
4. **Settings > Environments > New environment**, name it `threat-data`. Allow only the branch `main`, and choose yourself under "Required reviewers". Nothing is signed until you press "Approve".

## 2. The signing key

Make it on your own computer, in a folder **outside** the project:

```
php tools/alastor-rules.php keys ../alastor-keys
```

You get two files:

| File | What it is | Where it goes |
|---|---|---|
| `alastor-rules-public.key` | Public. Checks packs | Into the plugin (step 4) and into the environment as the **variable** `ALASTOR_RULES_PUBLIC_KEY` |
| `alastor-rules-secret.key` | **Secret.** Signs packs | Into the environment as the **secret** `ALASTOR_RULES_SECRET_KEY`, and on the offline copy. Nowhere else |

Never send the secret key by email or chat, and never put it into the project.

## 3. The offline copy

1. Copy the folder `alastor-keys` to two USB sticks. Keep them in two different places. Encrypt them if you can.
2. **Test each copy** before you rely on it. Make a small pack and sign it with the key on the stick:

   ```
   php tools/alastor-rules.php sign  test-pack.json E:/alastor-keys/alastor-rules-secret.key test.signed.json
   php tools/alastor-rules.php check test.signed.json "<public key>"
   ```

   The top of `tools/alastor-rules.php` shows what `test-pack.json` looks like. The second command must say "Valid".
3. Then delete the secret key from your computer.

If you lose every copy, you need a new key and a new version of the plugin. If somebody else gets the key, see "If something goes wrong" in [threat-data.md](threat-data.md).

## 4. Put both values into the plugin

Open `plugin/alastor/includes/RuleUpdates/Packs.php`. Near the top is "THE PLACE TO SET THE SOURCE OF NEW RULES":

```php
private const RELEASE_URL = 'https://github.com/<owner>/<repository>/releases/download/threat-data/alastor-rules.signed.json';
private const RELEASE_KEY = '<public key, 44 characters>';
```

Both must be set. With only one of them, the screen says that the source is not set up completely.

The test `test_nothing_is_set_in_the_code_yet` then fails on purpose. Change it to your values.

The owner of a server can put other values into `wp-config.php`. They come first, and an empty text turns the source off:

```php
define( 'ALASTOR_RULES_URL', '' );
define( 'ALASTOR_RULES_PUBLIC_KEY', '...' );
```

## 5. Try it before you publish the plugin

1. Follow "Set-up" in [threat-data.md](threat-data.md) until the release `threat-data` has the file `alastor-rules.signed.json`.
2. Set the two values with `define()` on a **test site**.
3. Open **Rule updates** and press **Look for new rules now**. The screen shows version and date of the pack, and that it waits. Select **Look at the changes and use it**.
4. Under **Stored packs** or with **Use the built-in rules**, go back once. The download must not bring the same pack again.
5. Run a full scan and look for new false alarms.
6. Update `PRIVACY.md`, `readme.txt` and `docs/product/privacy-text.json`: they say that no address is set. The sentences to use are in the section on rule packs of each file.

## What protects the sites

- The download is off until the owner of a site turns it on. This counts for one host. If you move the source to another host later, the download goes off and the owner is asked again.
- Only packs signed with your key are accepted, also from the second address of GitHub. Any other address is refused.
- A downloaded pack never comes into use at once. It waits three days, and the owner is told and can say yes or no earlier. If the owner only looked by hand, it waits until the owner decides.
- **You can withdraw a pack** during that time: publish the earlier one again. A site then drops the newer one that waits. While the source does not answer, no waiting pack comes into use.
- A pack that is older than one that was in use before is refused.
- A pack that the owner left does not come back by itself. The next newer one does.
- Files over 3 MB, damaged files, patterns that do not work and patterns that could make a site slow are refused.
- A pack that leaves out more than a tenth of the rules in use waits for a person.
- If the stored pack is damaged, ALASTOR goes back to the last good one, or to the built-in rules.

It does **not** notice a rule that is valid but wrong. Only your tests and your approval stop that.

## For each release of the plugin

Renew the list of known holes that comes with the plugin, so that it is not old on the first day. With PHP and an internet connection:

```
php tools/feed/feed.php build --out=../feed-release --slugs=wordpress,contact-form-7,... --known=plugin/alastor/includes/Vulnerability/rules/known.json
```

Use the names of the most installed plugins. For 250 names it takes about 15 minutes. Look at `review.json` in the new folder: what is in there was left out.
