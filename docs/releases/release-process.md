# Release process

How a new version of ALASTOR is made. Work through the list from top to bottom. If a step fails, repair the cause and start again at step 2.

## 1. Decide the number

`MAJOR.MINOR.PATCH`, for example 1.2.3.

- **Patch:** fixes only.
- **Minor:** new features or new rules. Nothing for the owner to do.
- **Major:** something changes that the owner has to act on.

Never use a number twice, not even for a small correction.

## 2. Write the number in every place

| File | Place |
|---|---|
| `plugin/alastor/alastor.php` | `Version:` in the header |
| `plugin/alastor/alastor.php` | `ALASTOR_VERSION` |
| `plugin/alastor/tools/alastor-scan.php` | `VERSION`. The outside scan compares itself only with an ALASTOR of the same version |
| `plugin/alastor/package.json` and `package-lock.json` | `version` (use `npm version <number> --no-git-tag-version`) |
| `plugin/alastor/readme.txt` | `Stable tag`, `Changelog`, `Upgrade Notice` |
| `CHANGELOG.md` | New heading with the date |
| `PRIVACY.md` | The line "It describes version ..." |

Check `Requires at least`, `Requires PHP` and `Tested up to` too. `Tested up to` names a WordPress version that was really tested.

## 3. Test

- [ ] The workflow **Before a release** on GitHub is green. It starts with the version tag, or by hand. See [automatic tests](automatic-tests.md)
- [ ] `composer test` passes
- [ ] `npm run lint:js` passes
- [ ] The lockout tests in [testing.md](../development/testing.md#lockout-tests) pass
- [ ] The site tests in [testing.md](../development/testing.md#site-tests) pass
- [ ] `npm audit` and `composer audit` were read, and every entry has an answer

## 4. Compare the words with the product

- [ ] Every feature in the [feature matrix](../product/feature-matrix.md) says "Tested". Rows that do not are removed, together with every text that names them. In the Markdown files, search for `feature: <name>`. In `readme.txt`, search by hand.
- [ ] `README.md`, `readme.txt`, the user guide and the changelog promise nothing else.
- [ ] Screenshots come from this version and show only sample data.
- [ ] The hosts in the code (`Http::allow`), the Privacy screen, `PRIVACY.md` and the section "External services" in `readme.txt` are the same.
- [ ] No text says "100%", "guaranteed", "certified" or "unhackable", and none says that ALASTOR makes a site comply with a law.
- [ ] `CONTRACT.md` has no notes left that were meant only for the build.

## 5. Check the rights

- [ ] Every font, picture, data file and package is in the [licence inventory](../security/licence-inventory.md), and its open points are closed.
- [ ] Licence texts of others are complete and unchanged.
- [ ] The author is Muhammad Taha in every file header. Notices of other authors stay where they are.
- [ ] The points for the owner in the private name review are decided. Do this before the first public release, because a name is hard to change later.

## 6. Build

```
cd plugin/alastor
npm ci
npm run build
```

The outside scan checks its own files against a list. Make this list again after the build, and after every later change to a file of the plugin:

```
php tools/alastor-scan.php --print-manifest > ../new-list.json
```

Then replace `tools/alastor-scan.manifest.json` with this new file, one folder up from the plugin. Without this step, the scan warns about its own files. Use the Windows command prompt or a Unix shell for this step: `>` in Windows PowerShell writes another text format.

Do not set `ALASTOR_SCREENS`. A release needs all screens.

## 7. Pack

The file is called `alastor.zip`. It contains exactly one folder, `alastor`.

| In the ZIP | Not in the ZIP |
|---|---|
| `alastor.php`, `uninstall.php`, `readme.txt`, `LICENSE` | `node_modules/`, `vendor/` |
| `includes/` | `tests/`, `phpunit.xml.dist`, `.phpunit.cache/` |
| `assets/`, with the font licences | `composer.json`, `composer.lock` |
| `languages/`, when there are translations | Hidden files, logs, notes, other ZIP files |
| `admin/build/` | |
| `admin/src/`, `package.json`, `package-lock.json`, `webpack.config.js` | |

`admin/src` and the build files are included on purpose. The GPL gives people a right to the source, and `admin/build` alone is hard to read.

**Header for updates.** The ZIP on GitHub needs the line `Update URI: false` in the header of `alastor.php`. Without it, WordPress could offer a different plugin with the same folder name as an update. The version for WordPress.org must not have this line.

## 8. Try the ZIP

Use a fresh WordPress, not the development site.

- [ ] Upload the ZIP under **Plugins > Add New Plugin > Upload Plugin** and activate it
- [ ] Every screen opens, without errors in the browser console or the PHP log
- [ ] A scan runs to its end
- [ ] Install it over the version before this one. Settings and findings stay
- [ ] Deactivate and delete it. The site works
- [ ] For WordPress.org: the official Plugin Check plugin shows no errors

## 9. Publish on GitHub

1. Make a tag with the number, for example `1.0.0`.
2. Create a release for that tag. Use the text from `CHANGELOG.md`.
3. Attach `alastor.zip`.
4. Write its SHA-256 into the release text, so that people can check the file:

   ```
   sha256sum alastor.zip
   ```

   PowerShell:

   ```powershell
   Get-FileHash alastor.zip -Algorithm SHA256
   ```

5. Download the file from the release page and compare the SHA-256.
6. Install the downloaded file once.

Never replace a ZIP that is already published. Make a new version.

## 10. Publish on WordPress.org

Only after the directory team has accepted the plugin.

1. Copy the content of the ZIP into `trunk`, without the line `Update URI`.
2. Copy `trunk` to `tags/<number>`.
3. Icon and banner go into the `assets` folder of the directory, not into the plugin.
4. Look at the public page and install the plugin from there once.

Do not write "available on WordPress.org" before the page exists.

## Security releases

1. Keep the report private until the fixed version is out.
2. Write the smallest correction that solves the problem, and a test for it.
3. Release it as a patch version. The lockout tests are never skipped.
4. Afterwards, publish an advisory: which versions, what could happen, what to do. Thank the person who reported it, if they agree.

## If a release goes wrong

- Say so at the top of the release text and in the changelog.
- Publish a corrected version with a new number. Do not hide or rewrite the old one.
- If people may be locked out, link to [Every way back in](../product/recovery.md) in the first sentence.
