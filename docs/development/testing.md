# Testing

A mistake in a security plugin can lock people out or delete the wrong file. So a feature counts as finished only when a test shows that it works.

## PHP tests

The tests run inside a real WordPress. They write to its database and remove what they created. **Use a test site, never a live one.** The tests refuse to start on a site that says it is a production site.

1. Set up the test site as described in [setup.md](setup.md), with `WP_ENVIRONMENT_TYPE` set to `local`, and activate ALASTOR there.
2. Install PHPUnit:

   ```
   cd plugin/alastor
   composer install
   ```

3. Tell the tests where the site is, and run them.

   Linux, macOS or Git Bash:

   ```
   ALASTOR_TEST_WP=/path/to/site composer test
   ```

   PowerShell:

   ```powershell
   $env:ALASTOR_TEST_WP = 'C:\path\to\site'
   composer test
   ```

Run one file or one test:

```
ALASTOR_TEST_WP=/path/to/site vendor/bin/phpunit tests/phpunit/CoreTest.php
ALASTOR_TEST_WP=/path/to/site vendor/bin/phpunit --filter name_of_the_test
```

If your site uses another host name than `localhost`, set `ALASTOR_TEST_HOST` as well.

No email leaves the site during the tests. It is caught and kept in memory, where a test can look at it.

The workflows in `.github` are made to run these tests for each pull request. Nobody has run them on GitHub yet. See [automatic-tests.md](../releases/automatic-tests.md).

## Write a test

- One file for each module: `tests/phpunit/<Module>Test.php`.
- Remove everything you create: files, users, options, table rows. Clean up in `tearDown()`, so that it also happens after a failure.
- Do not depend on the internet. `Http::$resolver` replaces the DNS lookup.
- Test the refusal as well as the success: no permission, no nonce, a path outside the site, a second click, a full disk.
- When you repair a bug, add a test that failed before.

Every action that changes the site needs these tests:

| Test | Question |
|---|---|
| Permission | Is a user without `alastor_manage` refused? |
| Nonce | Is a request without a valid nonce refused? |
| Confirmation | Is the action refused without the preview token, and with a used or old one? |
| Safe copy | Does the copy exist before the change, and is it equal to the original? |
| Undo | Is the file or setting exactly as before? |
| Log | Is there an entry, without passwords or keys? |

## Detection rules

Each rule needs two kinds of samples:

- **Should be found:** the text the rule is made for, and a few small changes of it.
- **Should not be found:** normal code from WordPress, plugins and themes that looks similar.

**Never put live malware into the repository**, and do not send it to anyone. Tests put harmless pieces together while they run, so that no file on disk contains a working sample. This also keeps the antivirus program of other developers quiet.

A rule without samples of normal code is not ready. False alarms teach people to ignore real ones.

## The interface

Check every screen by hand or with a browser tool:

- each state: loading, empty, no match, error, old data, no permission, success
- keyboard only: every control can be reached, the focus is visible, and dialogs close with Escape
- widths of 375, 768, 1024 and 1440 pixels, without scrolling sideways
- light and dark
- the "reduced motion" setting of the computer
- contrast of text of at least 4.5 to 1
- no errors in the browser console

## Lockout tests

Do these by hand before every release. They matter more than any other test.

1. Lock yourself out with wrong passwords. Get back in with the link by email.
2. Use the same link a second time. It must be refused.
3. Lock yourself out again. Get back in with `wp alastor unlock`.
4. Switch on two-factor login. Log in with a recovery code. Use the same code again. It must be refused. <!-- feature: two-factor -->
5. Set `ALASTOR_DISABLE`. Log in with only the password.
6. Set the firewall to blocking. Stay logged in as administrator and send requests that it blocks. Your address must not be blocked automatically. <!-- feature: firewall -->
7. Rename the plugin folder. The site must keep working.

## Site tests

Use a copy of a normal site, not an empty one.

- Activate, deactivate and activate again. Settings stay.
- Delete the plugin with and without **Delete data with the plugin**. Check the tables, options and folders afterwards.
- Stop a scan in the middle by closing the browser and restarting the web server. It must continue.
- Place a test order while the firewall is on. <!-- feature: firewall -->
- Make a backup, restore it on another test site, and use that site. <!-- feature: backups -->
- Try the oldest supported versions (WordPress 6.5, PHP 8.2) and the newest.

## Report results honestly

Write down what you tested, with which versions, and what you did not test. "Not tested" is a useful result. Do not write "works on all hosts".
