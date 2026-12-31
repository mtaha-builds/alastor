# Automatic tests

GitHub runs these tests by itself. They need no server and no account for users, and they are free for a public repository. They publish nothing and have no key.

**State on 2026-12-29:** the files were checked for mistakes with actionlint, and their commands were run on a Windows computer. They have not yet run on GitHub or on Linux. Expect to correct something in the first run.

| Workflow | When | What |
|---|---|---|
| Checks (`checks.yml`) | Every pull request and every change of `main` | PHP syntax, feed, version numbers, all PHP tests in WordPress 6.5 with PHP 8.2 and in the newest WordPress with PHP 8.5, time of the firewall rules, build of the admin screens |
| False alarms (`false-alarms.yml`) | Mondays, and before a release | The scanner checks 100 packages from wordpress.org, in four parts |
| Before a release (`release.yml`) | Version tag such as `1.2.3`, or by hand | Both of the above, and the tag has to fit the version number in the files |
| Threat data (`threat-data.yml`), job "trial" | Before changed rules are signed | The new rules check WordPress and 25 plugins, and the time of the firewall rules is measured |

## When something is red

- **PHP tests.** The log names the test. Below it are the last lines of the PHP log.
- **ALARM in "False alarms".** The scanner reported a file of an honest package. Look at the file. Correct the rule if the file is harmless. If you decide to live with it for now, add it to `tools/benchmark/known-alarms.json`:

  ```json
  { "rule": "AL-PHP-105", "file": "wp-content/plugins/sample/file.php", "reason": "Why it is harmless", "date": "2026-12-29" }
  ```

  Never add a file without reading it. A package on wordpress.org can be infected too.
- **"Not checked".** A plugin was closed or could not be downloaded. More than one in ten makes the run fail. Replace a closed plugin in `tools/benchmark/packages.txt`.
- **Firewall rules have become too slow.** The time is compared with a fixed piece of work on the same computer, so a slow computer alone does not cause this. Find the slow rule with `php tools/benchmark/firewall.php`. If the time is really needed, store the new value with `php tools/benchmark/firewall.php limit set` and say why in the pull request.

## Run them on your computer

You need a database, PHP and [WP-CLI](https://wp-cli.org/).

```
DB_NAME=alastor_tests DB_USER=root DB_PASS=secret bash tools/ci/test-site.sh /path/to/new-site latest http://localhost:8080
export ALASTOR_TEST_WP=/path/to/new-site ALASTOR_TEST_HOST=localhost:8080 ALASTOR_BENCH_DIR=/path/to/empty-folder
php -S localhost:8080 -t "$ALASTOR_TEST_WP" tools/ci/router.php &
(cd plugin/alastor && composer install && composer test)
php tools/benchmark/false-alarms.php 600 short && php tools/benchmark/false-alarms.php gate short
```

The database must be empty and used for nothing else.

## Protect the main branch

In the repository: Settings > Rules. Require the jobs of "Checks" before a merge. Actions are fixed to one exact version by their commit number. The database image and the npm and Composer packages come from their official sources.
