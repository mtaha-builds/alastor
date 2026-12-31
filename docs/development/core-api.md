# Core API

`includes/Core/`, namespace `Alastor\Core`. Everything is static unless noted. Times are Unix seconds (UTC). Paths use `/`. Read `docs/architecture/CONTRACT.md` first; this page holds the exact signatures.

## Module

A folder in `includes/` with `Module.php` is a module. No list to edit. The settings section, REST routes, jobs, schedule, tables and commands come from its methods.

```php
abstract class Module {
  id(): string; label(): string; boot(): void;                       // required; id: ^[a-z][a-z0-9_]{1,39}$, not "general" or "notifications"
  defaults(): array; secrets(): array; sanitize( array $in, array $old ): array;
  schema( string $charset, string $prefix ): array; routes( Rest $r ): void; jobs(): array; cron(): array;
  overview(): array; commands(): array; privacy(): array; activate(): void; deactivate(): void; uninstall(): void;
}
```

- `boot()` runs at `plugins_loaded` priority 0, and not at all while `ALASTOR_DISABLE` is set. Routes still exist then, so do not rely on `boot()` for data they need.
- The default `sanitize()` keeps the keys in `defaults()` and casts to their types. It gets the complete section. Throw `\InvalidArgumentException( $message )` to refuse a save; the user sees the message.
- `secrets()` lists keys that are stored encrypted. Read one with `Settings::secret( 'id.key' )`.
- `schema()`: dbDelta format (two spaces after `PRIMARY KEY`, one column per line, `KEY`, not `INDEX`). New or changed tables are created on the next admin, cron or CLI request; no reactivation needed.
- `cron()`: `[ 'alastor_x' => [ 'interval' => 'daily', 'callback' => ..., 'at' => '03:00' ] ]`. Intervals: `hourly, twicedaily, daily, weekly, alastor_5min, alastor_15min, alastor_30min, alastor_monthly`, or `off`. A changed interval is applied when settings are saved.
- A module that stops PHP with an error in its own code is skipped for 10 minutes, then tried again (each time twice as long, at most a day), and the owner is told. Running out of memory or time never switches a module off.
- `privacy()`: rows `[ 'data', 'purpose', 'stored', 'retention', 'leaves_site' => bool ]`.
- Tables and options named `alastor_*`, and user meta `alastor_*` or `_alastor_*`, are removed by the core at uninstall if the owner chose that. Use `uninstall()` for the rest (files, must-use plugin, `.htaccess` lines).

`Plugin::modules(): array`, `module( string $id ): ?Module`, `errors(): array`, `disabled(): bool`, `firewall_disabled(): bool`, `guard( string $where, callable $code, mixed $default ): mixed`, `Plugin::CAP = 'alastor_manage'`. Hook `alastor_loaded` fires after all modules booted.

`Plugin::quiet(): bool` is true on a page that a visitor without a sign-in only reads. Modules that such a page seldom needs wait there for one of their hooks (`Core\OnDemand`, see CONTRACT.md section 2). `Plugin::modules()` starts all of them. `Plugin::module( $id )` gives that one object without starting it, so do not rely on its hooks there.

## Settings, Crypto

```php
Settings::get( string $key, mixed $default = null ): mixed         // 'scanner.schedule'
Settings::section( string $id ): array                              // defaults + saved
Settings::update( string $id, array $values ): array                // partial values are fine; throws \InvalidArgumentException
Settings::secret( string $key ): ?string   Settings::reset( string $id ): array   Settings::visible( string $id ): array
Settings::coerce( array $in, array $defaults ): array
Crypto::encrypt( string $plain ): string   Crypto::decrypt( string $cipher ): ?string   Crypto::is_encrypted( mixed $v ): bool
Crypto::hmac( string $data, string $purpose ): string               // 64 hex characters
Crypto::rekey( string $new_auth_key, string $new_auth_salt, ?callable $write = null ): array{converted,failed,written}
```

Pass `$write`, the function that writes the new salts to `wp-config.php` and returns `true`. When it fails, every value is turned back and `written` is `false`. If PHP stops half-way, both keys open everything until the daily task has settled it. `Crypto::stored_key( string $option ): string` creates a random key once and never replaces an existing one; it throws when the stored key is damaged or the database does not answer.

Two saves at the same moment do not lose anything: `update()`, `reset()` and `seal()` run one at a time and start from what the database holds at that moment. Never write the option `alastor_settings` yourself.

A secret reaches the browser as `{ "set": true }`. Sending that back (or leaving the key out) keeps it, a string replaces it, `{ "clear": true }` removes it. Hook: `alastor_settings_saved( $section, $new, $old )`. Changing the salts makes encrypted values unreadable: whoever stores some outside the settings (2FA secrets in user meta) must handle `add_action( 'alastor_rekey', fn( callable $convert ) => ... )`, where `$convert( string $cipher ): ?string` (null: not readable, keep your old value). The hook can run more than once and in both directions, so store what `$convert` returns and nothing else. `Crypto::hmac( $data, $purpose )` gives another hash after such a change. For stored data that has to be recognised later, seal a plain hash with `Crypto::encrypt()` and convert it in the hook, as the rule packs do. If you store only the hash of a value that you do not have any more, add the purpose to `Crypto::LASTING`: its key is then carried over.

## Audit

```php
Audit::log( string $action, string $object, string $outcome, array $context = [], string $level = 'info', ?\WP_User $actor = null ): void
Audit::query( array $args = [] ): array{items,total}
```

Outcome: `success, failed, blocked, denied, partial, info`. Pass `$actor` when the acting account is not the current user yet, for example at the moment of a sign-in. Level: `info, notice, warning, critical`. Query: `action` (exact, or prefix `login.*`; list allowed), `level, outcome, object, actor_id, ip, source, search, from, to, page, per_page`. Use the object `finding:12` to show an entry in that finding's history. Strings under keys such as `password`, `token`, `secret` are redacted; numbers are kept. Also: `Redact::data( array )`, `Redact::text( string )`, `Redact::paths( string )`. Do not log every blocked request here; keep high-volume data in your own table. The log keeps at most 500,000 entries (filter `alastor_max_events`).

## Findings

```php
Findings::upsert( array $f ): int        // required: module, type, title, severity, confidence, method, object_type, object
Findings::get( int $id ): ?array
Findings::query( array $args ): array{items,total}   // severity, confidence, status ('open' works), module, type, method, object_type, rule_id, object, scan_id, search, from, to, orderby, order, page, per_page
Findings::counts( string $column, array $args = [] ): array         // [ 'high' => 3 ]
Findings::set_status( int $id, string $status, string $reason = '', ?int $expires = null ): true|WP_Error
Findings::resolve_missing( string $module, int $scan_id, array $types = [] ): int
Findings::register_action( string $id, array $action ): void
```

`scan_id` is the job id. Unknown values throw.

**A dismissal covers what the owner saw.** It ends by itself when `evidence.sha256` (SHA-256 of the object) differs or the severity is higher than at the time. Checks that report files put that hash into the evidence; without it the core reads files up to 50 MB itself. For objects that are not files, pass a hash of the content where there is one. Call `resolve_missing()` only in `finish()` of a full scan that skipped nothing.

```php
Findings::register_action( 'quarantine', [
  'label' => fn() => __( 'Quarantine file', 'alastor' ), 'description' => '...', 'danger' => true,
  'types' => [],                       // finding types or object types that always offer it; [] = only findings whose "actions" list it
  'preview' => fn( array $f ) => [ 'summary' => '...', 'changes' => [ '...' ], 'reversible' => true, 'warnings' => [] ],
  'run' => fn( array $f ) => [ 'ok' => true, 'message' => '...', 'undo_id' => 7, 'status' => 'resolved' ],  // status is optional: the core sets it
] );
```

Hooks: `alastor_finding_created( $f )`, `alastor_finding_reopened( $f )`, `alastor_finding_status( $f, $from, $to )`.

Around every action, whether it comes from a screen, the core route, WP-CLI or another module: filter `alastor_before_finding_action( null, $f, $action )`, where a `WP_Error` stops the action, and filter `alastor_finding_action_result( $result, $f, $action )`. The incident module keeps evidence in the first and starts the return watch in the second.

Evidence is kept before **every** action on an open finding, except one whose id ends in `accept`. If it cannot be kept, the action does not run. The return watch starts only when the action closed the finding (setting `incident.auto_watch`, on by default).

Shared action ids for files: `file.quarantine`, `file.clean`, `file.delete`. The id of an action that means "this is fine" ends in `accept`, so it is never proposed as a clean-up step. When a finding offers `integrity.restore`, "Remove injected code" is left out unless `evidence.block` names the block.

`evidence.block` is `{ offset, length, sha256, exact }`: the bytes to remove from a file. With `exact` set to false it was worked out from the position, and the official copy is preferred.

Filter `alastor_recheck_finding( null, ?array $f, array $was )` lets the module that made a finding look again during the return watch. Answer `[ 'state' => 'gone|clean|returned|present|changed|unknown', 'detail' => '...' ]`, or return the first argument when you cannot tell.

## Jobs

```php
Jobs::dispatch( string $type, array $scope = [], string $source = 'manual' ): int|WP_Error   // alastor_job_active has job_id in its data
Jobs::get( int $id ): ?Job   pause( int $id )   resume( int $id )   cancel( int $id ): true|WP_Error
Jobs::history( string $type = '', int $limit = 20 ): Job[]   Jobs::active( string $type = '' ): Job[]   Jobs::last_completed( string $type ): ?Job
Jobs::run( int $id, ?Budget $b = null ): ?Job                       // one slice; for tests
Jobs::register( JobHandler $h ): void                               // for tests; modules use jobs()

interface JobHandler { type(): string; label(): string; start( Job $job ): array;
  step( Job $job, array $checkpoint, Budget $budget ): StepResult; finish( Job $job, array $checkpoint ): array; }
interface JobCleanup { cleanup( Job $job, array $checkpoint ): void; }   // optional: temporary files after a cancel
interface StartableJob extends JobHandler { scope( array $input ): array|WP_Error; }   // optional: POST /jobs may start it
Jobs::beat(): bool                                                  // keeps the lock during one long piece of work; false = stop at once

StepResult::next( array $checkpoint, int $done, ?int $total = null, string $phase = '' )
StepResult::done( array $checkpoint = [] )      ->warn( string $text )
new Budget( float $seconds = 8, ?int $bytes = null );   ->ok(): bool   ->remaining(): float
```

`step()` is called again and again; work in small batches, check `$budget->ok()` and return within about 10 seconds. The lock lasts 300 seconds; in work that can take longer than a minute without a new step (also in `start()` and `finish()`), call `Jobs::beat()` in the loop. `Http` and `Vault` already do. Keep the checkpoint small: it is written after every step; put lists in your own table. After an exception or a stopped process in `start()`, `step()` or `finish()` the job is tried again, four times in all; then it fails and can be resumed.

`POST /jobs` starts only handlers that implement `StartableJob`; others answer 403 (`alastor_job_closed`). Implement it only for work that changes nothing on the site, and let `scope()` return known, checked keys. Restores, clean-ups and other jobs that change something are dispatched from the module's own `$r->confirmed()` route. `Jobs::dispatch()` in PHP is not limited.

Jobs that were paused because ALASTOR was switched off go on after the next activation. A scheduled job that a paused one blocks is logged as `job.refused` (once a day), and the overview names jobs that have been paused for more than a day. `Job` has `id, type, state, scope, source, actor_id, phase, done, total, summary, warnings, error, created_at, started_at, finished_at` and `to_array()`. Hook: `alastor_job_finished( Job $job )`.

## Paths, Vault

```php
Paths::root(): string   roots(): array                              // end with /
Paths::safe( string $path ): ?string                                // existing, inside a root, links resolved
Paths::safe_new( string $path ): ?string                            // for a file that does not exist yet
Paths::rel( string $path ): string   abs( string $rel ): string   config(): ?string   is_link( string $path ): bool
Paths::walk( string $dir, array $state, Budget $b, array $opts = [] ): array{files,state,done,skipped}
```

`rel()` writes bytes that are not valid UTF-8 as `%80` to `%FF` (and a `%` that looks like such a code as `%25`), and `abs()` and `safe()` read that form, so store the result of `rel()` and never build a path as `ABSPATH . $rel`. `Paths::encode( string $name ): string` does the same for a single name.

`walk()` options: `max` (500), `exclude` (relative paths, `*`, `**`), `max_depth` (60), `dirs`, `vault`. Pass `[]` first, then the returned `state`. `skipped` has `{path, reason}`: `link, excluded, unreadable, too_deep, special, gone`. Show these; they were not checked. On a development site the ALASTOR folder itself is a link, so it is reported as skipped.

```php
Vault::put( string $path, array $meta = [] ): int|WP_Error          // copy only; use it before you change a file
Vault::quarantine( string $path, array $meta = [] ): int|WP_Error   // copy, verify, remove the original
Vault::restore( int $id, array $opts = [] ): true|WP_Error          // [ 'overwrite' => true ] keeps a copy of the file that is there now
Vault::delete( int $id )   get( int $id ): ?array   list( array $args = [] ): array[]   read( int $id, int $max = 2097152 ): string|WP_Error
Vault::verify( int $id ): bool   dir( bool $create = true ): ?string   is_outside_web_root(): bool
```

Meta: `kind, reason, finding_id`, plus anything else. `restore()` returns `alastor_vault_exists` when a different file is in the way. `ALASTOR_VAULT_DIR` in `wp-config.php` sets another folder; each site gets a folder of its own in it. An `owner.txt` in the folder names the site it belongs to; a copy of the site (staging) gets a new folder and never touches the old one. Ask `Vault::dir()` each time and do not store its result.

## Http, Ip

```php
Http::allow( string $host, string $purpose, string $module = '', string $sends = '' ): void   // in boot(); "*.example.org" allowed
Http::get( string $url, array $opts = [] ): array|WP_Error
Http::post( string $url, array|string $body = '', array $opts = [] ): array|WP_Error          // an array is sent as JSON
Ip::client(): string   normalize( string ): string   valid_range( string ): bool   in_range( $ip, $cidr ): bool   in_any( $ip, array ): bool   is_public( $ip ): bool
```

Several modules may allow the same host. The Privacy screen then shows all purposes.

Options: `ttl, stale_ok, timeout, max_bytes, headers, stream_to, redirects`. Result: `status, body, json, headers, fetched_at, cached, stale`. Status 400 and up is a `WP_Error` with `http_status` in its data (404 means "not known there"). Show `stale`. Answers over about 1 MB packed are not cached. After a redirect to another host only `Accept`, `Content-Type` and `User-Agent` are sent on, and a POST is not repeated there. The certificate is always checked, whatever `https_ssl_verify` says. In tests set `Http::$resolver` and mock with `pre_http_request`.

## Rest

```php
$r->get|post|put|delete( string $path, callable $callback, array $args = [] )
$r->confirmed( string $path, callable $preview, callable $run, array $args = [] )
Rest::file( string $name, string $content, string $mime = 'text/plain; charset=utf-8' ): WP_REST_Response   // download
Rest::csv( array $rows ): string
```

Callbacks get a `WP_REST_Request`. `{id}` and `{x_id}` match numbers, other `{name}` match `[A-Za-z0-9._-]+`. Args are WordPress schema, or just a type: `[ 'q' => 'string' ]`. A `WP_Error` without a status becomes 400; field messages go in `data.fields`. The confirmation token is bound to user, path and all arguments except `reason`. Return `'state' => $hash` from the preview to refuse the run when the target changed in between.

Core routes: `GET /bootstrap, /overview, /settings, /settings/{section}`; `PUT|POST /settings/{section}`, `POST /settings/{section}/reset`; `GET /jobs, /jobs/{id}`, `POST /jobs` (`type, scope`; startable jobs only), `POST /jobs/{id}/tick|pause|resume|cancel`; `GET /findings` (adds `counts, page, pages`), `/findings/export`, `/findings/{id}` (adds `offered, history, related, scan`), `POST /findings/{id}/status` (`status, reason, days`), `POST /findings/bulk` (`ids, status, reason, days`), `POST /findings/{id}/actions/{action}[/preview]`; `GET /suppressions`, `DELETE /suppressions/{id}`; `GET /events, /events/export`; `GET /privacy/hosts` (`hosts, data`); `GET /diagnostics, /diagnostics/export`, `POST /diagnostics/loopback, /diagnostics/clear`; `GET /notifications/channels`, `POST /notifications/test`; `POST /recovery/unlock` (`ip`).

The page prints `window.alastorBoot`, the same data as `/bootstrap`, and `<div id="alastor-root">`.

## Rules

`Rules::load( 'scanner' )` reads every file in `includes/Scanner/rules/`, `Rules::load( 'scanner/php' )` one. `Rules::data( 'scanner/known' )` returns the `data` part of a file. `Rules::versions( 'scanner' )`, `Rules::errors()`.

```json
{ "schema": 1, "version": "1.0.0", "updated": "2026-12-28", "rules": [
  { "id": "AL-PHP-001", "version": "1", "title": "...", "severity": "high", "confidence": "medium", "pattern": "ev[a]l\\s*\\(", "flags": "i" } ] }
```

`pattern` has no delimiters; the loader checks it and adds `regex` (or `regexes` for `patterns`). Other keys are passed through. Broken rules are left out and listed in Diagnostics.

## Recovery (for everything that blocks)

- Before blocking: `if ( Plugin::firewall_disabled() || Recovery::bypass() || Recovery::protects_ip( $ip ) ) { return; }`. `bypass()` lifts blocks, never the password or 2FA. While `bypass()` is true, `wp-login.php` must be reachable.
- Put a link to `Recovery::url()` on every block page.
- `add_action( 'alastor_unlock', fn( array $c ) => ... )` with `ip` (empty when `all`), `all`, `user_id`, `source`: clear lockouts and automatic blocks.
- `Recovery::unlock( string $ip = '', string $source = 'admin', int $user_id = 0 )`, `Recovery::create_link( int $user_id ): string`, `Recovery::forget_links(): void`. Up to five links of a user work side by side, each one once.

## Notifier

Modules log events and store findings; the core mails them. To add a channel: `Notifier::register_channel( string $id, string $label, callable $send, ?callable $ready = null )`; `$send( array $message ): true|'skipped'|WP_Error` (`'skipped'`: your rules left this message out) with `kind, subject, intro, items[title, detail, severity, time, link], link, site`. `Notifier::test( string $channel )`. `Notifier::flush( true )` sends at once, ignoring quiet hours. Settings section `notifications` belongs to the core.

The words of alerts are in `Core/Alerts.php`: `Alerts::event( $row, $title )` and `Alerts::finding( $row )` return an item with `title`, `detail` (facts), `severity`, `time`, `link`, and also `how` (how serious), `todo` (one to three steps), `rank` and `subject` (the title without the name of an account, for the subject of a message). A new event without words of its own is shown with its title. `Notifier::email_problem(): ?array` says why email does not reach anybody (`why`: `address` or `failed`).

Every delivery is logged as `notification.sent`, `notification.skipped` or `notification.failed`, with the subject. Filter `alastor_event_title( string $title, string $action )` names an event in messages.

## Commands

`commands()` returns `[ 'scan' => callable( array $args, array $assoc ) ]`, run as `wp alastor scan`. Print with `Cli::line()`, `Cli::success()`, `Cli::table( $rows, $columns, $assoc )`; stop with `Cli::error()`. From PHP: `Cli::call( 'scan', [], [ 'full' => true ] )` returns `ok, output`. Core commands: `status, run, jobs, findings, unlock, recovery-link, diagnostics`.

## Tests

`ALASTOR_TEST_WP=C:/path/to/site composer test`, or `vendor/bin/phpunit --filter ScannerTest`. The bootstrap loads WordPress and stops mail. Log in with `wp_set_current_user()`; REST calls need the header `X-WP-Nonce` with `wp_create_nonce( 'wp_rest' )`.

## Added after the first version

- `Http::call( 'PUT'|'PATCH'|'DELETE', string $url, array|string $body = '', array $opts = [] ): array|WP_Error`. Same checks, options and result as `Http::post()`. Redirects are always refused.
- `Db::locked( string $name, callable $code, int $seconds = 5, bool $must = false ): mixed`. Only one process of this site runs code under a name at a time. When the lock does not come in time the code runs anyway; with `$must` it does not run and the result is `null`.
- `Redact::title( string $text ): string` for titles and subjects: `New application password: name` stays, a real secret does not.
- Filter `alastor_backup_status( null )` answers `at`, `verified`, `label` of the newest backup of the whole site.
- `Backup\Clean::last(): array` answers `clean`, the last backup of the whole site in which nothing harmful was found, and `check`, the newest one nobody has checked. Both are rows of the list or `null`. The state of one row comes from `Clean::review( [ $row ] )[0]['clean']`: `level` (`clean`, `problems`, `unknown`), `text`, `reasons`. Unknown never counts as clean.
- `Backup\AutoLook` starts the check of a new backup of the whole site by itself (job `look.auto`, every 15 minutes by `alastor_backup_look`). The type does not begin with `backup.`, so nothing waits for it. It gives way to every other job that is queued or running. The setting is `backup.check_new`.
- Filter `alastor_backup_part( null )` answers `at`, `verified`, `what` (`db`, `files` or `some`) of the newest backup that holds only a part of the site.
- `Firewall\Loader::is_ours( string $path ): bool` for the optional early start file in `mu-plugins`.
- `Firewall\Early::is_ours( string $path ): bool` is true for files of the start before WordPress with exactly the content ALASTOR gave them. Checks of files use it, so they do not report ALASTOR to its owner. Action `alastor_ip_unbanned( string $ip )` runs when a ban is lifted; an empty text means all.
- `Paths::excluded( string $rel, array $patterns ): bool` is public.
- `Hardening\Probe::is_own_request(): bool`. `Probe::get()` sends the mark in the header `X-Alastor-Check`: time, a random value and a keyed hash. It fits one address, GET only, and is accepted once within two minutes. With a valid mark a request is still checked and recorded, but the firewall and the login limits do not refuse, ban or count it. A wrong or used mark has no effect. If a proxy or CDN removes unknown headers, let this one through, or the self-tests can say "Does not work" although the protection works.
- Filter `alastor_geo_source_name( '', string $source )` gives a rule source of the country log a readable name, for example the name of a network in place of its number.
- `Firewall\Request::$free` lists fields of the body that the rules do not compare. The firewall fills it only for the answer field of an invited helper whose session and form key are valid. Bans, limits and all other fields are still checked.
- Filter `alastor_rule_file( array|null $json, string $file )`. Runs when a rule file is read, before the checks. The rule updates module uses it to put an imported pack in place of a built-in file.

- `Host::managed(): ?array` (`id`, `name`), `Host::core_is_read_only(): bool`, `Host::reads_htaccess(): bool`, `Host::facts(): array`. Filters for tests and for hosts that are not recognised: `alastor_host`, `alastor_core_read_only`, `alastor_reads_htaccess`. They choose settings and texts; none of them marks a file as safe.
- `Host::owns( string $path ): bool` is true only for a file that PHP can write neither itself nor through its folders, with another owner than PHP, from the place WordPress itself comes from. Show `Host::note()` and offer no action for such a file.
- `Leftovers::sweep(): int` runs once a day and deletes temporary files older than a day that `Paths::temp()` named and that a stopped request left behind. Always take temporary names next to a target from `Paths::temp()`.
- `Host::no_cache(): void` before every answer that depends on the visitor.
- `Jetpack::signed(): ?array` (`type` `blog` or `user`, `user_id`). Jetpack's own code checks the signature. Ask from `plugins_loaded` on. A name, header or address is never a reason for trust.
- `Jetpack::connected(): bool` with the filter `alastor_jetpack_connected`; `Jetpack::protects_ip( string $ip ): bool` for automatic bans; `Jetpack::needs_ranges(): bool` says whether anything here bans by itself; `Jetpack::two_step( int $user_id ): bool` with the filter `alastor_host_two_step`. It is no while WooCommerce is active, because its sign-in form takes the password alone; sign-in forms of other plugins are not seen.
- `VaultCheck::run(): string` tests over HTTP whether the vault can be opened: `outside`, `closed`, `open` or `unknown`. `closed` needs a refusal for the test file and, right after it, a normal answer for a public file of WordPress. `VaultCheck::needs_encryption(): bool`.

### Updates with a way back (`SafeUpdate/`)

- `Signs::waiting( bool $sizes ): array` answers each waiting update with `verdict` (`none`, `look`, `soon`), `label`, `signs` (`id`, `level` `stop`, `look` or `note`, `text`), `holes` and `left`. Only facts of this site. A `note` is something unknown and never changes the verdict.
- `Pages::plan()`, `Pages::look( $plan )` and `Pages::compare( $before, $after )` open a few pages like a visitor and compare them. `state` is `same`, `broken` or `unknown`; never show `unknown` as working. The asked page gets the header `X-Alastor-Look` beside the mark of `Probe`, and then sends no data to other servers through the HTTP functions of WordPress.
- Jobs `backup.update` and `backup.undo`. The names start with `backup.`, so they never run beside a backup or a restore. Routes: `GET /safe-update`, `GET /safe-update/{key}`, `POST /safe-update/{key}/check`, and with a preview `/safe-update/run` and `/safe-update/{key}/undo`.
- Options: `alastor_safe_updates` (last 30), `alastor_safe_update_watch` (until when errors are noted) and `alastor_safe_update_errors`.

## Trying a screen before the full build

The ALASTOR page prints the libraries and `window.alastorBoot` even when `admin/build/` is missing. Build to your own folder, open `admin.php?page=alastor` in Puppeteer and add `index.css` with `page.addStyleTag()` and `index.js` with `page.addScriptTag()`. If `admin/build/` already exists, answer the requests for its two files with yours (`page.setRequestInterception`).
