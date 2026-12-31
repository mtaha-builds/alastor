# ALASTOR build contract

Every module is written against this file. If code and this file disagree, fix the code, or change this file and say so.

## 0. Two rules for every area


- **No exception by name.** ALASTOR never skips a file because of its name, and recognises its own files only by the hashes in its own file list.


- **Between modules.** Firewall: answer the filter `alastor_edge_bans` with a list of `[ ip, until (unix time or 0), reason ]` as keyed arrays, so the edge module can pass bans to the owner's own Cloudflare account. New in the core: `Http::call()` for PUT, PATCH and DELETE, and the filter `alastor_rule_file` (see the end of core-api.md).

## 1. Facts

| Item | Value |
|---|---|
| Plugin folder | `plugin/alastor/` |
| Version | 1.0.1 |
| Requires | WordPress 6.5+, PHP 8.2+ |
| Author | Muhammad Taha (only) |
| Licence | GPL-2.0-or-later (WordPress plugins are distributed under the GPL) |
| Text domain | `alastor` |
| PHP namespace | `Alastor\` mapped to `includes/` (own autoloader, no Composer at runtime) |
| Prefixes | functions, hooks and options `alastor_`, constants `ALASTOR_`, tables `{$wpdb->prefix}alastor_`, CSS `.al-`, REST `alastor/v1` |
| Capability | `alastor_manage` (granted to administrators; on multisite only to super admins) |
| Off switch | `define( 'ALASTOR_DISABLE', true );` stops all protection; `ALASTOR_FIREWALL_DISABLE` stops only the firewall |

File header of every original PHP/JS file: `Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later`. No other author name anywhere.

No cloud, no paid tier, no licence keys, no "coming soon" screens. A screen exists only when it works end to end.

## 2. Modules

`Alastor\Core\Plugin` boots every folder in `includes/` that has a `Module.php`. Nobody edits a shared list. A module that throws (a `ParseError` included) is skipped, recorded, and shown in Diagnostics; the site keeps working.

```php
namespace Alastor\Scanner;
final class Module extends \Alastor\Core\Module {
    public function id(): string { return 'scanner'; }
    public function label(): string { return __( 'Malware scanner', 'alastor' ); }
    public function defaults(): array { return [ 'schedule' => 'daily' ]; }           // settings section "scanner"
    public function sanitize( array $in, array $old ): array { ... }                  // called on every settings save
    public function schema( string $charset, string $prefix ): array { return [ "CREATE TABLE {$prefix}alastor_x (...) $charset;" ]; } // dbDelta
    public function boot(): void { ... }                                             // hooks; runs at plugins_loaded
    public function routes( \Alastor\Core\Rest $r ): void { ... }                       // rest_api_init
    public function jobs(): array { return [ new ScanJob() ]; }                       // JobHandler instances
    public function cron(): array { return [ 'alastor_scanner_daily' => [ 'interval' => 'daily', 'callback' => [ $this, 'daily' ] ] ]; }
    public function overview(): array { return [ ... ]; }                             // see 7
    public function commands(): array { return [ 'scan' => [ $this, 'cli_scan' ] ]; } // wp alastor scan
    public function activate(): void {}  public function deactivate(): void {}  public function uninstall(): void {}
}
```

Everything except `id`, `label` and `boot` has an empty default in the base class.

On a page that a visitor without any sign-in only reads, the modules in `Core\OnDemand::LATER` wait: they start at the first use of one of the hooks listed there. Every other request (POST, admin, login, REST, XML-RPC, cron, command line, multisite, any sign-in cookie or header) starts all modules at once. A module that is not in that list always starts, so a new module needs no entry. Whoever adds a hook to a listed module adds its name to the list too; `OnDemandTest` fails otherwise. A module that protects such pages themselves (firewall, countries, tripwires, hardening) never waits.

## 3. Core services (all static, `Alastor\Core\*`)

- `Settings::get( 'scanner.schedule', $default )`, `Settings::section( 'scanner' ): array`, `Settings::update( 'scanner', array $values ): array`. One option, `alastor_settings`. Secrets go through `Crypto`, are never returned by REST (return `"set": true`).
- `Crypto::encrypt( string ): string`, `Crypto::decrypt( string ): ?string` (libsodium secretbox; key derived from a stored random key plus the WordPress salts), `Crypto::hmac( string $data, string $purpose ): string`.
- `Audit::log( string $action, string $object, string $outcome, array $context = [], string $level = 'info' ): void` writes to `alastor_events` with actor, IP, time. Secrets are redacted by key name. It fires `do_action( 'alastor_event', $event )`. Actions are dotted, e.g. `scan.started`, `login.failed`, `file.quarantined`.
- `Findings::upsert( array $f ): int`. Fields: `module, type, rule_id, rule_version, title, severity (critical|high|medium|low|info), confidence (confirmed|high|medium|low), method (signature|heuristic|integrity|vulnerability|persistence|configuration|behaviour), object_type (file|user|option|cron|post|plugin|theme|core|setting|request|url), object (string), reason, evidence (array, redacted, max 8 KB), recommendation, limitation, fingerprint (sha1 of module, rule and object by default), scan_id, actions (array of action ids)`. Same fingerprint updates `last_seen`; a resolved one becomes `reopened` and `times_returned` rises. Suppressed fingerprints stay `dismissed`.
- `Findings::query( array $args ): array{items,total}`, `get( int )`, `set_status( int, string $status, string $reason )`, `resolve_missing( string $module, int $scan_id, array $types )` closes findings the newest full scan no longer sees. Status: `new, acknowledged, investigating, resolved, dismissed, reopened`. A dismissal needs a reason and may expire. Hooks: `alastor_finding_created`, `alastor_finding_reopened`, `alastor_finding_status`.
- `Findings::register_action( string $id, array{label,description,danger:bool,types:array,preview:callable,run:callable} )`. The finding page shows these. `preview( array $finding ): array{summary,changes[],reversible:bool,warnings[]}`, `run( array $finding ): array{ok,message,undo_id?}`.
- `Jobs::dispatch( string $type, array $scope = [], string $source = 'manual' ): int|WP_Error` (refuses a second active job of the same type), `Jobs::get`, `Jobs::cancel`, `Jobs::pause`, `Jobs::resume`, `Jobs::history( string $type, int $limit )`. States: `queued, running, paused, cancelling, cancelled, completed, completed_with_warnings, failed, stale`. `POST /jobs` starts only handlers that implement `StartableJob` (work that changes nothing on the site; its `scope( array $input )` checks the input); all others are started from the module's own `confirmed()` route. The runner uses short time slices from WP-Cron, a loopback request, `wp alastor run`, and the admin app's poll (`POST /jobs/{id}/tick`), with an expiring lock, so closing the browser does not stop it.
- `interface JobHandler { type(): string; label(): string; start( Job $job ): array /* checkpoint */; step( Job $job, array $checkpoint, Budget $budget ): StepResult; finish( Job $job, array $checkpoint ): array /* summary */; }`. `Budget::ok(): bool` covers time (default 8 s) and memory (60% of the limit). `StepResult::next( array $checkpoint, int $done, ?int $total, string $phase )`, `StepResult::done( array $checkpoint )`, `->warn( string )`. A step must be safe to repeat.
- `Paths::root()`, `Paths::roots()`, `Paths::safe( string $path ): ?string` (canonical, inside an allowed root, no symlink escape; returns null otherwise), `Paths::rel( string )`, `Paths::walk( string $dir, array $state, Budget $b, array $opts )` resumable traversal that never follows links.
- `Vault::put( string $source_path, array $meta ): int|WP_Error`, `restore( int )`, `delete( int )`, `list()`. The original bytes are stored encrypted as `<random>.alvault` in `Vault::dir()` (outside the web root when writable, else `wp-content/alastor-vault-<random>/` with deny rules), so a quarantined file can neither run nor be fetched. Original hash, permissions and path are kept; restore verifies the hash.
- `Http::get( string $url, array $opts )`, `Http::post(...)`: HTTPS only, host allowlist declared by the module (`Http::allow( 'api.wordpress.org', 'purpose' )`), TLS verified, private addresses refused, size cap, cached with `fetched_at`. The Privacy screen lists every allowed host and purpose. `Http::forget( $host )` deletes the record of contacts with a host. The option `same_host` of `Http::get()` stops at a redirect to another host.
- `Rest`: `$r->get( '/scanner/history', [ $this, 'history' ], $args )`, `->post`, `->put`, `->delete`. Always checks `alastor_manage` and the REST nonce. Return an array or `WP_Error`. For disruptive actions use `$r->confirmed( '/path', $preview_callback, $run_callback, $args )`: `POST /path/preview` returns `{preview, token}` and `POST /path` needs that token (single use, 10 minutes, bound to user and arguments).
- `Notifier` listens to `alastor_event` and the finding hooks. Modules never send mail themselves.
- `Rules::load( string $set ): array` reads data-only JSON from `includes/<Module>/rules/*.json`, validated against a schema. Remote code is never run.
- `Core\Ip::client(): string` uses `REMOTE_ADDR`; proxy headers count only when the request comes from a proxy listed in the settings.

## 4. Safety rules

1. Files found on the site are read as data. Never include, eval, unserialize or execute them. Use `token_get_all` or bounded regex; set `pcre.backtrack_limit` guards; cap file size.
2. Every state change: capability, nonce, validated input, audit entry. Every destructive one: preview, confirmation, recovery copy first.
3. `$wpdb->prepare` always; escape on output; no `dangerouslySetInnerHTML`.
4. Never show password hashes, session tokens, salts, keys or full request bodies. Redact evidence.
5. Never lock out the owner: the current administrator's IP is never auto-blocked while logged in, and `ALASTOR_DISABLE`, `wp alastor unlock` and a one-time recovery link by email always work.
6. Risky protection ships in monitor mode or off, and says so.
7. "Not scanned", "unreadable" and "unverifiable" are never shown as clean. Stale data is marked stale.
8. Claims stay exact: "detects supported indicators", never "100%", "guaranteed", "certified", "zero impact".
9. Malware rule patterns can trigger antivirus on the developer's or customer's computer. Write regexes so the rule file does not itself contain a working payload (character classes such as `ev[a]l`), and build test fixtures at run time from harmless pieces.

## 5. Admin app

React via `@wordpress/scripts`, one bundle in `admin/build/`, `@wordpress/element`, `api-fetch`, `i18n`. No other runtime library.

Screens register themselves: `admin/src/screens/<id>/index.js` is found with `require.context`:

```js
export default { id: 'scanner', group: 'protection', order: 10, label: __( 'Malware scanner', 'alastor' ), icon: 'scan', component: ScannerScreen };
```

Groups: `overview`, `protection`, `operations`, `configuration`. Address: `admin.php?page=alastor#/scanner/sub?x=1`. `useRoute()` gives `{ screen, parts, query, go }`. A screen's own styles go in `admin/src/screens/<id>/style.scss`, using tokens only.

`admin/src/kit/` is the only component source (list and props in `docs/development/ui-kit.md`): `Page, Section, Panel, Button, Tag, Severity, Confidence, Status, DataTable, Toolbar, Search, Filter, Tabs, Field, Input, Textarea, Select, Switch, Checkbox, Dialog, ConfirmAction, Drawer, Notice, Empty, ErrorState, Skeleton, Progress, JobProgress, Timeline, Diff, Code, Path, Hash, KeyValue, Meter, BarChart, LineChart, Copy, Tooltip, Icon, useApi, api, useJob, useToast, useRoute, fmt`. `SettingsForm` renders a module's settings section.

Each screen has loading, empty, no-match, error, stale, permission and success states, works with the keyboard, at 375 px and up, in light and dark, and in reduced motion.

## 6. Look

Source: the ALASTOR mark in `assets/brand/`. A metal hood on black with one amber eye, over a thin line of warm light.

- **Idea:** one watcher over a line of days. It looks at what matters most, or at the day you choose. Below it are two halves with one vertical seam: *What happened* (findings, changes, blocked requests) and *Where someone could get in* (open doors, vulnerable parts, ways back in).
- **Signature:** the horizon, a 1 px line of amber light. It is the scan progress line, the active-navigation mark and the focus of an empty state. In a drawing it is the one lit line. It appears nowhere else.
- **Drawings:** nine, made of the parts of the logo, by `tools/art.cjs`. Only for a page that is empty as a whole, for the first visit and for the end of a scan. A small empty place, "nothing matches" and an error stay plain text. A drawing never says that a site is safe, and the text beside it says everything without it.
- **Colour:** neutral blacks and pewter, not blue-grey. Dark: `--al-bg #0b0b0c`, `--al-surface #131315`, `--al-raised #1b1b1e`, `--al-line #2a2a2e`, `--al-text #ece9e4`, `--al-dim #a19d96`, `--al-metal #d3cec6`, `--al-amber #e8a552`. Light: `--al-bg #f3f2f0`, `--al-surface #ffffff`, `--al-raised #faf9f8`, `--al-line #dcdad6`, `--al-text #17171a`, `--al-dim #63605b`, `--al-metal #4a4843`, `--al-amber #a86413`. Severity has its own tokens (critical, high, medium, low, info), always with a word and a shape, contrast 4.5:1 or better.
- **Type:** Instrument Sans (variable, OFL) for the interface, JetBrains Mono (variable, OFL) for paths, hashes, code and evidence only, with its joined code signs switched off so that evidence reads exactly as written. Both bundled locally; neither licence reserves a font name. Numbers are tabular.
- **Shape:** 6 px radius on controls, 10 px on panels, hairlines instead of shadows, dense tables, generous page margins. Panels are used to group, not to decorate; most content sits directly on the page.
- **Motion:** 100 to 200 ms, on state change only, and 240 ms for panels of full height and for a title that travels to its page. The light of a running job moves at the pace of the server's answers, and its end and the drawing after it may take up to 640 ms, once. Movement never holds a change back. Nothing loops when idle. With reduced motion only fades remain.
- **Avoid:** gradient text, glass, glow borders, emoji, rounded icon tiles, a row of identical stat cards, uppercase micro-labels above headings, invented scores, charts without a question behind them.

Study Linear, Stripe, Vercel, Cloudflare, Raycast, Datadog and 1Password for hierarchy, speed and clarity. Do not copy their layouts, wording or identity.

## 7. Overview data

`Module::overview()` returns any of:

```php
[ 'state' => [ 'level' => 'ok|attention|problem|unknown', 'text' => '...', 'checked_at' => 1766000000 ],
  'back'  => [ [ 'label' => '...', 'value' => 12, 'detail' => '...', 'link' => '#/firewall' ] ],
  'ahead' => [ [ 'label' => '...', 'value' => 2, 'detail' => '...', 'link' => '#/persistence', 'level' => 'attention' ] ],
  'next'  => [ [ 'title' => '...', 'why' => '...', 'link' => '#/...', 'priority' => 1 ] ] ]
```

It must be cheap: stored results only, no scanning.

## 8. Tests

PHPUnit in `plugin/alastor/tests/phpunit/<Module>Test.php`, run with `composer test` against the WordPress install named in `ALASTOR_TEST_WP`. Tests clean up what they create. Fixtures are harmless and live in `tests/fixtures/`. No live malware.
