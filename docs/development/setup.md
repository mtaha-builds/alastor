# Developer setup

How to run ALASTOR from the source code. If you only want to use the plugin, follow [Install](../../README.md#install) instead.

## What you need

| Tool | Version | For |
|---|---|---|
| WordPress | 6.5 or newer, on your own computer | Running the plugin |
| PHP | 8.2 or newer, with `sodium`, `mysqli`, `curl`, `mbstring`, `tokenizer` | Running the plugin and the tests |
| MySQL or MariaDB | A version that your WordPress supports | The test site |
| Node.js | 22.22.2 or newer in version 22, 24.15 or newer in version 24, or 26 and newer | Building the admin screens |
| Composer | 2 | Installing PHPUnit |

Use a test site that you can lose. Never develop on a live shop. Set this in its `wp-config.php`:

```php
define( 'WP_ENVIRONMENT_TYPE', 'local' );
define( 'WP_DEBUG', true );
define( 'WP_DEBUG_LOG', true );
```

## Set it up

1. Clone the repository.
2. Link the folder `plugin/alastor` into the plugins folder of your test site, so that you edit one copy only.

   Linux and macOS:

   ```
   ln -s /path/to/repository/plugin/alastor /path/to/site/wp-content/plugins/alastor
   ```

   Windows, in a command prompt (`cmd`):

   ```
   mklink /J "C:\path\to\site\wp-content\plugins\alastor" "C:\path\to\repository\plugin\alastor"
   ```

3. Build the admin screens:

   ```
   cd plugin/alastor
   npm ci
   npm run build
   ```

4. Activate **ALASTOR** in the test site and open it in the menu.

Without the build, the plugin runs, but its page says that the interface files are missing.

## Folders

| Folder | Content |
|---|---|
| `plugin/alastor/alastor.php` | Start file. Written so that old PHP versions can read it and show a message |
| `plugin/alastor/includes/Core/` | Shared services: settings, findings, jobs, vault, outside requests, recovery |
| `plugin/alastor/includes/<Module>/` | One folder for each feature, with a `Module.php` |
| `plugin/alastor/includes/<Module>/rules/` | Rules as JSON. Data only, never code |
| `plugin/alastor/admin/src/kit/` | Shared parts of the interface |
| `plugin/alastor/admin/src/screens/<id>/` | One folder for each screen |
| `plugin/alastor/admin/build/` | Result of the build. Do not edit it by hand |
| `plugin/alastor/tests/` | Tests |
| `docs/` | Documentation |

[CONTRACT.md](../architecture/CONTRACT.md) describes the parts of ALASTOR and the safety rules. Read it before you change something. [core-api.md](core-api.md) lists the shared services with their exact signatures.

## Work on the interface

```
npm start          # builds again after each change
npm run build      # the build for a release
npm run lint:js    # checks the style of the code
```

To build only the screens you are working on, name them:

```
ALASTOR_SCREENS=scanner,firewall npm run build
```

In PowerShell:

```powershell
$env:ALASTOR_SCREENS = 'scanner,firewall'; npm run build; Remove-Item Env:ALASTOR_SCREENS
```

Never use such a partial build for a release.

React and the `@wordpress/*` packages come from WordPress. Do not add another library that ships to users without talking about it first. Each one needs a compatible licence and an entry in the [licence inventory](../security/licence-inventory.md).

## Add a module

1. Create `includes/Example/Module.php`. ALASTOR finds the folder by itself. There is no list to edit.

   ```php
   <?php
   /**
    * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
    */

   namespace Alastor\Example;

   defined( 'ABSPATH' ) || exit;

   final class Module extends \Alastor\Core\Module {

   	public function id(): string {
   		return 'example';
   	}

   	public function label(): string {
   		return __( 'Example', 'alastor' );
   	}

   	public function boot(): void {
   		// Add hooks here. This does not run while ALASTOR_DISABLE is set.
   	}
   }
   ```

2. Everything else is optional: `defaults()` and `sanitize()` for settings, `schema()` for tables, `routes()` for REST, `jobs()` for long work, `cron()` for regular work, `privacy()` for the data it stores.
3. Add a screen in `admin/src/screens/example/index.js` only when it works from start to end.
4. Add tests, a row in the [feature matrix](../product/feature-matrix.md) and an entry in the changelog.

If a module stops with an error, ALASTOR skips it, keeps the site running, and shows the reason under **Diagnostics**.

## Rules that protect site owners

- Treat every file on the site as data. Never include, run or unserialize it.
- Check the permission and the nonce, clean the input, and write to the activity log for every change.
- Before something is removed or replaced: preview, confirmation, safe copy.
- Outside requests only through `Alastor\Core\Http`, with a declared host, a purpose and a note of what is sent. New services also go into `PRIVACY.md` and `readme.txt`.
- Never block the owner without a way back. Check `Recovery::bypass()` and `Recovery::protects_ip()`.
- Never show passwords, keys, session tokens or whole request bodies.
- "Not checked" is never shown as "clean".

## Style

- PHP follows the WordPress coding style with tabs. Short array syntax is fine.
- Every original PHP and JavaScript file starts with the copyright line shown above.
- All text for users goes through the translation functions, with the text domain `alastor`.
- Short, plain sentences. Say what happened and what to do next.

## Common problems

| Problem | Reason and solution |
|---|---|
| "The interface files are missing" | Run `npm run build` |
| A module is missing | Open **Diagnostics**. After a fatal error, ALASTOR skips the module until one of its files changes |
| Jobs wait and do not move | The site cannot reach itself. Run `wp alastor run`, or keep the page open |
| Your change does not show | Clear the browser cache, and check that the folder is a link and not a copy |
| You locked yourself out | See [Every way back in](../product/recovery.md) |
