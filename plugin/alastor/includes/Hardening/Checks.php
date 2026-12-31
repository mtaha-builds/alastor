<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Hardening;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Paths;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * What ALASTOR looks at, why, and what it finds now. States: ok, attention,
 * problem, unknown (could not be checked) and info (no judgement).
 */
final class Checks {

	public const PROBES = 'alastor_hardening_probes';

	/** @return array<string,string> */
	public static function groups(): array {
		return [
			'files'    => __( 'Files and server', 'alastor' ),
			'config'   => __( 'WordPress settings', 'alastor' ),
			'access'   => __( 'Access and accounts', 'alastor' ),
			'visible'  => __( 'What visitors can see', 'alastor' ),
			'browser'  => __( 'Browser protection', 'alastor' ),
			'software' => __( 'Software', 'alastor' ),
		];
	}

	/** What is wrong when a check fails, in plain words. The titles in all() say what should be the case. */
	public static function problem( string $id, string $title = '' ): string {
		return [
			'uploads_php'        => __( 'PHP can run in the uploads folder', 'alastor' ),
			'listing'            => __( 'Visitors can see lists of the files in your folders', 'alastor' ),
			'files'              => __( 'Logs, backups or settings files can be opened from the web', 'alastor' ),
			'permissions'        => __( 'Some files are writable for every user of the server', 'alastor' ),
			'db_user'            => __( 'The database user has more rights than it needs', 'alastor' ),
			'file_editor'        => __( 'The code editor in the dashboard is on', 'alastor' ),
			'debug_display'      => __( 'Error messages are shown to visitors', 'alastor' ),
			'debug_log'          => __( 'The error log can be opened from the web', 'alastor' ),
			'salts'              => __( 'The security keys are missing or weak', 'alastor' ),
			'unfiltered'         => __( 'Some users can save scripts in posts', 'alastor' ),
			'updates'            => __( 'WordPress does not install its security updates by itself', 'alastor' ),
			'xmlrpc'             => __( 'XML-RPC is open', 'alastor' ),
			'pingback'           => __( 'Pingbacks are on', 'alastor' ),
			'app_passwords'      => __( 'Application passwords are switched on', 'alastor' ),
			'default_role'       => __( 'New accounts start with more rights than a subscriber', 'alastor' ),
			'admin_name'         => __( 'An administrator is called "admin"', 'alastor' ),
			'admin_count'        => __( 'Many people are administrators', 'alastor' ),
			'display_name'       => __( 'Public names give away sign-in names', 'alastor' ),
			'user_names'         => __( 'Visitors can list sign-in names', 'alastor' ),
			'version'            => __( 'The WordPress version is in the page source', 'alastor' ),
			'powered_by'         => __( 'The PHP version is sent to visitors', 'alastor' ),
			'https'              => __( 'The site does not use HTTPS everywhere', 'alastor' ),
			'cookies'            => __( 'Sign-in cookies can travel without HTTPS', 'alastor' ),
			'header_nosniff'     => __( 'Browsers may guess file types', 'alastor' ),
			'header_frame'       => __( 'Other sites can frame your pages', 'alastor' ),
			'header_referrer'    => __( 'Other sites can see full addresses of your pages', 'alastor' ),
			'header_permissions' => __( 'Scripts can ask for camera, microphone and location', 'alastor' ),
			'header_hsts'        => __( 'Browsers do not remember to use HTTPS', 'alastor' ),
			'php'                => __( 'This PHP version gets no security fixes', 'alastor' ),
			'unused'             => __( 'Unused plugins or themes are installed', 'alastor' ),
		][ $id ] ?? $title;
	}

	/** id => group, title, benefit, risk, compat, fix (config, htaccess, switch, option, perms, salts or empty), manual. */
	public static function all(): array {
		$none = __( 'No known problem.', 'alastor' );
		$head = __( 'A page builder or cache that sends its own header keeps it; ALASTOR does not add a second one.', 'alastor' );
		return [
			'uploads_php'   => [ 'files', __( 'PHP does not run in the uploads folder', 'alastor' ), __( 'Uploads should hold pictures and documents. If an attacker manages to upload a PHP file, it cannot run.', 'alastor' ), __( 'Low. A few old plugins run PHP from uploads and would stop working.', 'alastor' ), __( 'Works on Apache and LiteSpeed. On nginx, add the shown rule to the server settings.', 'alastor' ), 'htaccess', '' ],
			'listing'       => [ 'files', __( 'Folders do not list their files', 'alastor' ), __( 'Visitors cannot browse your folders and find backups or private files.', 'alastor' ), __( 'Low. Only pages that show a folder list on purpose stop working.', 'alastor' ), __( 'Some hosts do not allow this setting. ALASTOR notices that and puts the old file back.', 'alastor' ), 'htaccess', '' ],
			'files'         => [ 'files', __( 'Logs, backups and settings files are closed', 'alastor' ), __( 'Files such as debug.log, .env, .sql and .bak can hold paths, addresses and passwords.', 'alastor' ), __( 'Low. Links to files with these endings stop working for everyone.', 'alastor' ), __( 'Zip files stay reachable, because shops offer them as downloads.', 'alastor' ), 'htaccess', '' ],
			'permissions'   => [ 'files', __( 'Files are not writable for every user of the server', 'alastor' ), __( 'On shared hosting, another customer could otherwise change your files.', 'alastor' ), __( 'Low. If the web server only had access through this right, updates may ask for a password.', 'alastor' ), __( 'Unix servers only. Windows uses other rights that PHP cannot read.', 'alastor' ), 'perms', '' ],
			'db_user'       => [ 'files', __( 'The database user has only the rights it needs', 'alastor' ), __( 'A hole in one plugin then cannot reach the other databases on the server.', 'alastor' ), __( 'Medium. Wrong rights stop the whole site.', 'alastor' ), $none, '', __( 'Create a database user that has rights on this one database, in the panel of your host, then put its name and password into wp-config.php.', 'alastor' ) ],

			'file_editor'   => [ 'config', __( 'The code editor in the dashboard is off', 'alastor' ), __( 'Someone who gets into an administrator account cannot write code into a theme or plugin with two clicks.', 'alastor' ), __( 'Low. You edit code over SFTP or your code editor instead.', 'alastor' ), $none, 'config', '' ],
			'debug_display' => [ 'config', __( 'Errors are not shown to visitors', 'alastor' ), __( 'Error messages show folder names and parts of the code.', 'alastor' ), __( 'None for visitors. Developers read errors in the log instead.', 'alastor' ), $none, 'config', '' ],
			'debug_log'     => [ 'config', __( 'The error log cannot be opened from the web', 'alastor' ), __( 'The log often holds paths, database errors and email addresses.', 'alastor' ), __( 'Low.', 'alastor' ), __( 'Uses the rule "Logs, backups and settings files are closed".', 'alastor' ), 'htaccess', '' ],
			'salts'         => [ 'config', __( 'The security keys are set and strong', 'alastor' ), __( 'The keys protect sign-in cookies. New ones end every session at once, a stolen one included.', 'alastor' ), __( 'Medium. Everybody, you included, has to sign in again.', 'alastor' ), __( 'ALASTOR takes its own stored data along. Do not change the keys by hand, or ALASTOR cannot read that data any more. Another plugin that encrypts with these keys may need its password again.', 'alastor' ), 'salts', '' ],
			'unfiltered'    => [ 'config', __( 'Nobody can save scripts in posts', 'alastor' ), __( 'A stolen editor account cannot put a script into a page.', 'alastor' ), __( 'Medium. Embedded scripts and some iframes are removed when a post is saved.', 'alastor' ), __( 'Not useful when you paste tracking or form code into posts.', 'alastor' ), 'config', '' ],
			'prefix'        => [ 'config', __( 'Database table prefix', 'alastor' ), __( 'For information. Another prefix than wp_ stops only very simple attacks.', 'alastor' ), __( 'High. A failed change breaks the site.', 'alastor' ), __( 'ALASTOR does not recommend changing it on a running site.', 'alastor' ), '', '' ],
			'updates'       => [ 'config', __( 'WordPress installs its security updates by itself', 'alastor' ), __( 'Small security releases arrive within hours.', 'alastor' ), __( 'Very low. These releases contain fixes only.', 'alastor' ), __( 'Sites that are updated through version control handle this elsewhere.', 'alastor' ), '', __( 'Remove AUTOMATIC_UPDATER_DISABLED and WP_AUTO_UPDATE_CORE from wp-config.php, or set WP_AUTO_UPDATE_CORE to "minor".', 'alastor' ) ],

			'xmlrpc'        => [ 'access', __( 'XML-RPC is closed', 'alastor' ), __( 'This old interface lets attackers try many passwords in one request.', 'alastor' ), __( 'Medium. Everything that signs in through XML-RPC stops.', 'alastor' ), __( 'Jetpack, the old WordPress phone app and some publishing tools need it.', 'alastor' ), 'switch', '' ],
			'pingback'      => [ 'access', __( 'Pingbacks are off', 'alastor' ), __( 'Pingbacks can be misused to send requests to other sites in your name.', 'alastor' ), __( 'Low. Other blogs can no longer announce links to you.', 'alastor' ), __( 'Jetpack keeps working.', 'alastor' ), 'switch', '' ],
			'app_passwords' => [ 'access', __( 'Application passwords', 'alastor' ), __( 'They skip the second sign-in step. Switch them off when no app uses them.', 'alastor' ), __( 'Medium. Every app that signs in with one stops.', 'alastor' ), __( 'The WordPress phone app, automation services and WooCommerce tools may use them.', 'alastor' ), 'switch', '' ],
			'default_role'  => [ 'access', __( 'New accounts start as subscribers', 'alastor' ), __( 'Somebody who registers cannot write posts or change settings.', 'alastor' ), __( 'Low.', 'alastor' ), __( 'Shops and membership plugins set their own role and are not affected.', 'alastor' ), 'option', '' ],
			'admin_name'    => [ 'access', __( 'No administrator is called "admin"', 'alastor' ), __( 'It is the first name every password attack tries.', 'alastor' ), __( 'Low.', 'alastor' ), $none, '', __( 'WordPress cannot rename an account. Create a new administrator, sign in with it, then delete the old one and give its posts to the new account.', 'alastor' ) ],
			'admin_count'   => [ 'access', __( 'Few people are administrators', 'alastor' ), __( 'Every administrator account is a full key to the site.', 'alastor' ), __( 'Low.', 'alastor' ), $none, '', __( 'Go through the list of administrators. Give people who only write the role Editor or Author, and remove accounts nobody uses.', 'alastor' ) ],
			'display_name'  => [ 'access', __( 'Public names differ from sign-in names', 'alastor' ), __( 'The author line under a post does not give away half of the sign-in.', 'alastor' ), __( 'None.', 'alastor' ), $none, '', __( 'Open the profile of each listed user, enter a nickname and choose it as the public name.', 'alastor' ) ],

			'user_names'    => [ 'visible', __( 'Visitors cannot list sign-in names', 'alastor' ), __( 'The REST API and author addresses otherwise show the names of authors.', 'alastor' ), __( 'Low. Author pages stay; only the number form and the user list close for visitors.', 'alastor' ), __( 'A separate front end that reads authors through the REST API without signing in needs it open.', 'alastor' ), 'switch', '' ],
			'version'       => [ 'visible', __( 'The WordPress version is not in the page source', 'alastor' ), __( 'Simple scanners find less. It does not replace updates.', 'alastor' ), __( 'None.', 'alastor' ), __( 'Browsers load styles and scripts once more after the change.', 'alastor' ), 'switch', '' ],
			'powered_by'    => [ 'visible', __( 'The PHP version is not sent', 'alastor' ), __( 'Attackers do not learn which PHP holes to try.', 'alastor' ), __( 'None.', 'alastor' ), __( 'Pages served by WordPress only. "expose_php = Off" in php.ini covers everything.', 'alastor' ), 'switch', '' ],

			'https'         => [ 'browser', __( 'The site uses HTTPS everywhere', 'alastor' ), __( 'Passwords and cookies cannot be read on the way.', 'alastor' ), __( 'Low with a valid certificate.', 'alastor' ), $none, '', __( 'Turn on the certificate in the panel of your host. Then change both addresses under Settings, General to https and let the host forward http to https.', 'alastor' ) ],
			'cookies'       => [ 'browser', __( 'Sign-in cookies travel only over HTTPS', 'alastor' ), __( 'Nobody on the same network can take over a session.', 'alastor' ), __( 'Low. Needs a working certificate.', 'alastor' ), $none, 'config', '' ],
			'header_nosniff'     => [ 'browser', __( 'Browsers do not guess file types', 'alastor' ), __( 'An uploaded text file is not run as a script.', 'alastor' ), __( 'Very low.', 'alastor' ), $head, 'switch', '' ],
			'header_frame'       => [ 'browser', __( 'Other sites cannot frame your pages', 'alastor' ), __( 'Stops tricks that put your site invisibly under a false button.', 'alastor' ), __( 'Low. Pages you embed on another domain stop showing.', 'alastor' ), $head, 'switch', '' ],
			'header_referrer'    => [ 'browser', __( 'Other sites see only your domain as the source', 'alastor' ), __( 'Full addresses, which can hold private parts, are not passed on.', 'alastor' ), __( 'Very low.', 'alastor' ), $head, 'switch', '' ],
			'header_permissions' => [ 'browser', __( 'Camera, microphone and location are off', 'alastor' ), __( 'A script that sneaks in cannot ask for them.', 'alastor' ), __( 'Low. A store finder or a video call on your site needs them.', 'alastor' ), $head, 'switch', '' ],
			'header_hsts'        => [ 'browser', __( 'Browsers remember to use HTTPS', 'alastor' ), __( 'After the first visit, a browser never opens the site without encryption.', 'alastor' ), __( 'Medium. For 30 days browsers refuse the site when the certificate fails.', 'alastor' ), __( 'Only for sites that stay on HTTPS. ALASTOR sends it for 30 days and not for subdomains.', 'alastor' ), 'switch', '' ],

			'php'           => [ 'software', __( 'PHP gets security fixes', 'alastor' ), __( 'Old PHP versions keep known holes for good.', 'alastor' ), __( 'Medium. Old plugins may fail on a new version.', 'alastor' ), __( 'Try the new version on a copy of the site first.', 'alastor' ), '', __( 'Choose a newer PHP version in the panel of your host.', 'alastor' ) ],
			'unused'        => [ 'software', __( 'No unused plugins or themes', 'alastor' ), __( 'Files of an inactive plugin can still be opened from outside.', 'alastor' ), __( 'Low.', 'alastor' ), __( 'Keep one default theme as a reserve.', 'alastor' ), '', __( 'Delete what you do not use on the Plugins and Themes pages.', 'alastor' ) ],
		];
	}

	/** Opens this site from the server and stores what a visitor gets. */
	public static function probe(): array {
		$log  = self::log_url();
		$got  = Probe::many( array_filter( [
			'home'   => home_url( '/' ),
			'list'   => trailingslashit( wp_upload_dir( null, false )['baseurl'] ),
			'xmlrpc' => site_url( 'xmlrpc.php' ),
			'users'  => rest_url( 'wp/v2/users?per_page=5' ),
			'readme' => site_url( 'readme.html' ),
			'log'    => $log,
		] ), [ 'max' => 400000 ] );
		$home = $got['home'];
		$p    = [ 'reach' => $home['status'] > 0 && $home['status'] < 500, 'home' => $home['status'], 'error' => $home['error'] ?: ( $home['status'] >= 500 ? 'HTTP ' . $home['status'] : '' ), 'headers' => array_intersect_key( $home['headers'], array_flip( [ 'x-content-type-options', 'x-frame-options', 'referrer-policy', 'permissions-policy', 'strict-transport-security', 'content-security-policy', 'content-security-policy-report-only', 'x-powered-by', 'server', 'x-pingback', 'location' ] ) ) ];
		if ( $p['reach'] ) {
			$v              = get_bloginfo( 'version' );
			$p['version']   = str_contains( $home['body'], 'content="WordPress ' . $v ) || str_contains( $home['body'], 'ver=' . $v );
			$p['missed']    = array_keys( array_filter( $got, static fn( $r ) => 0 === $r['status'] || $r['status'] >= 500 ) );
			$p['uploads']   = self::run_test();
			$list           = $got['list'];
			$p['listing']   = 200 === $list['status'] && (bool) preg_match( '~<title>\s*Index of|Directory listing|Parent Directory~i', $list['body'] );
			$p['xmlrpc']    = $got['xmlrpc']['status'];
			$users          = $got['users'];
			$rows           = 200 === $users['status'] ? json_decode( $users['body'], true ) : null;
			$p['users']     = is_array( $rows ) ? count( $rows ) : 0;
			$p['readme']    = 200 === $got['readme']['status'];
			$p['log']       = in_array( $got['log']['status'] ?? 0, [ 200, 206 ], true );
			if ( 'https' === wp_parse_url( home_url(), PHP_URL_SCHEME ) ) {
				$plain         = Probe::get( set_url_scheme( home_url( '/' ), 'http' ), [ 'max' => 1024 ] );
				$p['redirect'] = $plain['status'] >= 300 && $plain['status'] < 400 && str_starts_with( $plain['headers']['location'] ?? '', 'https://' ) ? 'yes' : ( $plain['status'] ? 'no' : 'closed' );
			}
		}
		$out = [ 'at' => time(), 'data' => $p ];
		update_option( self::PROBES, $out, false );
		return $out;
	}

	/** Puts a harmless file into uploads, opens it and removes it: does the server run it? */
	private static function run_test(): string {
		$up = wp_upload_dir( null, false );
		if ( ! empty( $up['error'] ) || ! wp_is_writable( $up['basedir'] ) ) {
			return 'unknown';
		}
		$name = 'alastor-test-' . bin2hex( random_bytes( 8 ) ) . '.php';
		$a    = random_int( 1000, 9999 );
		$b    = random_int( 1000, 9999 );
		$file = $up['basedir'] . '/' . $name;
		if ( false === @file_put_contents( $file, "<?php echo 'sum:' . ( $a + $b );" ) ) { // phpcs:ignore
			return 'unknown';
		}
		try {
			$r = Probe::get( $up['baseurl'] . '/' . $name, [ 'max' => 2048 ] );
		} finally {
			unlink( $file );
		}
		return match ( true ) {
			str_contains( $r['body'], 'sum:' . ( $a + $b ) ) => 'runs',
			str_contains( $r['body'], "$a + $b" )           => 'source',
			$r['status'] >= 400                             => 'blocked',
			default                                         => 'unknown',
		};
	}

	/** Web address of the WordPress error log, when it exists inside the web folder. */
	public static function log_url(): string {
		$path = defined( 'WP_DEBUG_LOG' ) && is_string( WP_DEBUG_LOG ) && ! in_array( strtolower( WP_DEBUG_LOG ), [ 'true', '1' ], true ) ? WP_DEBUG_LOG : WP_CONTENT_DIR . '/debug.log';
		$path = str_replace( '\\', '/', $path );
		$base = str_replace( '\\', '/', WP_CONTENT_DIR );
		if ( ! is_file( $path ) ) {
			return '';
		}
		return str_starts_with( $path, $base . '/' ) ? content_url( substr( $path, strlen( $base ) ) ) : ( str_starts_with( $path, Paths::root() ) ? site_url( substr( $path, strlen( Paths::root() ) ) ) : '' );
	}

	/** @return array{0:string,1:string} State and what is the case now. */
	public static function state( string $id, array $p, array $fixes ): array {
		$ok    = static fn( string $t ) => [ 'ok', $t ];
		$warn  = static fn( string $t ) => [ 'attention', $t ];
		$bad   = static fn( string $t ) => [ 'problem', $t ];
		$info  = static fn( string $t ) => [ 'info', $t ];
		$blind = [ 'unknown', $p ? __( 'The site could not open its own pages, so this was not tested.', 'alastor' ) : __( 'Not tested yet. Choose "Check now".', 'alastor' ) ];
		$seen  = ! empty( $p['reach'] );
		$const = static function ( string $name ) use ( $fixes ) {
			if ( array_key_exists( $name, $fixes['config'] ) ) {
				return $fixes['config'][ $name ];
			}
			// After an undo this request still has the old value, so the text of the file counts.
			if ( array_key_exists( $name, $fixes['undone'] ?? [] ) ) {
				return $fixes['undone'][ $name ];
			}
			return defined( $name ) ? constant( $name ) : null;
		};
		$secure = 'https' === wp_parse_url( home_url(), PHP_URL_SCHEME );

		$needs = [ 'listing' => 'list', 'files' => 'readme', 'debug_log' => 'log', 'xmlrpc' => 'xmlrpc', 'user_names' => 'users' ][ $id ] ?? '';
		if ( '' !== $needs && in_array( $needs, $p['missed'] ?? [], true ) ) {
			return [ 'unknown', __( 'This address did not answer in time, so it was not tested.', 'alastor' ) ];
		}

		if ( isset( Runtime::headers()[ $id ] ) ) {
			$name = Runtime::headers()[ $id ][0];
			if ( ! $seen ) {
				return $blind;
			}
			$now = $p['headers'][ strtolower( $name ) ] ?? '';
			if ( 'header_frame' === $id && '' === $now && str_contains( $p['headers']['content-security-policy'] ?? '', 'frame-ancestors' ) ) {
				return $ok( __( 'Covered by the Content-Security-Policy header.', 'alastor' ) );
			}
			if ( 'header_hsts' === $id && ! $secure ) {
				return $info( __( 'Only possible after the site uses HTTPS.', 'alastor' ) );
			}
			/* translators: 1: header name, 2: value. */
			return '' !== $now ? $ok( sprintf( __( 'The site sends %1$s: %2$s', 'alastor' ), $name, mb_substr( $now, 0, 120 ) ) )
				/* translators: %s: header name. */
				: $warn( sprintf( __( 'The site does not send %s.', 'alastor' ), $name ) );
		}

		switch ( $id ) {
			case 'uploads_php':
				return ! $seen ? $blind : match ( $p['uploads'] ?? 'unknown' ) {
					'runs'    => $bad( __( 'A harmless test file in uploads was run by the server.', 'alastor' ) ),
					'source'  => $warn( __( 'The test file did not run, but the server showed its text.', 'alastor' ) ),
					'blocked' => $ok( __( 'The server refused to open a test file.', 'alastor' ) ),
					default   => [ 'unknown', __( 'The test file could not be written or opened.', 'alastor' ) ],
				};
			case 'listing':
				return ! $seen ? $blind : ( $p['listing'] ? $bad( __( 'The uploads folder shows a list of its files.', 'alastor' ) ) : $ok( __( 'The uploads folder shows no list.', 'alastor' ) ) );
			case 'files':
				if ( in_array( 'files', $fixes['root'], true ) ) {
					return $seen && $p['readme'] ? $warn( __( 'The rule is in .htaccess, but the server ignores it: readme.html still opens.', 'alastor' ) ) : $ok( __( 'The rule is in place.', 'alastor' ) );
				}
				return ! $seen ? $blind : ( $p['readme'] || $p['log'] ? $warn( $p['log'] ? __( 'debug.log opens in a browser.', 'alastor' ) : __( 'readme.html opens in a browser, so there is no such rule.', 'alastor' ) ) : $ok( __( 'readme.html does not open. The page Outside view tests more files.', 'alastor' ) ) );
			case 'debug_log':
				if ( ! $const( 'WP_DEBUG_LOG' ) && '' === self::log_url() ) {
					return $ok( __( 'No log is written and none is left in the content folder.', 'alastor' ) );
				}
				return ! $seen ? $blind : ( $p['log'] ? $bad( __( 'Anyone can open the log in a browser.', 'alastor' ) ) : $ok( __( 'The log cannot be opened from the web.', 'alastor' ) ) );
			case 'permissions':
				if ( '\\' === DIRECTORY_SEPARATOR ) {
					return [ 'unknown', __( 'This is a Windows server. ALASTOR cannot read its file rights.', 'alastor' ) ];
				}
				$open = self::world_writable();
				/* translators: %s: list of files. */
				return $open ? $bad( sprintf( __( 'Writable for everybody on the server: %s', 'alastor' ), implode( ', ', array_map( [ Paths::class, 'rel' ], $open ) ) ) ) : $ok( __( 'The main files and folders are closed to other users.', 'alastor' ) );
			case 'db_user':
				return self::db_rights();
			case 'file_editor':
				return $const( 'DISALLOW_FILE_EDIT' ) || $const( 'DISALLOW_FILE_MODS' ) ? $ok( __( 'The editor is off.', 'alastor' ) ) : $warn( __( 'Administrators can edit plugin and theme code in the dashboard.', 'alastor' ) );
			case 'debug_display':
				$ini   = filter_var( get_cfg_var( 'display_errors' ), FILTER_VALIDATE_BOOLEAN ) && empty( $fixes['silent'] );
				$debug = (bool) $const( 'WP_DEBUG' );
				if ( $debug && ( $const( 'WP_DEBUG_DISPLAY' ) ?? true ) ) {
					return $bad( __( 'WP_DEBUG is on and shows errors in the page.', 'alastor' ) );
				}
				return ! $debug && $ini ? $warn( __( 'The PHP settings of the server show errors, and WordPress does not stop that.', 'alastor' ) ) : $ok( __( 'Errors are not shown.', 'alastor' ) );
			case 'salts':
				$weak = self::weak_salts();
				/* translators: %s: names of constants. */
				return $weak ? $bad( sprintf( __( 'Missing, short, repeated or the sample text: %s', 'alastor' ), implode( ', ', $weak ) ) ) : $ok( __( 'All eight keys are set, long and different.', 'alastor' ) );
			case 'unfiltered':
				return $const( 'DISALLOW_UNFILTERED_HTML' ) ? $ok( __( 'Scripts are removed from posts of every role.', 'alastor' ) ) : $info( __( 'Administrators and editors can save scripts, as WordPress intends.', 'alastor' ) );
			case 'prefix':
				/* translators: %s: table prefix. */
				return $info( sprintf( __( 'The prefix is %s.', 'alastor' ), $GLOBALS['wpdb']->base_prefix ) );
			case 'updates':
				$core = defined( 'WP_AUTO_UPDATE_CORE' ) ? WP_AUTO_UPDATE_CORE : 'minor';
				$off  = ( defined( 'AUTOMATIC_UPDATER_DISABLED' ) && AUTOMATIC_UPDATER_DISABLED ) || false === $core || 'false' === $core || ( defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS );
				return $off ? $warn( __( 'Automatic updates are switched off in wp-config.php.', 'alastor' ) ) : $ok( __( 'Automatic security updates are allowed.', 'alastor' ) );
			case 'xmlrpc':
				$status = (int) ( $p['xmlrpc'] ?? 0 );
				/* translators: %d: HTTP status. */
				if ( $seen && in_array( $status, [ 200, 405 ], true ) && \Alastor\Core\Jetpack::connected() ) {
					return $info( __( 'xmlrpc.php answers. Jetpack is connected and needs it.', 'alastor' ) );
				}
				/* translators: %d: HTTP status. */
				return ! $seen ? $blind : ( in_array( $status, [ 200, 405 ], true ) ? $warn( __( 'xmlrpc.php answers.', 'alastor' ) ) : $ok( sprintf( __( 'xmlrpc.php is closed (status %d).', 'alastor' ), $status ) ) );
			case 'pingback':
				$on = Settings::get( 'hardening.pingback' ) || Settings::get( 'hardening.xmlrpc' ) || ( $seen && (int) $p['xmlrpc'] >= 400 && 405 !== (int) $p['xmlrpc'] );
				return $on ? $ok( __( 'Pingbacks are refused.', 'alastor' ) ) : $warn( __( 'The site accepts pingbacks.', 'alastor' ) );
			case 'app_passwords':
				$n = count( get_users( [ 'meta_key' => '_application_passwords', 'meta_compare' => 'EXISTS', 'fields' => 'ID', 'number' => 500 ] ) ); // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- At most 500 rows, in a check that runs in the background.
				if ( ! wp_is_application_passwords_available() ) {
					return $ok( __( 'Application passwords are off.', 'alastor' ) );
				}
				/* translators: %d: number of users. */
				return $info( $n ? sprintf( _n( 'On. %d user has used them.', 'On. %d users have used them.', $n, 'alastor' ), $n ) : __( 'On. No user has one, so they can be switched off.', 'alastor' ) );
			case 'default_role':
				$role = (string) get_option( 'default_role' );
				$obj  = get_role( $role );
				$open = (bool) get_option( 'users_can_register' );
				$name = translate_user_role( wp_roles()->role_names[ $role ] ?? $role );
				if ( in_array( $role, [ 'subscriber', 'customer' ], true ) || ( $obj && ! $obj->has_cap( 'edit_posts' ) ) ) {
					/* translators: %s: role name. */
					return $ok( sprintf( __( 'New accounts get the role %s.', 'alastor' ), $name ) );
				}
				/* translators: %s: role name. */
				$text = sprintf( __( 'New accounts get the role %s.', 'alastor' ), $name ) . ' ' . ( $open ? __( 'Anyone can register.', 'alastor' ) : __( 'Registration is closed.', 'alastor' ) );
				return $obj && $obj->has_cap( 'manage_options' ) || $open ? $bad( $text ) : $warn( $text );
			case 'admin_name':
				$u = get_user_by( 'login', 'admin' );
				return $u && user_can( $u, 'manage_options' ) ? $warn( __( 'There is an administrator called "admin".', 'alastor' ) ) : $ok( __( 'No administrator has this name.', 'alastor' ) );
			case 'admin_count':
				$list  = get_users( [ 'role' => 'administrator', 'fields' => [ 'user_login' ], 'number' => 100 ] );
				$names = implode( ', ', array_map( static fn( $u ) => $u->user_login, array_slice( $list, 0, 10 ) ) );
				/* translators: 1: number, 2: names. */
				$text  = sprintf( _n( '%1$d administrator: %2$s', '%1$d administrators: %2$s', count( $list ), 'alastor' ), count( $list ), $names );
				return count( $list ) > 5 ? $warn( $text ) : $ok( $text );
			case 'display_name':
				$same = array_filter( get_users( [ 'has_published_posts' => true, 'fields' => [ 'user_login', 'display_name' ], 'number' => 200 ] ), static fn( $u ) => $u->user_login === $u->display_name );
				/* translators: %s: names. */
				return $same ? $warn( sprintf( __( 'The public name is the sign-in name: %s.', 'alastor' ), implode( ', ', array_map( static fn( $u ) => $u->user_login, array_slice( $same, 0, 10 ) ) ) ) ) : $ok( __( 'No author shows the sign-in name.', 'alastor' ) );
			case 'user_names':
				/* translators: %d: number of names. */
				return ! $seen ? $blind : ( $p['users'] ? $warn( sprintf( _n( 'The REST API shows %d author to visitors.', 'The REST API shows %d or more authors to visitors.', $p['users'], 'alastor' ), $p['users'] ) ) : $ok( __( 'The REST API shows no users to visitors.', 'alastor' ) ) );
			case 'version':
				return ! $seen ? $blind : ( $p['version'] ? $warn( __( 'The version is in the source of the home page.', 'alastor' ) ) : $ok( __( 'The home page does not show it.', 'alastor' ) ) );
			case 'powered_by':
				$now = $p['headers']['x-powered-by'] ?? '';
				/* translators: %s: header text. */
				return ! $seen ? $blind : ( str_contains( $now, 'PHP' ) ? $warn( sprintf( __( 'The site sends "%s".', 'alastor' ), $now ) ) : $ok( __( 'Not sent.', 'alastor' ) ) );
			case 'https':
				if ( ! $secure || 'https' !== wp_parse_url( site_url(), PHP_URL_SCHEME ) ) {
					return Fixes::local() ? $info( __( 'This is a local test address without HTTPS.', 'alastor' ) ) : $bad( __( 'The address of this site does not start with https.', 'alastor' ) );
				}
				return ! $seen ? $blind : ( 'no' === ( $p['redirect'] ?? '' ) ? $warn( __( 'The site also opens without encryption; http is not forwarded to https.', 'alastor' ) ) : $ok( __( 'All addresses use https.', 'alastor' ) ) );
			case 'cookies':
				if ( ! $secure ) {
					return $info( __( 'Only possible after the site uses HTTPS.', 'alastor' ) );
				}
				return $const( 'FORCE_SSL_ADMIN' ) || 'https' === wp_parse_url( site_url(), PHP_URL_SCHEME ) ? $ok( __( 'Sign-in cookies are marked for HTTPS only and hidden from scripts.', 'alastor' ) ) : $warn( __( 'The dashboard can also be opened without encryption.', 'alastor' ) );
			case 'php':
				$v   = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION;
				$end = [ '8.2' => '2026-12-31', '8.3' => '2027-12-31', '8.4' => '2028-12-31', '8.5' => '2029-12-31' ][ $v ] ?? '';
				if ( '' === $end ) {
					/* translators: %s: version. */
					return $info( sprintf( __( 'PHP %s. ALASTOR does not know its end date.', 'alastor' ), PHP_VERSION ) );
				}
				/* translators: 1: version, 2: date. */
				$text = sprintf( __( 'PHP %1$s. Security fixes from the PHP project end on %2$s.', 'alastor' ), PHP_VERSION, wp_date( get_option( 'date_format' ), strtotime( $end . ' 12:00:00 UTC' ) ) );
				return strtotime( $end ) < time() ? $bad( $text ) : ( strtotime( $end ) < time() + 90 * DAY_IN_SECONDS ? $warn( $text ) : $ok( $text ) );
			case 'unused':
				$idle = array_filter( \Alastor\Vulnerability\Inventory::components(), static fn( $c ) => 'core' !== $c['kind'] && ! $c['active'] );
				$plug = array_filter( $idle, static fn( $c ) => 'plugin' === $c['kind'] );
				$skin = array_filter( $idle, static fn( $c ) => 'theme' === $c['kind'] );
				/* translators: %s: names. */
				return $plug || count( $skin ) > 1 ? $warn( sprintf( __( 'Not in use: %s', 'alastor' ), implode( ', ', array_slice( array_column( $idle, 'name' ), 0, 12 ) ) ) ) : $ok( __( 'Every plugin is in use, with at most one spare theme.', 'alastor' ) );
		}
		return [ 'unknown', '' ];
	}

	/** @return string[] */
	public static function world_writable(): array {
		if ( '\\' === DIRECTORY_SEPARATOR ) {
			return [];
		}
		$list = array_filter( [ Paths::config(), Htaccess::root(), rtrim( Paths::root(), '/' ), Paths::root() . 'wp-admin', Paths::root() . WPINC, Paths::root() . 'index.php', WP_CONTENT_DIR, WP_PLUGIN_DIR, get_theme_root(), (string) wp_upload_dir( null, false )['basedir'] ] );
		return array_values( array_filter( array_unique( $list ), static fn( $f ) => file_exists( $f ) && ! is_link( $f ) && ( fileperms( $f ) & 0002 ) ) );
	}

	/** Names of keys that are missing, short, repeated or the sample text. Never their values. */
	public static function weak_salts(): array {
		$all  = array_map( static fn( $n ) => defined( $n ) ? (string) constant( $n ) : '', array_combine( ConfigFile::SALTS, ConfigFile::SALTS ) );
		$seen = array_count_values( $all );
		return array_keys( array_filter( $all, static fn( $v ) => strlen( $v ) < 32 || 'put your unique phrase here' === $v || $seen[ $v ] > 1 ) );
	}

	private static function db_rights(): array {
		global $wpdb;
		$shown  = $wpdb->suppress_errors( true );
		$grants = (array) $wpdb->get_col( 'SHOW GRANTS FOR CURRENT_USER()' );
		$wpdb->suppress_errors( $shown );
		if ( ! $grants ) {
			return [ 'unknown', __( 'The database does not tell which rights the user has.', 'alastor' ) ];
		}
		foreach ( $grants as $g ) {
			if ( preg_match( '/^GRANT\s+(.+?)\s+ON\s+\*\.\*/i', (string) $g, $m ) && 'USAGE' !== strtoupper( trim( $m[1] ) ) ) {
				return [ Fixes::local() ? 'info' : 'attention', __( 'The database user has rights on every database of the server.', 'alastor' ) ];
			}
		}
		return [ 'ok', __( 'The rights are limited to certain databases.', 'alastor' ) ];
	}
}
