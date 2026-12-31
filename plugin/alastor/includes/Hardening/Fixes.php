<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Hardening;

// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Audit;
use Alastor\Core\Crypto;
use Alastor\Core\Findings;
use Alastor\Core\Host;
use Alastor\Core\Jetpack;
use Alastor\Core\Paths;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Applies and takes back the fixes, one at a time, and tests the result.
 */
final class Fixes {

	private const STATE = 'alastor_hardening_state';

	/** Constants by check. */
	private const CONFIG = [
		'file_editor'   => [ 'DISALLOW_FILE_EDIT' => true ],
		'debug_display' => [ 'WP_DEBUG_DISPLAY' => false ],
		'unfiltered'    => [ 'DISALLOW_UNFILTERED_HTML' => true ],
		'cookies'       => [ 'FORCE_SSL_ADMIN' => true ],
	];

	/** @return array{config:array,silent:bool,root:string[],uploads:string[],role:string,perms:array} */
	public static function saved(): array {
		return (array) get_option( self::STATE, [] ) + [ 'config' => [], 'silent' => false, 'root' => [], 'uploads' => [], 'role' => '', 'perms' => [] ];
	}

	/** Checks with state, texts and what can be done. */
	public static function report(): array {
		$probes = (array) get_option( Checks::PROBES, [] );
		$out    = [];
		foreach ( array_keys( Checks::all() ) as $id ) {
			$out[] = self::one( $id, (array) ( $probes['data'] ?? [] ) );
		}
		return [ 'items' => $out, 'probed_at' => $probes['at'] ?? null, 'stale' => isset( $probes['at'] ) && $probes['at'] < time() - 3 * DAY_IN_SECONDS, 'reach' => $probes['data']['reach'] ?? null, 'reach_error' => (string) ( $probes['data']['error'] ?? '' ), 'groups' => Checks::groups(), 'server' => Htaccess::supported() ? 'apache' : 'other' ];
	}

	public static function one( string $id, array $probes, array $undone = [] ): array {
		[ $group, $title, $benefit, $risk, $compat, $fix, $manual ] = Checks::all()[ $id ];
		$saved = self::saved();
		[ $state, $current ] = Checks::state( $id, $probes, $saved + [ 'undone' => $undone ] );
		$rule    = 'debug_log' === $id ? 'files' : $id;
		$snippet = '';
		if ( 'htaccess' === $fix && ! Htaccess::supported() ) {
			$fix     = '';
			$snippet = Htaccess::nginx( $rule );
			$manual  = Host::managed()
				? __( 'This server does not read .htaccess files, and only your host can change its settings. If you want this rule, send it to the support of your host, then check again.', 'alastor' )
				: __( 'This server does not read .htaccess files. Put this rule into its settings, or ask your host to do it, then check again.', 'alastor' );
		}
		$applied = match ( $fix ) {
			'config'   => (bool) array_intersect_key( $saved['config'], self::CONFIG[ $id ] ),
			'htaccess' => in_array( $rule, 'uploads_php' === $rule ? $saved['uploads'] : $saved['root'], true ),
			'switch'   => (bool) Settings::get( 'hardening.' . $id ),
			'option'   => '' !== $saved['role'],
			'perms'    => (bool) $saved['perms'],
			default    => false,
		};
		$can = ! $applied && '' !== $fix && ( in_array( $state, [ 'attention', 'problem', 'unknown' ], true ) || in_array( $id, [ 'unfiltered', 'app_passwords', 'salts' ], true ) );
		if ( 'config' === $fix && null === Paths::config() || 'perms' === $fix && '\\' === DIRECTORY_SEPARATOR || in_array( $id, [ 'header_hsts', 'cookies' ], true ) && 'info' === $state || 'app_passwords' === $id && 'ok' === $state ) {
			$can = false;
		}
		if ( 'xmlrpc' === $id && 'ok' !== $state && Jetpack::connected() ) {
			$can    = false;
			$manual = Jetpack::needs_xmlrpc();
		}
		return [ 'id' => $id, 'group' => $group, 'title' => $title, 'benefit' => $benefit, 'risk' => $risk, 'compat' => $compat, 'state' => $state, 'current' => $current, 'fix' => $fix, 'manual' => $manual, 'snippet' => $snippet, 'applied' => $applied, 'can_apply' => $can, 'can_undo' => $applied && 'salts' !== $fix ];
	}

	/** What a fix, or taking it back, changes. */
	public static function preview( string $id, bool $undo ): array|\WP_Error {
		if ( ! isset( Checks::all()[ $id ] ) ) {
			return new \WP_Error( 'alastor_not_found', __( 'This check does not exist.', 'alastor' ), [ 'status' => 404 ] );
		}
		$probes = (array) ( get_option( Checks::PROBES, [] )['data'] ?? [] );
		$now    = self::one( $id, $probes );
		if ( 'xmlrpc' === $id && ! $undo && Jetpack::connected() ) {
			return new \WP_Error( 'alastor_jetpack', Jetpack::needs_xmlrpc(), [ 'status' => 409 ] );
		}
		if ( ! $now[ $undo ? 'can_undo' : 'can_apply' ] ) {
			return new \WP_Error( 'alastor_no_fix', $undo ? __( 'ALASTOR did not change this, so there is nothing to take back.', 'alastor' ) : __( 'There is nothing to change here, or it has to be done by hand.', 'alastor' ), [ 'status' => 409 ] );
		}
		$out = [ 'summary' => $undo ? __( 'ALASTOR takes its own change back.', 'alastor' ) : $now['benefit'], 'changes' => [], 'reversible' => true, 'warnings' => [], 'state' => $now['fix'] . (int) $now['applied'] ];
		if ( ! $undo ) {
			$out['warnings'][] = __( 'Risk:', 'alastor' ) . ' ' . $now['risk'];
			$out['warnings'][] = __( 'Compatibility:', 'alastor' ) . ' ' . $now['compat'];
		}
		$note = __( 'The old file goes into the vault. ALASTOR opens the site before and after, and puts the old file back if a page stops working.', 'alastor' );
		switch ( $now['fix'] ) {
			case 'config':
			case 'salts':
				$plan = 'salts' === $now['fix'] ? self::salts_plan() : self::config_plan( $id, $undo );
				if ( is_wp_error( $plan ) ) {
					return $plan;
				}
				$out['state'] = $plan['expect'];
				if ( 'salts' === $now['fix'] ) {
					$out['changes'][]  = [ 'label' => __( 'Replace the eight security keys with new random ones', 'alastor' ), 'path' => 'wp-config.php' ];
					$out['changes'][]  = __( 'Every user is signed out, you included. Sign in again with your normal password.', 'alastor' );
					$out['changes'][]  = __( 'ALASTOR takes its own data along: stored passwords, two-step login, imported rules, the allowed senders of the spam check and the known addresses of the country rules.', 'alastor' );
					$out['changes'][]  = __( 'Devices on which two-step login does not ask have to give a code again.', 'alastor' );
					$out['reversible'] = false;
				} else {
					foreach ( self::CONFIG[ $id ] as $name => $value ) {
						$out['changes'][] = [ 'label' => $name, 'path' => 'wp-config.php', 'from' => defined( $name ) ? wp_json_encode( constant( $name ) ) : __( 'not set', 'alastor' ), 'to' => $undo ? __( 'as before ALASTOR', 'alastor' ) : wp_json_encode( $value ) ];
					}
				}
				$out['changes'][] = $note;
				break;
			case 'htaccess':
				$plan = self::htaccess_plan( $id, $undo );
				if ( is_wp_error( $plan ) ) {
					return $plan;
				}
				$out['state']     = $plan['expect'];
				$out['changes'][] = [ 'label' => $undo ? __( 'Remove this rule from the ALASTOR block', 'alastor' ) : __( 'Add this rule to the ALASTOR block', 'alastor' ), 'path' => Paths::rel( $plan['path'] ), 'code' => Htaccess::rules()[ $plan['rule'] ]['text'] ];
				$out['changes'][] = $note;
				if ( 'debug_log' === $id ) {
					$out['changes'][] = __( 'The same rule also closes other logs, backups and settings files.', 'alastor' );
				}
				break;
			case 'switch':
				$out['changes'][] = $undo ? __( 'ALASTOR stops doing this at once. No file changes.', 'alastor' ) : __( 'ALASTOR does this while it is active. No file changes.', 'alastor' );
				if ( isset( Runtime::headers()[ $id ] ) ) {
					$out['changes'][] = [ 'label' => implode( ': ', Runtime::headers()[ $id ] ) ];
				}
				if ( $undo && 'header_hsts' === $id ) {
					$out['warnings'][] = __( 'Browsers that already saw this header keep using HTTPS for up to 30 days.', 'alastor' );
				}
				break;
			case 'option':
				$out['changes'][] = [ 'label' => __( 'Role of new accounts', 'alastor' ), 'from' => (string) get_option( 'default_role' ), 'to' => $undo ? self::saved()['role'] : 'subscriber' ];
				$out['changes'][] = __( 'Accounts that exist already keep their role.', 'alastor' );
				break;
			case 'perms':
				foreach ( $undo ? array_keys( self::saved()['perms'] ) : Checks::world_writable() as $f ) {
					$old              = fileperms( $f ) & 0777;
					$out['changes'][] = [ 'label' => Paths::rel( $f ) ?: '/', 'from' => sprintf( '%04o', $old ), 'to' => sprintf( '%04o', $undo ? self::saved()['perms'][ $f ] : $old & ~0002 ) ];
				}
				break;
		}
		return $out;
	}

	/** @return array{ok:bool,message:string,item:array,vault_id?:int}|\WP_Error */
	public static function run( string $id, bool $undo ): array|\WP_Error {
		$check = self::preview( $id, $undo );
		if ( is_wp_error( $check ) ) {
			return $check;
		}
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 180 ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- a slow server needs time for the tests before and after.
		}
		$fix    = Checks::all()[ $id ][5];
		$saved  = self::saved();
		$done   = [];
		$undone = [];
		switch ( $fix ) {
			case 'config':
				$plan = self::config_plan( $id, $undo );
				$done = is_wp_error( $plan ) ? $plan : SafeEdit::write( $plan['path'], $plan['text'], $plan['expect'], 'Hardening: ' . $id );
				if ( ! is_wp_error( $done ) ) {
					$saved['config'] = $plan['config'];
					$saved['silent'] = $plan['silent'];
					$undone          = $undo ? self::values( $plan['text'], array_keys( self::CONFIG[ $id ] ) ) : [];
				}
				break;
			case 'salts':
				$plan = self::salts_plan();
				$done = is_wp_error( $plan ) ? $plan : SafeEdit::write( $plan['path'], $plan['text'], $plan['expect'], 'Hardening: new security keys' );
				if ( ! is_wp_error( $done ) ) {
					// The site works with the new keys. This request still has the old ones, so stored secrets can be read and sealed again.
					$moved = Crypto::rekey( $plan['salts']['AUTH_KEY'], $plan['salts']['AUTH_SALT'] );
					$done += [ 'failed' => $moved['failed'] ];
				}
				break;
			case 'htaccess':
				$plan = self::htaccess_plan( $id, $undo );
				$done = is_wp_error( $plan ) ? $plan : SafeEdit::write( $plan['path'], $plan['text'], $plan['expect'], 'Hardening: ' . $id );
				if ( ! is_wp_error( $done ) ) {
					$saved[ $plan['where'] ] = $plan['rules'];
				}
				break;
			case 'switch':
				Settings::update( 'hardening', [ $id => ! $undo ] );
				break;
			case 'option':
				$old           = (string) get_option( 'default_role' );
				update_option( 'default_role', $undo ? $saved['role'] : 'subscriber' );
				$saved['role'] = $undo ? '' : $old;
				break;
			case 'perms':
				$failed = [];
				foreach ( $undo ? $saved['perms'] : array_fill_keys( Checks::world_writable(), null ) as $f => $old ) {
					$was = fileperms( $f ) & 0777;
					if ( ! @chmod( $f, $undo ? $old : $was & ~0002 ) ) { // phpcs:ignore
						$failed[] = Paths::rel( $f );
						continue;
					}
					if ( $undo ) {
						unset( $saved['perms'][ $f ] );
					} else {
						$saved['perms'][ $f ] = $was;
					}
				}
				/* translators: %s: list of files. */
				$done = $failed ? new \WP_Error( 'alastor_chmod', sprintf( __( 'The server did not let ALASTOR change: %s', 'alastor' ), implode( ', ', $failed ) ), [ 'status' => 500 ] ) : [];
				break;
		}
		if ( ! is_wp_error( $done ) || 'perms' === $fix ) {
			update_option( self::STATE, $saved, false );
		}
		Audit::log( $undo ? 'hardening.undone' : 'hardening.applied', $id, is_wp_error( $done ) ? 'failed' : 'success', is_wp_error( $done ) ? [ 'message' => $done->get_error_message() ] : array_filter( [ 'vault_id' => $done['vault_id'] ?? 0 ] ), 'notice' );
		if ( is_wp_error( $done ) ) {
			return $done;
		}
		$probes = Checks::probe();
		$item   = self::one( $id, $probes['data'], $undone );
		self::findings();
		$good = in_array( $item['state'], [ 'ok', 'info' ], true );
		if ( 'salts' === $fix ) {
			$text = __( 'The new keys are in place. Sign in again to continue.', 'alastor' );
			if ( ! empty( $done['failed'] ) ) {
				/* translators: %d: number. */
				$text .= ' ' . sprintf( __( '%d stored secrets could not be converted; enter them again in the settings.', 'alastor' ), $done['failed'] );
			}
		} else {
			$text = $undo ? __( 'The change was taken back.', 'alastor' ) : ( $good ? __( 'Done and tested.', 'alastor' ) : __( 'The change was made, but the test still shows the old state. A cache or the server may answer before WordPress.', 'alastor' ) );
			$text .= ' ' . $item['current'];
		}
		return [ 'ok' => true, 'message' => $text, 'item' => $item, 'verified' => $good, 'vault_id' => $done['vault_id'] ?? 0 ];
	}

	/** One finding per open problem; closed again when the check is fine. */
	public static function findings(): void {
		$level = [ 'uploads_php' => 'medium', 'listing' => 'low', 'debug_log' => 'medium', 'debug_display' => 'medium', 'salts' => 'high', 'default_role' => 'high', 'permissions' => 'medium', 'https' => 'medium', 'php' => 'medium' ];
		$open  = [];
		foreach ( Findings::query( [ 'module' => 'hardening', 'status' => 'open', 'per_page' => 100 ] )['items'] as $f ) {
			$open[ $f['object'] ] = (int) $f['id'];
		}
		foreach ( self::report()['items'] as $c ) {
			if ( 'problem' === $c['state'] ) {
				Findings::upsert( [
					'module' => 'hardening', 'type' => 'weak_setting', 'rule_id' => 'AL-HARD-' . strtoupper( $c['id'] ), 'rule_version' => '1',
					'title' => Checks::problem( $c['id'], $c['title'] ), 'severity' => $level[ $c['id'] ] ?? 'low', 'confidence' => 'confirmed', 'method' => 'configuration',
					'object_type' => 'setting', 'object' => $c['id'], 'reason' => $c['current'], 'evidence' => [ 'check' => $c['id'], 'now' => $c['current'] ],
					'recommendation' => $c['manual'] ?: __( 'Open Hardening and apply the fix. ALASTOR tests it and can take it back.', 'alastor' ),
					'limitation' => __( 'A weak setting makes an attack easier. It is no sign that one happened.', 'alastor' ),
					'actions' => $c['can_apply'] ? [ 'hardening.apply' ] : [],
				] );
			} elseif ( isset( $open[ $c['id'] ] ) && 'unknown' !== $c['state'] ) {
				Findings::set_status( $open[ $c['id'] ], 'resolved', $c['current'] ?: __( 'The check is fine now.', 'alastor' ) );
			}
		}
	}

	public static function register(): void {
		Findings::register_action( 'hardening.apply', [
			'label'       => static fn() => __( 'Apply the fix', 'alastor' ),
			'description' => static fn() => __( 'Changes the setting, tests the site and can be taken back under Hardening.', 'alastor' ),
			'danger'      => false,
			'preview'     => static fn( array $f ) => self::preview( (string) $f['object'], false ),
			'run'         => static function ( array $f ) {
				$r = self::run( (string) $f['object'], false );
				return is_wp_error( $r ) ? $r : [ 'ok' => true, 'message' => $r['message'] ] + ( $r['verified'] ? [ 'status' => 'resolved' ] : [] );
			},
		] );
	}

	/** Takes every file change back, for uninstall. */
	public static function undo_files(): void {
		$saved = self::saved();
		foreach ( [ 'root' => Htaccess::root(), 'uploads' => Htaccess::uploads() ] as $where => $path ) {
			if ( $saved[ $where ] && is_file( $path ) ) {
				$text = (string) file_get_contents( $path );
				SafeEdit::write( $path, Htaccess::with( $text, [] ), hash( 'sha256', $text ), 'ALASTOR was uninstalled' );
			}
		}
		$config = Paths::config();
		if ( ( $saved['config'] || $saved['silent'] ) && $config ) {
			$text = (string) file_get_contents( $config );
			SafeEdit::write( $config, ConfigFile::strip( $text ), hash( 'sha256', $text ), 'ALASTOR was uninstalled' );
		}
		delete_option( self::STATE );
	}

	public static function local(): bool {
		$host = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		return 'localhost' === $host || preg_match( '/\.(test|local|localhost|invalid)$/', $host ) || ( filter_var( $host, FILTER_VALIDATE_IP ) && ! \Alastor\Core\Ip::is_public( $host ) );
	}

	/** Values of plain true and false lines in the text; null when a name is not there. */
	private static function values( string $code, array $names ): array {
		$out = array_fill_keys( $names, null );
		foreach ( ConfigFile::defines( $code ) as $d ) {
			if ( in_array( $d['name'], $names, true ) && null === $out[ $d['name'] ] ) {
				$out[ $d['name'] ] = ! in_array( strtolower( $d['value'] ), [ 'false', '0', 'null', "''" ], true );
			}
		}
		return $out;
	}

	private static function config_plan( string $id, bool $undo ): array|\WP_Error {
		$path = Paths::config();
		if ( null === $path || ! is_readable( $path ) ) {
			return new \WP_Error( 'alastor_config_missing', __( 'ALASTOR cannot read wp-config.php.', 'alastor' ) );
		}
		$old    = (string) file_get_contents( $path );
		$saved  = self::saved();
		$config = $undo ? array_diff_key( $saved['config'], self::CONFIG[ $id ] ) : self::CONFIG[ $id ] + $saved['config'];
		$silent = 'debug_display' === $id ? ! $undo : (bool) $saved['silent'];
		$names  = array_column( ConfigFile::defines( ConfigFile::strip( $old ) ), 'name' );
		foreach ( $undo ? [] : array_keys( self::CONFIG[ $id ] ) as $name ) {
			if ( defined( $name ) && ! in_array( $name, $names, true ) && ! isset( $saved['config'][ $name ] ) && ! in_array( $name, [ 'WP_DEBUG_DISPLAY', 'FORCE_SSL_ADMIN' ], true ) ) {
				/* translators: %s: constant. */
				return new \WP_Error( 'alastor_config_elsewhere', sprintf( __( '%s is set in another file than wp-config.php. Change it there.', 'alastor' ), $name ), [ 'status' => 409 ] );
			}
		}
		$text = ConfigFile::with( $old, $config, $silent );
		return is_wp_error( $text ) ? $text : [ 'path' => $path, 'text' => $text, 'expect' => hash( 'sha256', $old ), 'config' => $config, 'silent' => $silent ];
	}

	private static function salts_plan(): array|\WP_Error {
		$path = Paths::config();
		if ( null === $path || ! is_readable( $path ) ) {
			return new \WP_Error( 'alastor_config_missing', __( 'ALASTOR cannot read wp-config.php.', 'alastor' ) );
		}
		$old   = (string) file_get_contents( $path );
		$salts = ConfigFile::new_salts();
		$text  = ConfigFile::with_salts( $old, $salts );
		return is_wp_error( $text ) ? $text : [ 'path' => $path, 'text' => $text, 'expect' => hash( 'sha256', $old ), 'salts' => $salts ];
	}

	private static function htaccess_plan( string $id, bool $undo ): array|\WP_Error {
		$rule  = 'debug_log' === $id ? 'files' : $id;
		$where = Htaccess::rules()[ $rule ]['where'];
		$path  = 'root' === $where ? Htaccess::root() : Htaccess::uploads();
		$old   = is_file( $path ) ? (string) file_get_contents( $path ) : null;
		$rules = array_values( array_unique( $undo ? array_diff( self::saved()[ $where ], [ $rule ] ) : array_merge( self::saved()[ $where ], [ $rule ] ) ) );
		return [ 'path' => $path, 'rule' => $rule, 'where' => $where, 'rules' => $rules, 'text' => Htaccess::with( (string) $old, $rules ), 'expect' => null === $old ? '' : hash( 'sha256', $old ) ];
	}
}
