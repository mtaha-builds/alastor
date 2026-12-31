<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\RuleUpdates;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Crypto;
use Alastor\Core\Db;
use Alastor\Core\Http;
use Alastor\Core\Plugin;
use Alastor\Core\Rules;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Stores signed packs and puts the newest rules in place of the built-in ones.
 * One pack is in use at a time. The built-in files are never changed.
 */
final class Packs {

	private const ACTIVE = 'alastor_rule_active';
	private const SET    = 'alastor_rule_set_';
	private const KEEP   = 5;
	private const LOOK   = 'alastor_rule_look';

	/** A downloaded pack is not used before this time is over, unless the owner says yes earlier. */
	public const WAIT = 3 * DAY_IN_SECONDS;

	/*
	 * THE PLACE TO SET THE SOURCE OF NEW RULES. Both are empty on purpose: there is no public release yet.
	 * How to fill them in: docs/releases/rule-updates-setup.md. The download stays off until the owner of a site turns it on.
	 * ALASTOR_RULES_URL and ALASTOR_RULES_PUBLIC_KEY in wp-config.php come before these values; an empty text there turns the source off.
	 */
	/** For example https://github.com/<owner>/<repository>/releases/download/threat-data/alastor-rules.signed.json */
	private const RELEASE_URL = '';
	/** The public key: 44 characters, ends with "=". Never the secret key. */
	private const RELEASE_KEY = '';

	/** Test seam: [ address, public key ] in place of the two values above. */
	public static ?array $release = null;

	private static function table(): string {
		return Db::table( 'rule_packs' );
	}

	/* ---------- Rules in use ---------- */

	/** Filter alastor_rule_file: the pack's version of one built-in file, if it is newer and unchanged since it was installed. */
	public static function replace( mixed $json, string $file ): mixed {
		$on  = get_option( self::ACTIVE, [] );
		$set = is_array( $on ) && ! empty( $on['files'] ) ? self::set_name( $file ) : '';
		if ( '' === $set || ! isset( $on['files'][ $set ] ) || ! version_compare( $on['files'][ $set ], (string) ( is_array( $json ) ? $json['version'] ?? '0' : '0' ), '>' ) ) {
			return $json;
		}
		$row  = get_option( self::SET . md5( $set ), [] );
		$text = self::intact( $set, $row ) ? gzuncompress( (string) base64_decode( $row['z'] ) ) : false;
		$new  = is_string( $text ) ? json_decode( $text, true, 32 ) : null;
		return is_array( $new ) ? $new : $json;
	}

	/** True for rules that ALASTOR stored itself. The seal is an encrypted hash, so nobody can make one without the keys of the site. */
	private static function intact( string $set, mixed $row ): bool {
		if ( ! is_array( $row ) || ! is_string( $row['z'] ?? null ) || ! is_string( $row['h'] ?? null ) ) {
			return false;
		}
		return Crypto::is_encrypted( $row['h'] )
			? hash_equals( self::digest( $set, $row['z'] ), (string) Crypto::decrypt( $row['h'] ) )
			: hash_equals( Crypto::hmac( $set . $row['z'], 'rule-pack' ), $row['h'] ); // Stored before the seal was encrypted.
	}

	private static function digest( string $set, string $z ): string {
		return 'rule-pack|' . hash( 'sha256', $set . '|' . $z );
	}

	/** Seals the rules in use again when the security keys of WordPress change. */
	public static function rekey( callable $convert ): void {
		$on = get_option( self::ACTIVE, [] );
		foreach ( array_keys( (array) ( $on['files'] ?? [] ) ) as $set ) {
			$name = self::SET . md5( $set );
			$row  = get_option( $name, [] );
			if ( ! self::intact( $set, $row ) ) {
				continue;
			}
			$seal = $convert( Crypto::is_encrypted( $row['h'] ) ? $row['h'] : Crypto::encrypt( self::digest( $set, $row['z'] ) ) );
			if ( null !== $seal ) {
				update_option( $name, [ 'h' => $seal ] + $row, false );
			}
		}
	}

	private static function set_name( string $file ): string {
		return preg_match( '~/includes/([A-Za-z0-9]+)/rules/([a-z0-9-]+)\.json$~', str_replace( '\\', '/', $file ), $m ) ? strtolower( $m[1] ) . '/' . $m[2] : '';
	}

	/** Built-in rule files: set name => path. */
	public static function built_in(): array {
		$out = [];
		foreach ( Plugin::folders() as $folder ) {
			foreach ( glob( ALASTOR_DIR . "includes/$folder/rules/*.json" ) ?: [] as $file ) {
				$set = self::set_name( $file );
				if ( '' !== $set ) {
					$out[ $set ] = $file;
				}
			}
		}
		return $out;
	}

	private static function read( string $file ): array {
		$json = json_decode( (string) file_get_contents( $file ), true, 32 );
		return is_array( $json ) ? $json : [];
	}

	/** Every rule file with its built-in version and the version in use. */
	public static function sets(): array {
		$out = [];
		foreach ( self::built_in() as $set => $file ) {
			$own   = self::read( $file );
			$used  = (array) self::replace( $own, $file );
			$data  = $used['data'] ?? [];
			$out[] = [
				'set'      => $set,
				'built_in' => (string) ( $own['version'] ?? '' ),
				'version'  => (string) ( $used['version'] ?? '' ),
				'updated'  => (string) ( $used['updated'] ?? '' ),
				'rules'    => count( $used['rules'] ?? [] ),
				'entries'  => isset( $data['fields'] ) ? array_sum( array_map( static fn( $k ) => count( $data[ $k ] ?? [], COUNT_NORMAL ), [ 'core', 'plugin', 'theme' ] ) ) : count( $data ),
				'pack'     => ( $used['version'] ?? '' ) !== ( $own['version'] ?? '' ),
			];
		}
		return $out;
	}

	/* ---------- Trusted keys ---------- */

	public static function owner_key(): ?string {
		$text = defined( 'ALASTOR_RULES_PUBLIC_KEY' ) ? ALASTOR_RULES_PUBLIC_KEY : ( self::$release[1] ?? self::RELEASE_KEY );
		return is_string( $text ) ? Pack::key( $text ) : null;
	}

	/** @return string[] Raw public keys. */
	public static function keys(): array {
		$keys = array_map( [ Pack::class, 'key' ], array_filter( (array) Settings::get( 'rule_updates.keys', [] ), 'is_string' ) );
		return array_values( array_filter( array_merge( [ self::owner_key() ], $keys ) ) );
	}

	/* ---------- Install and switch ---------- */

	public static function active(): ?array {
		global $wpdb;
		$row = $wpdb->get_row( 'SELECT * FROM ' . self::table() . " WHERE state = 'active' ORDER BY id DESC LIMIT 1", ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::row( $row ) : null;
	}

	public static function history(): array {
		global $wpdb;
		return array_map( [ self::class, 'row' ], $wpdb->get_results( 'SELECT * FROM ' . self::table() . ' ORDER BY id DESC LIMIT 20', ARRAY_A ) ?: [] ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	private static function row( array $r ): array {
		return [
			'id'           => (int) $r['id'],
			'name'         => $r['name'],
			'version'      => $r['version'],
			'created'      => $r['created'],
			'key_id'       => $r['key_id'],
			'installed_at' => (int) $r['installed_at'],
			'used_at'      => (int) $r['used_at'],
			'files'        => (int) $r['files'],
			'state'        => $r['state'],
			'notes'        => (string) $r['notes'],
			'ready_at'     => 'waiting' === $r['state'] ? (int) $r['installed_at'] + self::WAIT : null,
		];
	}

	/** Checks a pack completely. @return array{pack:array,key_id:string,diff:array}|\WP_Error */
	public static function inspect( string $file, ?array $keys = null ): array|\WP_Error {
		$keys ??= self::keys();
		if ( ! $keys ) {
			return new \WP_Error( 'alastor_rules_key', __( 'Add the public key of the person or project that signs the packs first. Without it, ALASTOR cannot know who made the file.', 'alastor' ), [ 'status' => 409 ] );
		}
		try {
			$open = Pack::open( $file, $keys );
		} catch ( \UnexpectedValueException $e ) {
			/* translators: %s: technical reason in English. */
			return new \WP_Error( 1 === $e->getCode() ? 'alastor_rules_signer' : 'alastor_rules_pack', sprintf( __( 'The pack was refused: %s', 'alastor' ), $e->getMessage() ), [ 'status' => 400 ] );
		}
		$pack = $open['pack'];
		if ( version_compare( ALASTOR_VERSION, (string) ( $pack['min_alastor'] ?? '1.0.0' ), '<' ) ) {
			/* translators: %s: version number. */
			return new \WP_Error( 'alastor_rules_version', sprintf( __( 'This pack needs ALASTOR %s or newer.', 'alastor' ), $pack['min_alastor'] ), [ 'status' => 400 ] );
		}
		$own  = self::built_in();
		$diff = [];
		foreach ( $pack['files'] as $set => $new ) {
			if ( ! isset( $own[ $set ] ) ) {
				/* translators: %s: name of a rule file. */
				return new \WP_Error( 'alastor_rules_set', sprintf( __( 'This copy of ALASTOR has no rule file "%s", so the pack does not fit it.', 'alastor' ), $set ), [ 'status' => 400 ] );
			}
			$old = self::read( $own[ $set ] );
			$c   = Pack::compare( $old, $new );
			if ( '' !== $c['problem'] ) {
				/* translators: %s: technical reason in English. */
				return new \WP_Error( 'alastor_rules_fit', sprintf( __( 'The pack does not fit this copy of ALASTOR: %s', 'alastor' ), "$set: {$c['problem']}" ), [ 'status' => 400 ] );
			}
			$mine = array_column( $old['rules'] ?? [], null, 'id' );
			$slow = Pack::slow_rule( array_filter( $new['rules'] ?? [], static fn( $r ) => $r != ( $mine[ $r['id'] ] ?? null ) ) ); // phpcs:ignore -- the order of the parts does not matter.
			if ( '' !== $slow ) {
				/* translators: %s: name of a rule. */
				return new \WP_Error( 'alastor_rules_slow', sprintf( __( 'The pack was refused: the rule %s could make the site slow.', 'alastor' ), "$set $slow" ), [ 'status' => 400 ] );
			}
			$used         = (array) self::replace( $old, $own[ $set ] );
			$diff[ $set ] = Pack::compare( $used, $new ) + [
				'from'  => (string) ( $used['version'] ?? '' ),
				'to'    => $new['version'],
				'older' => ! version_compare( $new['version'], (string) ( $old['version'] ?? '0' ), '>' ),
			];
		}
		if ( ! array_filter( $diff, static fn( $d ) => ! $d['older'] ) ) {
			return new \WP_Error( 'alastor_rules_old', __( 'The rules that came with ALASTOR are as new as this pack or newer. There is nothing to install.', 'alastor' ), [ 'status' => 409, 'pack' => array_intersect_key( $pack, [ 'name' => 1, 'version' => 1, 'created' => 1 ] ) ] );
		}
		return $open + [ 'diff' => $diff ];
	}

	public static function install_preview( string $file ): array|\WP_Error {
		$in = self::inspect( $file );
		if ( is_wp_error( $in ) ) {
			return $in;
		}
		$old = self::active();
		if ( $old && $old['name'] === $in['pack']['name'] && ! version_compare( $in['pack']['version'], $old['version'], '>' ) ) {
			/* translators: %s: version number. */
			return new \WP_Error( 'alastor_rules_old', sprintf( __( 'Version %s of this pack is in use already, or a newer one. To go back, use the list of earlier packs.', 'alastor' ), $old['version'] ), [ 'status' => 409 ] );
		}
		$changes = [];
		$gone    = 0;
		foreach ( $in['diff'] as $set => $d ) {
			$gone     += $d['older'] ? 0 : count( $d['removed'] );
			$changes[] = $d['older']
				? [ 'label' => $set, 'detail' => __( 'Not used: the built-in file is as new or newer.', 'alastor' ) ]
				: [
					'label'  => $set,
					'from'   => $d['from'],
					'to'     => $d['to'],
					/* translators: 1, 2, 3: numbers of rules. */
					'detail' => sprintf( __( '%1$d new, %2$d changed, %3$d removed', 'alastor' ), count( $d['added'] ), count( $d['changed'] ), count( $d['removed'] ) ),
				];
		}
		$warn = [];
		if ( $gone ) {
			/* translators: %d: number of rules. */
			$warn[] = sprintf( _n( '%d rule in use is not in this pack. What it detects is no longer found.', '%d rules in use are not in this pack. What they detect is no longer found.', $gone, 'alastor' ), $gone );
		}
		if ( $old && $old['name'] !== $in['pack']['name'] ) {
			/* translators: %s: name of a pack. */
			$warn[] = sprintf( __( 'It takes the place of the pack "%s". Only one pack is in use at a time.', 'alastor' ), $old['name'] );
		}
		return [
			/* translators: 1: pack name, 2: version, 3: date, 4: key id. */
			'summary'    => sprintf( __( 'Pack "%1$s", version %2$s, made on %3$s. The signature is valid (key %4$s).', 'alastor' ), $in['pack']['name'], $in['pack']['version'], $in['pack']['created'], $in['key_id'] ),
			'changes'    => $changes,
			'reversible' => true,
			'warnings'   => $warn,
			'state'      => (string) ( $old['id'] ?? 0 ),
		];
	}

	public static function install( string $file, string $by = 'file', ?array $keys = null ): array|\WP_Error {
		global $wpdb;
		$in = self::inspect( $file, $keys );
		if ( is_wp_error( $in ) ) {
			Audit::log( 'rules.installed', $by, 'failed', [ 'reason' => $in->get_error_message() ], 'warning' );
			return $in;
		}
		$id = self::keep( $file, $in, 'stored' );
		if ( is_wp_error( $id ) ) {
			return $id;
		}
		$done = self::activate( $id );
		if ( is_wp_error( $done ) ) {
			$wpdb->delete( self::table(), [ 'id' => $id ] );
			return $done;
		}
		self::remember( $in['pack']['name'], $in['key_id'], $in['pack']['version'] );
		self::drop_waiting( static fn( $w ) => $w['name'] === $in['pack']['name'] && version_compare( $w['version'], $in['pack']['version'], '<=' ) );
		self::trim();
		return $done;
	}

	/** Stores a checked pack without using it. @return int|\WP_Error Its id. */
	private static function keep( string $file, array $in, string $state ): int|\WP_Error {
		global $wpdb;
		$p  = $in['pack'];
		$ok = $wpdb->insert( self::table(), [
			'name'         => $p['name'],
			'version'      => $p['version'],
			'created'      => $p['created'],
			'key_id'       => $in['key_id'],
			'installed_at' => time(),
			'files'        => count( $p['files'] ),
			'notes'        => sanitize_textarea_field( $p['notes'] ?? '' ),
			'state'        => $state,
			'packed'       => base64_encode( (string) gzcompress( $file, 9 ) ),
		] );
		if ( ! $ok ) {
			return new \WP_Error( 'alastor_rules_store', __( 'The database did not store the pack. It may be too large for this server.', 'alastor' ), [ 'status' => 500 ] );
		}
		return (int) $wpdb->insert_id;
	}

	private static function trim(): void {
		global $wpdb;
		$old = $wpdb->get_col( 'SELECT id FROM ' . self::table() . " WHERE state = 'stored' ORDER BY id DESC LIMIT 100 OFFSET " . self::KEEP ); // phpcs:ignore
		foreach ( $old as $gone ) {
			$wpdb->delete( self::table(), [ 'id' => $gone ] );
		}
	}

	/** Puts a stored pack in use, or the built-in rules with id 0. The signature is checked again. */
	public static function activate( int $id, string $why = 'admin' ): array|\WP_Error {
		global $wpdb;
		$before = self::active();
		$files  = [];
		$name   = 'built-in';
		$row    = null;
		if ( $id > 0 ) {
			$row  = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . self::table() . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$file = $row ? @gzuncompress( (string) base64_decode( $row['packed'] ) ) : false; // phpcs:ignore
			if ( ! is_string( $file ) ) {
				return new \WP_Error( 'alastor_missing', __( 'This pack is not stored any more.', 'alastor' ), [ 'status' => 404 ] );
			}
			$in = self::inspect( $file );
			if ( is_wp_error( $in ) ) {
				return $in;
			}
			$files = $in['pack']['files'];
			$name  = $row['name'] . ' ' . $row['version'];
		}
		self::write( $files );
		// The rule loader must really return the new versions. If not, go back at once.
		$own = self::built_in();
		foreach ( $files as $set => $f ) {
			$want = version_compare( $f['version'], (string) ( self::read( $own[ $set ] )['version'] ?? '0' ), '>' ) ? $f['version'] : null;
			if ( null !== $want && $want !== ( Rules::versions( $set )[0]['version'] ?? '' ) ) {
				self::write( self::files_of( $before ) );
				Audit::log( 'rules.installed', $name, 'failed', [ 'reason' => 'not in use after writing', 'set' => $set ], 'warning' );
				return new \WP_Error( 'alastor_rules_check', __( 'ALASTOR did not read the new rules after they were stored, so it went back to the earlier ones.', 'alastor' ), [ 'status' => 500 ] );
			}
		}
		$wpdb->query( 'UPDATE ' . self::table() . " SET state = 'stored' WHERE state = 'active'" ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( $id > 0 ) {
			$wpdb->update( self::table(), [ 'state' => 'active', 'used_at' => time() ], [ 'id' => $id ] );
		}
		if ( 'waiting' === ( $row['state'] ?? '' ) ) {
			self::remember( $row['name'], $row['key_id'], $row['version'] );
			self::drop_waiting( static fn( $w ) => version_compare( $w['version'], $row['version'], '<=' ) );
			self::trim();
		}
		Audit::log( 'rules.changed', $name, 'success', [ 'from' => $before ? $before['name'] . ' ' . $before['version'] : 'built-in', 'why' => $why ], 'notice' );
		do_action( 'alastor_rules_changed' );
		return [ 'ok' => true, 'message' => $id > 0 ? __( 'The pack is in use. The next scan uses the new rules.', 'alastor' ) : __( 'The built-in rules are in use.', 'alastor' ) ];
	}

	/** The signed file of a stored pack, or an empty text when it is damaged. */
	private static function content( int $id ): string {
		global $wpdb;
		$packed = (string) $wpdb->get_var( $wpdb->prepare( 'SELECT packed FROM ' . self::table() . ' WHERE id = %d', $id ) ); // phpcs:ignore
		return '' !== $packed ? (string) @gzuncompress( (string) base64_decode( $packed ) ) : ''; // phpcs:ignore
	}

	private static function files_of( ?array $row ): array {
		$file = $row ? self::content( $row['id'] ) : '';
		$in   = '' !== $file ? self::inspect( $file ) : null;
		return is_array( $in ) ? $in['pack']['files'] : [];
	}

	private static function write( array $files ): void {
		$old = get_option( self::ACTIVE, [] );
		$new = [];
		foreach ( $files as $set => $f ) {
			$z = base64_encode( (string) gzcompress( (string) wp_json_encode( $f ), 9 ) );
			update_option( self::SET . md5( $set ), [ 'z' => $z, 'h' => Crypto::encrypt( self::digest( $set, $z ) ) ], false );
			$new[ $set ] = $f['version'];
		}
		$new ? update_option( self::ACTIVE, [ 'files' => $new ], true ) : delete_option( self::ACTIVE );
		foreach ( array_diff_key( (array) ( $old['files'] ?? [] ), $new ) as $set => $v ) {
			delete_option( self::SET . md5( $set ) );
		}
		Rules::forget();
	}

	public static function use_preview( int $id ): array|\WP_Error {
		$list = array_column( self::history(), null, 'id' );
		$now  = self::active();
		if ( $id > 0 && ! isset( $list[ $id ] ) ) {
			return new \WP_Error( 'alastor_missing', __( 'This pack is not stored any more.', 'alastor' ), [ 'status' => 404 ] );
		}
		if ( $id === ( $now['id'] ?? 0 ) ) {
			return new \WP_Error( 'alastor_rules_same', __( 'These rules are in use already.', 'alastor' ), [ 'status' => 409 ] );
		}
		if ( 'waiting' === ( $list[ $id ]['state'] ?? '' ) ) {
			// Never used here, so the owner sees which rules change, as with a file.
			return self::install_preview( self::content( $id ) );
		}
		$label = static fn( ?array $p ) => $p ? $p['name'] . ' ' . $p['version'] : __( 'built-in rules', 'alastor' );
		return [
			'summary'    => $id > 0 ? __( 'ALASTOR uses this stored pack again. Its signature is checked first.', 'alastor' ) : __( 'ALASTOR uses only the rules that came with this version of the plugin.', 'alastor' ),
			'changes'    => [ [ 'label' => __( 'Rules in use', 'alastor' ), 'from' => $label( $now ), 'to' => $label( $list[ $id ] ?? null ) ] ],
			'reversible' => true,
			'warnings'   => [ __( 'Older rules may miss newer threats.', 'alastor' ) ],
			'state'      => (string) ( $now['id'] ?? 0 ),
		];
	}

	/** Puts an earlier version of the same pack in use, the newest one that passes every check. Never a newer one: the owner may have left it on purpose. */
	private static function back( array $from ): bool {
		$list = array_filter( self::history(), static fn( $p ) => 'stored' === $p['state'] && $p['name'] === $from['name'] && version_compare( $p['version'], $from['version'], '<' ) );
		usort( $list, static fn( $a, $b ) => version_compare( $b['version'], $a['version'] ) );
		foreach ( $list as $p ) {
			if ( ! is_wp_error( self::activate( $p['id'], 'check failed' ) ) ) {
				return true;
			}
		}
		return false;
	}

	/** Goes back to the last good pack, or to the built-in rules, when the pack in use no longer passes the check, for instance after its key was removed. */
	public static function verify_active(): void {
		$on = self::active();
		if ( ! $on ) {
			if ( get_option( self::ACTIVE ) ) {
				self::write( [] );
			}
			return;
		}
		global $wpdb;
		$file = @gzuncompress( (string) base64_decode( (string) $wpdb->get_var( $wpdb->prepare( 'SELECT packed FROM ' . self::table() . ' WHERE id = %d', $on['id'] ) ) ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$in   = is_string( $file ) ? self::inspect( $file ) : null;
		// "Nothing newer in it" is no fault: the plugin was updated.
		if ( ! is_array( $in ) && ! ( is_wp_error( $in ) && 'alastor_rules_old' === $in->get_error_code() ) ) {
			self::back( $on ) || self::activate( 0, 'check failed' );
			if ( ! is_string( $file ) || 'alastor_rules_pack' === $in->get_error_code() ) {
				// The stored copy is damaged. Without it and its note, the source may bring the same version again.
				$wpdb->delete( self::table(), [ 'id' => $on['id'] ] );
				$look = (array) get_option( self::LOOK, [] );
				unset( $look['high'][ $on['name'] . '|' . $on['key_id'] ] );
				update_option( self::LOOK, $look, false );
			}
			return;
		}
		// After somebody changed the security keys in wp-config.php by hand, the stored rules no longer count. The signed pack is still there.
		foreach ( is_array( $in ) ? array_keys( $in['pack']['files'] ) : [] as $set ) {
			if ( ! self::intact( $set, get_option( self::SET . md5( $set ), [] ) ) ) {
				self::write( $in['pack']['files'] );
				Audit::log( 'rules.restored', $on['name'] . ' ' . $on['version'], 'success', [ 'why' => 'the stored rules did not pass the check' ], 'notice' );
				do_action( 'alastor_rules_changed' );
				break;
			}
		}
	}

	/* ---------- Automatic download ---------- */

	/** The address of the newest pack. Empty until an address and a valid public key are set, see the top of this file. */
	public static function source(): string {
		$url = self::address();
		return self::owner_key() && 'https' === wp_parse_url( $url, PHP_URL_SCHEME ) && wp_parse_url( $url, PHP_URL_HOST ) ? $url : '';
	}

	private static function address(): string {
		$url = defined( 'ALASTOR_RULES_URL' ) ? ALASTOR_RULES_URL : ( self::$release[0] ?? self::RELEASE_URL );
		return is_string( $url ) ? $url : '';
	}

	/** An address without a valid key, or the other way round. The screen says so, because it is a mistake in the set-up. */
	public static function half_set(): bool {
		return '' === self::source() && ( '' !== self::address() || null !== self::owner_key() );
	}

	/** @return string[] Hosts of the source. GitHub sends every download on to a second one. */
	public static function hosts(): array {
		$host = strtolower( (string) wp_parse_url( self::source(), PHP_URL_HOST ) );
		return '' === $host ? [] : ( 'github.com' === $host ? [ $host, 'release-assets.githubusercontent.com' ] : [ $host ] );
	}

	/** The last look at the source, for the screen. */
	public static function look(): array {
		$look = (array) get_option( self::LOOK, [] );
		$look = ( $look['from'] ?? '' ) === self::source() ? $look : []; // What another source said does not count.
		return array_intersect_key( $look, array_flip( [ 'at', 'ok_at', 'error', 'version', 'created' ] ) ) + [ 'at' => 0, 'ok_at' => 0, 'error' => '', 'version' => '', 'created' => '' ];
	}

	/** The highest version of a pack that was ever in use here, or that the owner left out. An older one from the source is not installed again. */
	private static function highest( string $name, string $key_id ): string {
		$max = (string) ( ( (array) get_option( self::LOOK, [] ) )['high'][ "$name|$key_id" ] ?? '0' );
		foreach ( self::history() as $p ) {
			$max = 'waiting' !== $p['state'] && $p['name'] === $name && $p['key_id'] === $key_id && version_compare( $p['version'], $max, '>' ) ? $p['version'] : $max;
		}
		return $max;
	}

	private static function remember( string $name, string $key_id, string $version ): void {
		$look = (array) get_option( self::LOOK, [] );
		$high = (array) ( $look['high'] ?? [] );
		$key  = "$name|$key_id"; // By key: a leaked key with a huge version number must not block the packs of its successor.
		if ( version_compare( $version, (string) ( $high[ $key ] ?? '0' ), '>' ) ) {
			unset( $high[ $key ] );
			update_option( self::LOOK, [ 'high' => array_slice( [ $key => $version ] + $high, 0, 20, true ) ] + $look, false );
		}
	}

	/* ---------- Waiting packs ---------- */

	/** Downloaded packs that are not in use yet, newest version first. */
	public static function waiting(): array {
		$list = array_values( array_filter( self::history(), static fn( $p ) => 'waiting' === $p['state'] ) );
		usort( $list, static fn( $a, $b ) => version_compare( $b['version'], $a['version'] ) );
		return $list;
	}

	private static function drop_waiting( callable $which ): int {
		global $wpdb;
		$gone = array_filter( self::waiting(), $which );
		foreach ( $gone as $p ) {
			$wpdb->delete( self::table(), [ 'id' => $p['id'] ] );
		}
		return count( $gone );
	}

	/** The owner does not want a waiting pack. It stays in the list of stored packs, and the source does not bring it again. */
	public static function refuse( int $id ): array|\WP_Error {
		global $wpdb;
		$p = array_column( self::waiting(), null, 'id' )[ $id ] ?? null;
		if ( ! $p ) {
			return new \WP_Error( 'alastor_missing', __( 'This pack does not wait any more.', 'alastor' ), [ 'status' => 404 ] );
		}
		$wpdb->update( self::table(), [ 'state' => 'stored' ], [ 'id' => $id ] );
		self::remember( $p['name'], $p['key_id'], $p['version'] );
		self::drop_waiting( static fn( $w ) => version_compare( $w['version'], $p['version'], '<' ) );
		self::trim();
		Audit::log( 'rules.refused', $p['name'] . ' ' . $p['version'], 'success', [], 'notice' );
		return [ 'ok' => true, 'message' => __( 'ALASTOR does not use this pack. The next newer one waits again.', 'alastor' ) ];
	}

	/** Daily, only while the owner has the download on: uses the newest pack whose waiting time is over. */
	public static function use_waited(): ?bool {
		foreach ( self::waiting() as $p ) {
			if ( $p['ready_at'] > time() + HOUR_IN_SECONDS ) { // The daily task does not start at the same second each day.
				continue;
			}
			$in   = self::inspect( self::content( $p['id'] ), [ (string) self::owner_key() ] );
			$bad  = is_wp_error( $in ) ? $in : self::conflict( $in );
			if ( version_compare( $p['version'], self::highest( $p['name'], $p['key_id'] ), '<=' ) ) {
				$bad = new \WP_Error( 'alastor_rules_rollback', __( 'A newer version was in use here before.', 'alastor' ) );
			}
			$done = $bad ?? self::activate( $p['id'], 'waited' );
			if ( ! is_wp_error( $done ) ) {
				return true;
			}
			// Something changed while it waited. It is kept, so that a person can look at it.
			self::refuse( $p['id'] );
			Audit::log( 'rules.installed', $p['name'] . ' ' . $p['version'], 'failed', [ 'reason' => $done->get_error_message() ], 'warning' );
			return false;
		}
		return null;
	}

	/** Why a pack with a valid signature must not come into use without a person. */
	private static function conflict( array $in ): ?\WP_Error {
		$pack = $in['pack'];
		$now  = self::active();
		if ( $now && ( $now['name'] !== $pack['name'] || $now['key_id'] !== $in['key_id'] ) ) {
			/* translators: %s: name of a rule pack. */
			return new \WP_Error( 'alastor_rules_other', sprintf( __( 'You use the pack "%s" from somebody else. A download does not replace it. Go back to the built-in rules first if you want the packs of the project.', 'alastor' ), $now['name'] ), [ 'status' => 409 ] );
		}
		$gone = 0;
		$had  = 0;
		foreach ( $in['diff'] as $set => $d ) {
			$gone += $d['older'] ? 0 : count( $d['removed'] );
			$had  += $d['older'] ? 0 : count( $pack['files'][ $set ]['rules'] ?? [] ) + count( $d['removed'] ) - count( $d['added'] );
		}
		if ( $gone > max( 2, $had / 10 ) ) {
			/* translators: %d: number of rules. */
			return new \WP_Error( 'alastor_rules_less', sprintf( __( 'The new pack leaves out %d rules that are in use. That is unusual, so it was not installed. To look at it, import the file by hand.', 'alastor' ), $gone ), [ 'status' => 409 ] );
		}
		return null;
	}

	/** Asks the source for the newest pack. A newer one that passes every check is stored and waits. It is never used at once. */
	public static function download( string $why = 'admin' ): array|\WP_Error {
		$url = self::source();
		if ( '' === $url ) {
			return new \WP_Error( 'alastor_rules_source', __( 'No source for new rules is set.', 'alastor' ), [ 'status' => 409 ] );
		}
		$got  = Http::get( $url, [ 'max_bytes' => Pack::MAX_BYTES, 'timeout' => 30 ] );
		if ( is_wp_error( $got ) && 'http_request_failed' === $got->get_error_code() ) {
			/* translators: %s: technical reason in English. */
			$got = new \WP_Error( 'http_request_failed', sprintf( __( 'The server of the source could not be reached, or the connection broke off. Try again later. Details: %s', 'alastor' ), $got->get_error_message() ), [ 'status' => 502 ] );
		}
		$seen = [];
		$done = is_wp_error( $got ) ? $got : self::take( $got['body'], $seen );
		$bad  = is_wp_error( $done ) ? $done->get_error_message() : '';
		$look = (array) get_option( self::LOOK, [] );
		$look = ( $look['from'] ?? '' ) === $url ? $look : array_intersect_key( $look, [ 'high' => 1 ] );
		update_option( self::LOOK, [ 'from' => $url, 'at' => time(), 'error' => Db::text( $bad, 300 ) ] + ( '' === $bad ? [ 'ok_at' => time() ] + $seen : [] ) + $look, false );
		if ( '' !== $bad ) {
			Audit::log( 'rules.download', (string) wp_parse_url( $url, PHP_URL_HOST ), 'failed', [ 'reason' => $bad, 'why' => $why ], 'warning' );
		}
		return $done;
	}

	/** @param array $seen Gets version and date of a pack with a valid signature. */
	private static function take( string $body, array &$seen ): array|\WP_Error {
		$key = self::owner_key();
		$in  = self::inspect( $body, [ $key ] ); // Only the project's own key counts for downloads.
		$old = is_wp_error( $in ) && 'alastor_rules_old' === $in->get_error_code();
		if ( is_wp_error( $in ) && ! $old ) {
			return $in;
		}
		$pack = $old ? $in->get_error_data()['pack'] : $in['pack'];
		$seen = [ 'version' => $pack['version'], 'created' => $pack['created'] ];
		$now  = self::active();
		$id   = Pack::key_id( $key );
		$high = self::highest( $pack['name'], $id );
		// The source went back to an older pack while a newer one waits here: the newer one was withdrawn.
		if ( self::drop_waiting( static fn( $w ) => $w['name'] !== $pack['name'] || $w['key_id'] !== $id || version_compare( $w['version'], $pack['version'], '>' ) ) ) {
			Audit::log( 'rules.withdrawn', $pack['name'], 'success', [ 'newest' => $pack['version'] ], 'notice' );
		}
		if ( version_compare( $pack['version'], $high, '<' ) ) {
			/* translators: 1: version offered, 2: version used before. */
			return new \WP_Error( 'alastor_rules_rollback', sprintf( __( 'The source offers version %1$s, but version %2$s was in use here before. The older pack was not installed.', 'alastor' ), $pack['version'], $high ), [ 'status' => 409 ] );
		}
		if ( $old ) {
			return [ 'ok' => true, 'message' => $in->get_error_message() ];
		}
		$bad = self::conflict( $in );
		if ( $bad && 'alastor_rules_other' === $bad->get_error_code() ) {
			return $bad;
		}
		if ( in_array( $pack['version'], array_column( self::waiting(), 'version' ), true ) ) {
			/* translators: %s: version number. */
			return [ 'ok' => true, 'message' => sprintf( __( 'No newer rules. Version %s is here already and waits.', 'alastor' ), $pack['version'] ) ];
		}
		if ( $pack['version'] === $high ) {
			return [ 'ok' => true, 'message' => $now && $now['version'] === $high
				? __( 'No new rules since the pack in use.', 'alastor' )
				/* translators: %s: version number. */
				: sprintf( __( 'No new rules. The newest pack is version %s, which you no longer use. To use it again, choose it under "Stored packs".', 'alastor' ), $high ) ];
		}
		if ( $bad ) {
			return $bad;
		}
		$row = self::keep( $body, $in, 'waiting' );
		if ( is_wp_error( $row ) ) {
			return $row;
		}
		Audit::log( 'rules.waiting', $pack['name'] . ' ' . $pack['version'], 'success', [ 'made' => $pack['created'] ], 'notice' );
		/* translators: %s: version number. */
		return [ 'ok' => true, 'message' => sprintf( __( 'Version %s is here and waits. It is not in use yet.', 'alastor' ), $pack['version'] ) ];
	}
}
