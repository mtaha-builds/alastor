<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Fleet;

use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * The settings a template can hold, each with its values from weak to strict. A
 * template is a minimum: a site that is stricter stays as it is. So whoever takes
 * over a hub cannot switch protection off with it.
 *
 * Nothing here holds an address, a key, a user, a path or code.
 */
final class Minimum {

	/** @return array<string,array{group:string,label:string,values:array<int,array{value:mixed,label:string}>}> */
	public static function fields(): array {
		$every = [ 'off' => __( 'Off', 'alastor' ), 'alastor_monthly' => __( 'Every month', 'alastor' ), 'weekly' => __( 'Every week', 'alastor' ), 'daily' => __( 'Every day', 'alastor' ), 'twicedaily' => __( 'Twice a day', 'alastor' ) ];
		$pick  = static fn( string ...$k ) => array_map( static fn( $v ) => [ 'value' => $v, 'label' => $every[ $v ] ], $k );
		$onoff = [ [ 'value' => false, 'label' => __( 'Off', 'alastor' ) ], [ 'value' => true, 'label' => __( 'On', 'alastor' ) ] ];
		$words = static fn( array $w ) => array_map( static fn( $k ) => [ 'value' => $k, 'label' => $w[ $k ] ], array_keys( $w ) );
		$out   = [];
		$add   = static function ( string $group, array $rows ) use ( &$out ): void {
			foreach ( $rows as $key => [ $label, $values ] ) {
				$out[ $key ] = [ 'group' => $group, 'label' => $label, 'values' => $values ];
			}
		};
		$add( __( 'Firewall', 'alastor' ), [
			'firewall.mode'       => [ __( 'Firewall', 'alastor' ), $words( [ 'off' => __( 'Off', 'alastor' ), 'monitor' => __( 'Only record', 'alastor' ), 'block' => __( 'Block', 'alastor' ) ] ) ],
			'firewall.bans'       => [ __( 'Ban addresses that attack again and again', 'alastor' ), $onoff ],
			'firewall.decoys'     => [ __( 'Decoy addresses', 'alastor' ), $onoff ],
			'firewall.hide_users' => [ __( 'Hide user names from visitors', 'alastor' ), $onoff ],
			'firewall.xmlrpc'     => [ __( 'XML-RPC', 'alastor' ), $words( [ 'allow' => __( 'Allowed', 'alastor' ), 'limited' => __( 'Limited', 'alastor' ), 'off' => __( 'Off', 'alastor' ) ] ) ],
		] );
		$add( __( 'Sign-in', 'alastor' ), [
			'login.limit'         => [ __( 'Limit wrong passwords', 'alastor' ), $onoff ],
			'login.delay'         => [ __( 'Slow down after wrong passwords', 'alastor' ), $onoff ],
			'login.generic'       => [ __( 'Do not say whether a user name exists', 'alastor' ), $onoff ],
			'login.xmlrpc'        => [ __( 'Sign-in through XML-RPC', 'alastor' ), $words( [ 'allow' => __( 'Allowed', 'alastor' ), 'app_only' => __( 'Only with application passwords', 'alastor' ), 'off' => __( 'Off', 'alastor' ) ] ) ],
			'login.require_roles' => [ __( 'Second factor for administrators', 'alastor' ), [ [ 'value' => false, 'label' => __( 'Not required', 'alastor' ) ], [ 'value' => true, 'label' => __( 'Required', 'alastor' ) ] ] ],
		] );
		$add( __( 'Checks', 'alastor' ), [
			'scanner.schedule'       => [ __( 'Malware scan', 'alastor' ), $pick( 'off', 'weekly', 'daily', 'twicedaily' ) ],
			'scanner.uploads'        => [ __( 'Check of uploaded files', 'alastor' ), $words( [ 'off' => __( 'Off', 'alastor' ), 'report' => __( 'Report', 'alastor' ), 'block' => __( 'Block', 'alastor' ) ] ) ],
			'scanner.packages'       => [ __( 'Check of plugins and themes before they are installed', 'alastor' ), $words( [ 'off' => __( 'Off', 'alastor' ), 'report' => __( 'Report', 'alastor' ), 'block' => __( 'Block', 'alastor' ) ] ) ],
			'integrity.schedule'     => [ __( 'File check', 'alastor' ), $pick( 'off', 'weekly', 'daily' ) ],
			'integrity.watch_hourly' => [ __( 'Hourly look at the most important files', 'alastor' ), $onoff ],
			'persistence.schedule'   => [ __( 'Check of the return paths', 'alastor' ), $pick( 'off', 'weekly', 'daily' ) ],
			'checkup.schedule'       => [ __( 'Complete checkup', 'alastor' ), $pick( 'off', 'alastor_monthly', 'weekly' ) ],
		] );
		$add( __( 'Backups', 'alastor' ), [
			'backup.schedule'      => [ __( 'Backup', 'alastor' ), $pick( 'off', 'alastor_monthly', 'weekly', 'daily' ) ],
			'backup.before_update' => [ __( 'Copy before an update', 'alastor' ), $words( [ 'off' => __( 'Off', 'alastor' ), 'files_only' => __( 'Files', 'alastor' ), 'with_database' => __( 'Files and database', 'alastor' ) ] ) ],
		] );
		$add( __( 'Other', 'alastor' ), [
			'activity.logins'           => [ __( 'Record sign-ins', 'alastor' ), $onoff ],
			'activity.users'            => [ __( 'Record changes to users', 'alastor' ), $onoff ],
			'activity.software'         => [ __( 'Record changes to plugins and themes', 'alastor' ), $onoff ],
			'activity.chain'            => [ __( 'Chain the activity log, so that changes to it show', 'alastor' ), $onoff ],
			'spam.mode'                 => [ __( 'Spam protection', 'alastor' ), $words( [ 'off' => __( 'Off', 'alastor' ), 'watch' => __( 'Only record', 'alastor' ), 'on' => __( 'On', 'alastor' ) ] ) ],
			'hardening.pingback'        => [ __( 'Switch pingbacks off', 'alastor' ), $onoff ],
			'hardening.user_names'      => [ __( 'Hide user names in addresses', 'alastor' ), $onoff ],
			'hardening.version'         => [ __( 'Hide the WordPress version', 'alastor' ), $onoff ],
			'hardening.header_nosniff'  => [ __( 'Header against wrong file types', 'alastor' ), $onoff ],
			'hardening.header_referrer' => [ __( 'Header that limits the referrer', 'alastor' ), $onoff ],
		] );
		return $out;
	}

	/** Known settings with known values. Everything else is left out. */
	public static function clean( mixed $in ): array {
		$out = [];
		foreach ( self::fields() as $key => $f ) {
			if ( is_array( $in ) && array_key_exists( $key, $in ) && in_array( $in[ $key ], array_column( $f['values'], 'value' ), true ) ) {
				$out[ $key ] = $in[ $key ];
			}
		}
		return $out;
	}

	/** The values of this site. A setting of a part that is not running is left out. */
	public static function current(): array {
		$out = [];
		foreach ( array_keys( self::fields() ) as $key ) {
			$v = Settings::get( $key );
			if ( null !== $v ) {
				$out[ $key ] = 'login.require_roles' === $key ? in_array( 'administrator', (array) $v, true ) : $v;
			}
		}
		return self::clean( $out );
	}

	/** Settings of a site that are weaker than the template. @return array<string,array{label:string,from:string,to:string,want:mixed}> */
	public static function below( array $template, array $site ): array {
		$out = [];
		foreach ( array_intersect_key( self::fields(), $template ) as $key => $f ) {
			$list = array_column( $f['values'], 'value' );
			$want = array_search( $template[ $key ], $list, true );
			$have = array_key_exists( $key, $site ) ? array_search( $site[ $key ], $list, true ) : false;
			if ( false !== $want && false !== $have && $have < $want ) {
				$out[ $key ] = [ 'label' => $f['group'] . ': ' . $f['label'], 'from' => $f['values'][ $have ]['label'], 'to' => $f['values'][ $want ]['label'], 'want' => $template[ $key ] ];
			}
		}
		return $out;
	}

	/** Raises this site to the template. @return array{ok:bool,message:string} */
	public static function apply( array $template ): array {
		$template = self::clean( $template );
		$raise    = self::below( $template, self::current() );
		$fields   = self::fields();
		$missing  = array_map( static fn( $k ) => $fields[ $k ]['group'] . ': ' . $fields[ $k ]['label'], array_filter( array_keys( $template ), static fn( $k ) => null === Settings::get( $k ) ) );
		if ( ! $raise ) {
			/* translators: %s: names of settings. */
			return $missing ? [ 'ok' => false, 'message' => sprintf( __( 'This part of ALASTOR does not run on the site: %s', 'alastor' ), implode( '; ', $missing ) ) ] : [ 'ok' => true, 'message' => __( 'Nothing to change. The site has these settings or stricter ones.', 'alastor' ) ];
		}
		$by = [];
		foreach ( $raise as $key => $r ) {
			[ $section, $name ]      = explode( '.', $key );
			$by[ $section ][ $name ] = 'login.require_roles' === $key ? array_values( array_unique( [ ...(array) Settings::get( $key, [] ), 'administrator' ] ) ) : $r['want'];
		}
		$failed = $missing;
		foreach ( $by as $section => $values ) {
			try {
				Settings::update( $section, $values );
			} catch ( \Throwable $e ) {
				$failed[] = $section . ': ' . $e->getMessage();
			}
		}
		// Read again: a part may have refused a value without an error.
		$left = self::below( $template, self::current() );
		foreach ( $left as $l ) {
			$failed[] = $l['label'];
		}
		$n = count( $raise ) - count( $left );
		/* translators: %d: number of settings. */
		$text = sprintf( _n( '%d setting raised.', '%d settings raised.', $n, 'alastor' ), $n );
		return [
			'ok'      => ! $failed,
			/* translators: %s: names of settings. */
			'message' => $failed ? $text . ' ' . sprintf( __( 'Not changed: %s', 'alastor' ), implode( '; ', array_unique( $failed ) ) ) : $text,
		];
	}
}
