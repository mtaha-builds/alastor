<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\RuleUpdates;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Http;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/** Newer detection rules without a new plugin version. Rule packs are data, never code. */
final class Module extends \Alastor\Core\Module {

	/** The filter is added before any module starts, because some load their rules while starting. */
	public function __construct() {
		add_filter( 'alastor_rule_file', [ Packs::class, 'replace' ], 10, 2 );
	}

	public function id(): string {
		return 'rule_updates';
	}

	public function label(): string {
		return __( 'Rule updates', 'alastor' );
	}

	public function defaults(): array {
		return [ 'keys' => [], 'auto' => false, 'auto_for' => '' ];
	}

	public function sanitize( array $in, array $old ): array {
		$in   = Settings::coerce( $in, $this->defaults() );
		$keys = [];
		foreach ( $in['keys'] as $k ) {
			$k = trim( (string) $k );
			if ( null === Pack::key( $k ) ) {
				throw new \InvalidArgumentException( __( 'A public key is 44 characters long and ends with "=". Copy it again from the page of the person or project that signs the packs.', 'alastor' ) );
			}
			$keys[] = $k;
		}
		if ( count( $keys ) > 10 ) {
			throw new \InvalidArgumentException( __( 'At most 10 keys can be trusted.', 'alastor' ) );
		}
		$in['keys'] = array_values( array_unique( $keys ) );
		$in['auto'] = $in['auto'] && '' !== Packs::source();
		// The owner agreed to this host, not to another one that a later version or wp-config.php may name.
		$now            = Packs::hosts()[0] ?? '';
		$in['auto_for'] = ! $in['auto'] ? '' : ( empty( $old['auto'] ) ? $now : (string) ( $old['auto_for'] ?? '' ) );
		$in['auto']     = $in['auto'] && $in['auto_for'] === $now;
		return $in;
	}

	public function schema( string $charset, string $prefix ): array {
		return [
			"CREATE TABLE {$prefix}alastor_rule_packs (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  name varchar(60) NOT NULL DEFAULT '',
  version varchar(30) NOT NULL DEFAULT '',
  created varchar(10) NOT NULL DEFAULT '',
  key_id varchar(16) NOT NULL DEFAULT '',
  installed_at bigint(20) unsigned NOT NULL DEFAULT 0,
  used_at bigint(20) unsigned NOT NULL DEFAULT 0,
  files int(10) unsigned NOT NULL DEFAULT 0,
  state varchar(10) NOT NULL DEFAULT '',
  notes text NULL,
  packed longtext NULL,
  PRIMARY KEY  (id),
  KEY state (state)
) $charset;",
		];
	}

	public function boot(): void {
		foreach ( Packs::hosts() as $host ) {
			Http::allow( $host, __( 'Downloads new detection rules once a day, if you turn that on. They wait before they are used.', 'alastor' ), 'rule_updates', __( 'Nothing about this site. The other server sees the address of yours.', 'alastor' ) );
		}
		add_action( 'alastor_rekey', [ Packs::class, 'rekey' ] );
		add_action( 'alastor_settings_saved', static function ( string $section ): void {
			if ( 'rule_updates' === $section ) {
				Packs::verify_active();
			}
		} );
	}

	public function cron(): array {
		return [ 'alastor_rules_daily' => [ 'interval' => 'daily', 'callback' => [ $this, 'daily' ], 'at' => '03:20' ] ];
	}

	public function daily(): void {
		Packs::verify_active();
		if ( self::agreed() ) {
			// Asked first: a pack that was withdrawn at its source must not come into use here.
			if ( ! is_wp_error( Packs::download( 'daily' ) ) ) {
				Packs::use_waited();
			}
		} elseif ( Settings::get( 'rule_updates.auto', false ) ) {
			Settings::update( 'rule_updates', [ 'auto' => false ] ); // Another source, or none: ask again.
		}
	}

	/** True when the owner turned the daily download on for the source that is set now. */
	private static function agreed(): bool {
		return Settings::get( 'rule_updates.auto', false ) && '' !== Packs::source() && Settings::get( 'rule_updates.auto_for', '' ) === Packs::hosts()[0];
	}

	public function routes( Rest $r ): void {
		$r->get( '/updates', [ $this, 'show' ] );
		$file = [ 'content' => [ 'type' => 'string', 'required' => true, 'maxLength' => Pack::MAX_BYTES ] ];
		$r->confirmed( '/updates/install',
			static fn( \WP_REST_Request $q ) => Packs::install_preview( (string) $q['content'] ),
			static fn( \WP_REST_Request $q ) => Packs::install( (string) $q['content'] ),
			$file
		);
		$r->confirmed( '/updates/use',
			static fn( \WP_REST_Request $q ) => Packs::use_preview( (int) $q['pack'] ),
			static fn( \WP_REST_Request $q ) => Packs::activate( (int) $q['pack'] ),
			[ 'pack' => [ 'type' => 'integer', 'required' => true, 'minimum' => 0 ] ]
		);
		$r->post( '/updates/refuse', static fn( \WP_REST_Request $q ) => Packs::refuse( (int) $q['pack'] ), [ 'pack' => [ 'type' => 'integer', 'required' => true, 'minimum' => 1 ] ] );
		if ( '' !== Packs::source() ) {
			$r->post( '/updates/download', static fn() => Packs::download() );
		}
	}

	public function overview(): array {
		$source = '' !== Packs::source();
		$auto   = $source && Settings::get( 'rule_updates.auto', false );
		$look   = Packs::look();
		$used   = Packs::active();
		[ $level, $text ] = match ( true ) {
			Packs::half_set()                 => [ 'attention', __( 'The source for new rules is not set up completely.', 'alastor' ) ],
			$auto && '' !== $look['error']    => [ 'attention', __( 'The last download of new rules failed.', 'alastor' ) ],
			$auto && ! $look['ok_at']         => [ 'unknown', __( 'Daily rule updates are on. Nothing was downloaded yet.', 'alastor' ) ],
			$auto                             => [ 'ok', __( 'New rules are downloaded once a day.', 'alastor' ) ],
			/* translators: %s: version number. */
			null !== $used                    => [ 'ok', sprintf( __( 'A rule pack is in use, version %s.', 'alastor' ), $used['version'] ) ],
			$source                           => [ 'off', __( 'New rules are downloaded only when you ask for them.', 'alastor' ) ],
			default                           => [ 'off', __( 'No source for new rules is set. They come with a new version of ALASTOR.', 'alastor' ) ],
		};
		return [ 'state' => [ 'level' => $level, 'text' => $text, 'checked_at' => (int) $look['ok_at'] ?: null ] ];
	}

	public function show(): array {
		$owner = Packs::owner_key();
		$used  = Packs::active();
		return [
			'sets'      => Packs::sets(),
			'active'    => $used ? $used + [ 'own' => null !== $owner && Pack::key_id( $owner ) === $used['key_id'] ] : null,
			'history'   => Packs::history(),
			'keys'      => array_map( static fn( $k ) => [ 'key' => base64_encode( $k ), 'id' => Pack::key_id( $k ), 'own' => $k === $owner ], Packs::keys() ),
			'source'    => Packs::source(),
			'half_set'  => Packs::half_set(),
			'look'      => Packs::look(),
			'waiting'   => Packs::waiting()[0] ?? null,
			'wait_days' => intdiv( Packs::WAIT, DAY_IN_SECONDS ),
			'hosts'     => Packs::hosts(),
			'auto'      => self::agreed(),
			'max_bytes' => Pack::MAX_BYTES,
		];
	}

	public function privacy(): array {
		return [ [
			'data'        => __( 'Rule packs you installed', 'alastor' ),
			'purpose'     => __( 'Keeps the pack in use, up to 5 earlier ones, so that you can go back, and downloaded ones that wait. They contain detection rules only.', 'alastor' ),
			'stored'      => __( 'Database of this site', 'alastor' ),
			'retention'   => __( 'Until newer packs replace them', 'alastor' ),
			'leaves_site' => false,
		], [
			'data'        => __( 'The address of your server, seen by the source of new rules', 'alastor' ),
			'purpose'     => '' === Packs::source()
				? __( 'No source for new rules is set, so nothing is contacted.', 'alastor' )
				/* translators: %s: host names. */
				: sprintf( __( 'Downloads new detection rules from %s, once a day if you turn that on and when you press the button. A new pack waits before it is used. Nothing about your site or its visitors is sent. As with any web request, the other server sees the address of yours.', 'alastor' ), implode( ', ', Packs::hosts() ) ),
			'stored'      => __( 'Time and result of the last download: database of this site', 'alastor' ),
			'retention'   => __( 'Until the next download', 'alastor' ),
			'leaves_site' => self::agreed(),
		] ];
	}
}
