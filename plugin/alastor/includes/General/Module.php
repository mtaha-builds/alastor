<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\General;

use Alastor\Core\Audit;
use Alastor\Core\Cli;
use Alastor\Core\Crypto;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Ip;
use Alastor\Core\Plugin;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Tools around all settings and all stored data: export, import, delete, and
 * the check of how visitor addresses reach this server.
 */
final class Module extends \Alastor\Core\Module {

	public function id(): string {
		return 'tools';
	}

	public function label(): string {
		return __( 'Settings tools', 'alastor' );
	}

	public function boot(): void {}

	public function commands(): array {
		return [ 'settings' => [ self::class, 'cli' ] ];
	}

	/** wp alastor settings export. Passwords, tokens and keys are never in the file. Import is only in the admin screen, where a person sees what changes. */
	public static function cli( array $args, array $assoc ): void {
		if ( 'export' !== ( $args[0] ?? '' ) ) {
			Cli::error( 'Use: wp alastor settings export > settings.json' );
		}
		Audit::log( 'settings.exported', 'all', 'success' );
		Cli::line( (string) wp_json_encode( self::export_data(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) );
	}

	public function routes( Rest $r ): void {
		$r->get( '/tools/sections', [ $this, 'sections' ] );
		$r->get( '/tools/address', static fn() => self::address() );
		$r->get( '/tools/host', static fn() => \Alastor\Core\Host::facts() );
		$r->get( '/tools/export', [ $this, 'export' ] );
		$r->confirmed( '/tools/import', [ $this, 'import_preview' ], [ $this, 'import' ], [ 'text' => [ 'type' => 'string', 'required' => true ] ] );
		$r->confirmed( '/tools/reset/{section}', [ $this, 'reset_preview' ], [ $this, 'reset' ] );
		$r->get( '/tools/data', static fn() => [ 'items' => Data::list() ] );
		$r->confirmed( '/tools/data/{kind}', static fn( $q ) => Data::preview( $q['kind'], (int) $q['days'] ), static fn( $q ) => Data::delete( $q['kind'], (int) $q['days'] ), [ 'days' => [ 'type' => 'integer', 'minimum' => 0, 'maximum' => 3650, 'default' => 0 ] ] );
	}

	/** Every section with the kind of each value, so the screen can offer all of them. */
	public function sections(): array {
		$out = [];
		foreach ( Settings::sections() as $id ) {
			$defaults = Settings::defaults( $id );
			if ( ! $defaults ) {
				continue;
			}
			$module = Plugin::module( $id );
			$values = Settings::visible( $id );
			$kinds  = [];
			$own    = 0;
			foreach ( $defaults as $key => $value ) {
				$secret        = is_array( $values[ $key ] ?? null ) && array_key_exists( 'set', $values[ $key ] ) && ! is_array( $value );
				$kinds[ $key ] = match ( true ) {
					$secret            => 'secret',
					is_bool( $value )  => 'switch',
					is_int( $value ), is_float( $value ) => 'number',
					is_array( $value ) => array_is_list( $value ) && ! array_filter( $value, 'is_array' ) ? 'list' : 'complex',
					default            => 'text',
				};
				if ( $secret ? ! empty( $values[ $key ]['set'] ) : ( $values[ $key ] ?? null ) !== $value ) {
					++$own;
				}
			}
			$out[] = [
				'id'      => $id,
				'label'   => $module ? $module->label() : \Alastor\Core\Core::sections()[ $id ]->label(),
				'kinds'   => $kinds,
				'changed' => $own,
			];
		}
		return [ 'items' => $out ];
	}

	/** What the server sees of this request. Only header names on the known list are read. */
	public static function address(): array {
		$seen = [];
		foreach ( Ip::HEADERS as $name ) {
			$key = 'HTTP_' . strtoupper( str_replace( '-', '_', $name ) );
			if ( ! empty( $_SERVER[ $key ] ) ) {
				$seen[] = [ 'header' => $name, 'value' => Db::text( sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) ), 200 ) ];
			}
		}
		$remote  = Ip::normalize( (string) ( $_SERVER['REMOTE_ADDR'] ?? '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		$trusted = (array) Settings::get( 'general.trusted_proxies', [] );
		return [
			'remote'   => $remote,
			'client'   => Ip::client(),
			'headers'  => $seen,
			'private'  => '' !== $remote && ! Ip::is_public( $remote ),
			'trusted'  => Ip::in_any( $remote, $trusted ),
			'names'    => Ip::HEADERS,
			// Forwarded headers without a trusted proxy: every visitor may look like the proxy.
			'suspect'  => $seen && ! Ip::in_any( $remote, $trusted ) && ! Ip::remote_is_visitor(),
		];
	}

	/** All settings except secrets. The file names what was left out. */
	public static function export_data(): array {
		$sections = [];
		$left_out = [];
		foreach ( Settings::sections() as $id ) {
			foreach ( Settings::visible( $id ) as $key => $value ) {
				if ( is_array( $value ) && array_keys( $value ) === [ 'set' ] ) {
					if ( $value['set'] ) {
						$left_out[] = "$id.$key";
					}
					continue;
				}
				if ( ! self::is_secret( $id, (string) $key ) ) {
					$sections[ $id ][ $key ] = $value;
				}
			}
		}
		return [
			'format'      => 'alastor-settings',
			'version'     => 1,
			'alastor'       => ALASTOR_VERSION,
			'site'        => home_url( '/' ),
			'exported_at' => gmdate( 'c' ),
			'left_out'    => $left_out,
			'sections'    => $sections,
		];
	}

	public function export(): \WP_REST_Response {
		Audit::log( 'settings.exported', 'all', 'success' );
		return Rest::file( 'alastor-settings-' . sanitize_title( (string) wp_parse_url( home_url(), PHP_URL_HOST ) ) . '-' . wp_date( 'Y-m-d' ) . '.json', (string) wp_json_encode( self::export_data(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ), 'application/json; charset=utf-8' );
	}

	/**
	 * Reads an export file and compares it with the current settings.
	 *
	 * @return array{sections:array,skipped:array}|\WP_Error
	 */
	private static function read_import( string $text ): array|\WP_Error {
		if ( strlen( $text ) > MB_IN_BYTES ) {
			return new \WP_Error( 'alastor_import', __( 'This file is larger than 1 MB, so it is not an ALASTOR settings file.', 'alastor' ), [ 'status' => 400 ] );
		}
		$data = json_decode( (string) preg_replace( '/^\xEF\xBB\xBF/', '', $text ), true, 32 );
		if ( ! is_array( $data ) || 'alastor-settings' !== ( $data['format'] ?? '' ) || ! is_array( $data['sections'] ?? null ) ) {
			return new \WP_Error( 'alastor_import', __( 'This is not an ALASTOR settings file.', 'alastor' ), [ 'status' => 400 ] );
		}
		if ( (int) ( $data['version'] ?? 0 ) !== 1 ) {
			return new \WP_Error( 'alastor_import', __( 'This file was made by a newer version of ALASTOR. Update ALASTOR on this site first.', 'alastor' ), [ 'status' => 400 ] );
		}
		$known   = Settings::sections();
		$out     = [];
		$skipped = [];
		foreach ( $data['sections'] as $id => $values ) {
			if ( ! in_array( $id, $known, true ) || ! is_array( $values ) ) {
				$skipped[] = (string) $id;
				continue;
			}
			$defaults = Settings::defaults( $id );
			$now      = Settings::section( $id );
			foreach ( $values as $key => $value ) {
				if ( ! array_key_exists( $key, $defaults ) || self::is_secret( $id, (string) $key ) || get_debug_type( $value ) !== get_debug_type( $defaults[ $key ] ) && ! ( is_int( $value ) && is_float( $defaults[ $key ] ) ) ) {
					$skipped[] = "$id.$key";
				} elseif ( $now[ $key ] !== $value ) {
					$out[ $id ][ $key ] = $value;
				}
			}
		}
		return [ 'sections' => $out, 'skipped' => $skipped ];
	}

	public function import_preview( \WP_REST_Request $q ): array|\WP_Error {
		return self::preview_text( (string) $q['text'] );
	}

	/** What an export file would change. Used by the screen and by the command. */
	public static function preview_text( string $text ): array|\WP_Error {
		$in = self::read_import( $text );
		if ( is_wp_error( $in ) ) {
			return $in;
		}
		$changes = [];
		$show    = static fn( $v ) => is_bool( $v ) ? ( $v ? __( 'on', 'alastor' ) : __( 'off', 'alastor' ) ) : mb_substr( is_scalar( $v ) ? (string) $v : (string) wp_json_encode( $v, JSON_UNESCAPED_SLASHES ), 0, 160 );
		foreach ( $in['sections'] as $id => $values ) {
			foreach ( $values as $key => $value ) {
				$changes[] = [ 'label' => "$id.$key", 'from' => $show( Settings::section( $id )[ $key ] ), 'to' => $show( $value ) ];
			}
		}
		$warn = [ __( 'Passwords, tokens and secret addresses are not in the file. Enter them by hand where you need them.', 'alastor' ) ];
		if ( isset( $in['sections']['general']['trusted_proxies'] ) || isset( $in['sections']['general']['proxy_header'] ) ) {
			$warn[] = __( 'The file changes how ALASTOR finds the address of a visitor. That is right only when both sites run behind the same proxy.', 'alastor' );
		}
		if ( $in['skipped'] ) {
			/* translators: %s: names of settings. */
			$warn[] = sprintf( __( 'Not used, because this version does not know them or they do not fit: %s', 'alastor' ), implode( ', ', array_slice( $in['skipped'], 0, 20 ) ) );
		}
		return [
			/* translators: %d: number of settings. */
			'summary'    => $changes ? sprintf( _n( '%d setting changes.', '%d settings change.', count( $changes ), 'alastor' ), count( $changes ) ) : __( 'The file has the same settings as this site. Nothing changes.', 'alastor' ),
			'changes'    => $changes,
			'reversible' => true,
			'undo'       => __( 'To go back, export the current settings first and import that file later.', 'alastor' ),
			'warnings'   => $warn,
			'state'      => md5( (string) wp_json_encode( $changes ) ),
		];
	}

	public function import( \WP_REST_Request $q ): array|\WP_Error {
		return self::import_text( (string) $q['text'] );
	}

	public static function import_text( string $text ): array|\WP_Error {
		$in = self::read_import( $text );
		if ( is_wp_error( $in ) ) {
			return $in;
		}
		$done   = 0;
		$failed = [];
		foreach ( $in['sections'] as $id => $values ) {
			try {
				Settings::update( $id, $values );
				$done += count( $values );
			} catch ( \InvalidArgumentException $e ) {
				$failed[] = "$id: " . $e->getMessage();
			}
		}
		Audit::log( 'settings.imported', 'all', $failed ? 'partial' : 'success', [ 'settings' => $done, 'refused' => $failed ], 'notice' );
		if ( $failed && ! $done ) {
			return new \WP_Error( 'alastor_import', implode( ' ', $failed ), [ 'status' => 400 ] );
		}
		return [
			'ok'      => true,
			'refused' => $failed,
			/* translators: %d: number of settings. */
			'message' => sprintf( _n( '%d setting was imported.', '%d settings were imported.', $done, 'alastor' ), $done ) . ( $failed ? ' ' . __( 'Refused:', 'alastor' ) . ' ' . implode( ' ', $failed ) : '' ),
		];
	}

	public function reset_preview( \WP_REST_Request $q ): array|\WP_Error {
		$id = $q['section'];
		if ( ! in_array( $id, Settings::sections(), true ) ) {
			return new \WP_Error( 'alastor_not_found', __( 'This settings section does not exist.', 'alastor' ), [ 'status' => 404 ] );
		}
		$changes = [];
		$secret  = false;
		$show    = static fn( $v ) => is_bool( $v ) ? ( $v ? __( 'on', 'alastor' ) : __( 'off', 'alastor' ) ) : mb_substr( is_scalar( $v ) ? (string) $v : (string) wp_json_encode( $v, JSON_UNESCAPED_SLASHES ), 0, 160 );
		foreach ( Settings::section( $id ) as $key => $value ) {
			$default = Settings::defaults( $id )[ $key ] ?? null;
			if ( self::is_secret( $id, (string) $key ) || Crypto::is_encrypted( $value ) ) {
				if ( '' !== $value ) {
					$secret    = true;
					$changes[] = [ 'label' => $key, 'detail' => __( 'the stored secret is deleted', 'alastor' ) ];
				}
			} elseif ( $value !== $default ) {
				$changes[] = [ 'label' => $key, 'from' => $show( $value ), 'to' => $show( $default ) ];
			}
		}
		return [
			'summary'    => $changes ? __( 'These settings go back to what they were after the installation.', 'alastor' ) : __( 'This section already has its original settings.', 'alastor' ),
			'changes'    => $changes,
			'reversible' => ! $secret,
			'warnings'   => $secret ? [ __( 'A deleted secret cannot be brought back. You would have to enter it again.', 'alastor' ) ] : [],
		];
	}

	public function reset( \WP_REST_Request $q ): array {
		Settings::reset( $q['section'] );
		return [ 'ok' => true, 'message' => __( 'The section has its original settings again.', 'alastor' ) ];
	}

	private static function is_secret( string $section, string $key ): bool {
		return in_array( $key, Plugin::module( $section )?->secrets() ?? [], true );
	}
}
