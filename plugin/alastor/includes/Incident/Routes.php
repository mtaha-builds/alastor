<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Incident;

// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Activity\Labels;
use Alastor\Core\Audit;
use Alastor\Core\Findings;
use Alastor\Core\Paths;
use Alastor\Core\Plugin;
use Alastor\Core\Redact;
use Alastor\Core\Rest;
use Alastor\Core\Vault;

defined( 'ABSPATH' ) || exit;

/**
 * REST routes of the findings, quarantine and incident screens.
 */
final class Routes {

	private const VIEWS = 'alastor_finding_views';

	public static function register( Rest $r ): void {
		$id_list = [ 'type' => 'array', 'items' => [ 'type' => 'integer' ], 'required' => true, 'minItems' => 1, 'maxItems' => 500 ];
		$page    = [ 'page' => [ 'type' => 'integer', 'minimum' => 1, 'default' => 1 ], 'per_page' => [ 'type' => 'integer', 'minimum' => 1, 'maximum' => 200, 'default' => 25 ] ];
		$text    = [ 'type' => 'string', 'default' => '' ];

		// Findings.
		$r->get( '/incident/findings/{id}', [ self::class, 'finding' ] );
		$r->confirmed( '/incident/findings/{id}/actions/{action}', static fn( $q ) => Findings::preview_action( (int) $q['id'], $q['action'] ), static fn( $q ) => Runner::run( (int) $q['id'], $q['action'] ) );
		$r->get( '/incident/views', static fn() => [ 'items' => self::views() ] );
		$r->put( '/incident/views', [ self::class, 'save_views' ], [ 'items' => [ 'type' => 'array', 'required' => true, 'maxItems' => 30 ] ] );

		// Clean-up assistant.
		$r->get( '/incident/plan', static fn( $q ) => Plan::make( (int) $q['incident_id'] ), [ 'incident_id' => [ 'type' => 'integer', 'default' => 0 ] ] );
		$r->confirmed( '/incident/plan/run', static fn( $q ) => Plan::preview( (array) $q['items'] ), static fn( $q ) => Plan::run( (array) $q['items'] ), [ 'items' => [ 'type' => 'array', 'required' => true ] ] );
		$r->post( '/incident/backup-confirm', static function ( $q ) {
			$ok = Backups::confirm( (string) $q['note'] );
			return is_wp_error( $ok ) ? $ok : Backups::status();
		}, [ 'note' => $text ] );

		// Quarantine.
		$r->get( '/incident/quarantine', [ self::class, 'quarantine' ] );
		$r->get( '/incident/quarantine/{id}/content', [ self::class, 'content' ] );
		$r->post( '/incident/quarantine/{id}/verify', static function ( $q ) {
			$item = Vault::get( (int) $q['id'] );
			if ( ! $item || 'deleted' === $item['state'] ) {
				return self::no_item();
			}
			$ok = Vault::verify( $item['id'] );
			Audit::log( 'vault.verified', $item['path'], $ok ? 'success' : 'failed', [ 'vault_id' => $item['id'] ], $ok ? 'info' : 'warning' );
			return [ 'ok' => $ok ];
		} );
		$r->confirmed( '/incident/quarantine/{id}/restore', [ self::class, 'preview_restore' ], [ self::class, 'restore' ], [ 'overwrite' => [ 'type' => 'boolean', 'default' => false ] ] );
		$r->confirmed( '/incident/quarantine/delete', [ self::class, 'preview_delete' ], [ self::class, 'delete' ], [ 'ids' => $id_list ] );

		// Lockdown. Ending it is one click, so it has no preview.
		$r->get( '/incident/lockdown', static fn() => Lockdown::state() + [ 'default_hours' => Lockdown::default_hours(), 'disabled' => Plugin::disabled() ] );
		$r->confirmed( '/incident/lockdown/on', static fn( $q ) => Plugin::disabled() ? new \WP_Error( 'alastor_disabled', __( 'ALASTOR_DISABLE is set, so a lockdown would do nothing.', 'alastor' ), [ 'status' => 409 ] ) : Lockdown::preview( (int) $q['hours'] ), static fn( $q ) => Lockdown::on( (int) $q['hours'], (int) $q['incident_id'] ), [ 'hours' => [ 'type' => 'integer', 'enum' => [ 0, 1, 4, 24, 72 ], 'default' => 24 ], 'incident_id' => [ 'type' => 'integer', 'default' => 0 ] ] );
		$r->post( '/incident/lockdown/off', static fn() => Lockdown::off() );

		// Incidents.
		$r->get( '/incidents', static fn( $q ) => Incidents::list( $q->get_params() ), $page + [ 'status' => 'string', 'search' => 'string', 'orderby' => 'string', 'order' => 'string' ] );
		$r->get( '/incidents/suggestions', static fn() => [ 'items' => Related::suggest() ] );
		$r->get( '/incidents/watches', static fn() => [ 'items' => Watch::list() ] );
		$r->post( '/incidents/watches/{id}/stop', static fn( $q ) => [ 'ok' => Watch::stop( (int) $q['id'] ) ] );
		$r->post( '/incidents', static function ( $q ) {
			$id = Incidents::open( (string) $q['title'], (array) $q['finding_ids'], (string) $q['note'] );
			return is_wp_error( $id ) ? $id : [ 'id' => $id ];
		}, [ 'title' => $text, 'finding_ids' => $id_list, 'note' => $text ] );
		$r->get( '/incidents/{id}', [ self::class, 'incident' ] );
		$r->put( '/incidents/{id}', static fn( $q ) => self::after( $q, Incidents::rename( (int) $q['id'], (string) $q['title'] ) ), [ 'title' => $text ] );
		$r->post( '/incidents/{id}/findings', static fn( $q ) => self::after( $q, Incidents::add( (int) $q['id'], (array) $q['finding_ids'] ) ), [ 'finding_ids' => $id_list ] );
		$r->delete( '/incidents/{id}/findings/{finding_id}', static fn( $q ) => self::after( $q, Incidents::remove( (int) $q['id'], (int) $q['finding_id'] ) ) );
		$r->post( '/incidents/{id}/note', [ self::class, 'note' ], [ 'text' => $text ] );
		$r->post( '/incidents/{id}/step', static fn( $q ) => self::after( $q, Incidents::step( (int) $q['id'], (string) $q['step'], (bool) $q['done'], (string) $q['note'] ) ), [ 'step' => [ 'type' => 'string', 'required' => true ], 'done' => [ 'type' => 'boolean', 'required' => true ], 'note' => $text ] );
		$r->post( '/incidents/{id}/evidence', [ self::class, 'collect' ] );
		$r->post( '/incidents/{id}/recheck', static fn( $q ) => Watch::check_now( (int) $q['id'] ) );
		$r->post( '/incidents/{id}/watch', static function ( $q ) {
			$incident = Incidents::get( (int) $q['id'] );
			return $incident ? self::after( $q, Watch::start( $incident['findings'], $incident['id'] ) ) : self::no_incident();
		} );
		$r->confirmed( '/incidents/{id}/close', static fn( $q ) => Incidents::close_check( (int) $q['id'], (string) $q['outcome'] ), static fn( $q ) => self::after( $q, Incidents::close( (int) $q['id'], (string) $q['outcome'], (string) $q['summary'] ) ), [ 'outcome' => $text, 'summary' => $text ] );
		$r->post( '/incidents/{id}/reopen', static fn( $q ) => self::after( $q, Incidents::reopen( (int) $q['id'], (string) $q['reason'] ) ), [ 'reason' => $text ] );
		$r->get( '/incidents/{id}/report', [ self::class, 'report' ], [ 'format' => [ 'type' => 'string', 'enum' => [ 'view', 'json', 'csv', 'html' ], 'default' => 'view' ] ] );
	}

	/** Everything the finding page needs in one answer. */
	public static function finding( \WP_REST_Request $q ): array|\WP_Error {
		$f = Findings::get( (int) $q['id'] );
		if ( ! $f ) {
			return new \WP_Error( 'alastor_not_found', __( 'This finding no longer exists.', 'alastor' ), [ 'status' => 404 ] );
		}
		$state = Indicator::state( $f );
		if ( isset( $state['path'] ) ) {
			$part = Component::of( $f['object'] );
			$info = $part ? Component::info( $part ) : null;
			$state['component'] = $info ? $info['name'] . ' ' . $info['version'] : null;
		}
		$incident = Incidents::of_finding( $f['id'] );
		return $f + [
			'module_label'   => Plugin::module( $f['module'] )?->label() ?? $f['module'],
			'status_by_name' => Findings::user_name( $f['status_by'] ),
			'state'          => $state,
			'excerpt'        => self::excerpt( $f ),
			'offered'        => array_values( array_filter( Findings::actions_for( $f ), static fn( $a ) => FileActions::usable( $f, $a['id'] ) ) ),
			'protected'      => 'file' === $f['object_type'] && ! empty( $state['exists'] ) ? FileActions::refuse( (string) Paths::safe( $f['object'] ), $f ) : null,
			'advice'         => FileActions::advice( $f ),
			'history'        => array_map( class_exists( Labels::class ) ? [ Labels::class, 'add' ] : static fn( $e ) => $e, Related::events( $f ) ),
			'related'        => Related::of( $f ),
			'kept'           => array_map( static fn( $e ) => array_diff_key( $e, [ 'finding' => 1 ] ), Evidence::list( [ 'finding_id' => $f['id'] ] ) ),
			'incident'       => $incident ? array_intersect_key( (array) Incidents::get( $incident ), array_flip( [ 'id', 'title', 'status' ] ) ) : null,
		];
	}

	/** Lines around the reported one, read from the file as it is now. */
	private static function excerpt( array $f ): ?array {
		$lines = Cleaner::lines( $f );
		$path  = 'file' === $f['object_type'] && $lines ? Paths::safe( $f['object'] ) : null;
		if ( null === $path || ! is_file( $path ) || ! is_readable( $path ) || filesize( $path ) > 20 * MB_IN_BYTES ) {
			return null;
		}
		$from = max( 1, $lines[0] - 4 );
		$to   = min( $lines[0] + 20, max( $lines[0] + 4, end( $lines ) + 4 ) );
		$out  = [];
		$no   = 0;
		$h    = fopen( $path, 'rb' );
		while ( $h && $no < $to && false !== ( $line = fgets( $h, 65536 ) ) ) { // phpcs:ignore
			// A line longer than the buffer arrives in pieces; only the first one is shown.
			$rest = $line;
			while ( ! str_ends_with( $rest, "\n" ) && ! feof( $h ) ) {
				$rest = (string) fgets( $h, 65536 );
			}
			if ( ++$no >= $from ) {
				$out[] = mb_substr( mb_scrub( rtrim( $line, "\r\n" ), 'UTF-8' ), 0, 600 );
			}
		}
		if ( $h ) {
			fclose( $h );
		}
		return $out ? [ 'start' => $from, 'mark' => $lines, 'text' => Redact::text( implode( "\n", $out ) ) ] : null;
	}

	private static function views(): array {
		$list = get_user_meta( get_current_user_id(), self::VIEWS, true );
		return is_array( $list ) ? array_values( $list ) : [];
	}

	public static function save_views( \WP_REST_Request $q ): array {
		$keys = [ 'severity', 'confidence', 'status', 'module', 'object_type', 'method', 'search', 'since', 'sort', 'dir' ];
		$out  = [];
		foreach ( (array) $q['items'] as $v ) {
			$name  = is_array( $v ) ? mb_substr( sanitize_text_field( (string) ( $v['name'] ?? '' ) ), 0, 60 ) : '';
			$query = [];
			foreach ( array_intersect_key( is_array( $v['query'] ?? null ) ? $v['query'] : [], array_flip( $keys ) ) as $k => $val ) {
				$query[ $k ] = is_array( $val ) ? array_slice( array_map( 'sanitize_text_field', array_filter( $val, 'is_scalar' ) ), 0, 30 ) : sanitize_text_field( (string) $val );
			}
			if ( '' !== $name ) {
				$out[ mb_strtolower( $name ) ] = [ 'name' => $name, 'query' => (object) $query ];
			}
		}
		$plain = json_decode( (string) wp_json_encode( array_values( $out ) ), true );
		update_user_meta( get_current_user_id(), self::VIEWS, wp_slash( $plain ) );
		return [ 'items' => array_values( $out ) ];
	}

	public static function quarantine(): array {
		$items = Vault::list( [ 'limit' => 1000 ] );
		$ids   = array_values( array_unique( array_filter( array_column( $items, 'finding_id' ) ) ) );
		$names = $ids ? array_column( Findings::query( [ 'id' => $ids, 'per_page' => 1000 ] )['items'], 'title', 'id' ) : [];
		$size  = 0;
		foreach ( $items as &$i ) {
			$size              += 'deleted' === $i['state'] ? 0 : $i['size'];
			$i['by']            = Findings::user_name( $i['created_by'] );
			$i['finding_title'] = $names[ $i['finding_id'] ] ?? null;
			$i['occupied']      = null !== ( $p = Paths::safe( $i['path'] ) ) && is_file( $p );
			$i['incident_id']   = (int) ( $i['meta']['incident_id'] ?? 0 );
			unset( $i['file'], $i['meta'] );
		}
		unset( $i );
		return [ 'items' => $items, 'total' => count( $items ), 'size' => $size, 'cut' => count( $items ) >= 1000, 'outside_web' => Vault::is_outside_web_root(), 'ready' => null !== Vault::dir( false ) ];
	}

	/** Text of a stored file. It is only ever shown as text. */
	public static function content( \WP_REST_Request $q ): array|\WP_Error {
		$item = Vault::get( (int) $q['id'] );
		$text = Vault::read( (int) $q['id'], 1048576 );
		if ( is_wp_error( $text ) ) {
			return $text;
		}
		Audit::log( 'vault.viewed', $item['path'], 'success', [ 'vault_id' => $item['id'] ] );
		if ( str_contains( substr( $text, 0, 8000 ), "\0" ) ) {
			return [ 'binary' => true, 'text' => '', 'cut' => false ];
		}
		$part = mb_scrub( substr( $text, 0, 200000 ), 'UTF-8' );
		return [ 'binary' => false, 'text' => Redact::text( $part ), 'cut' => strlen( $text ) > 200000 ];
	}

	public static function preview_restore( \WP_REST_Request $q ): array|\WP_Error {
		$item = Vault::get( (int) $q['id'] );
		if ( ! $item || 'deleted' === $item['state'] ) {
			return self::no_item();
		}
		$path = Paths::safe_new( Paths::abs( $item['path'] ) );
		if ( null === $path ) {
			return new \WP_Error( 'alastor_vault_target', __( 'The original place is not available or no longer inside this site.', 'alastor' ), [ 'status' => 409 ] );
		}
		$now      = is_file( $path ) ? (string) hash_file( 'sha256', $path ) : '';
		$warnings = [];
		if ( $now === $item['sha256'] ) {
			return new \WP_Error( 'alastor_vault_same', __( 'The same file is already in its place.', 'alastor' ), [ 'status' => 409 ] );
		}
		if ( '' !== $now && ! $q['overwrite'] ) {
			return new \WP_Error( 'alastor_vault_exists', __( 'A different file is in its place now.', 'alastor' ), [ 'status' => 409 ] );
		}
		if ( in_array( $item['kind'], [ 'quarantine', 'before_clean', 'evidence' ], true ) ) {
			$warnings[] = __( 'ALASTOR stored this file because a check reported it. If it is harmful, it can run again as soon as it is back.', 'alastor' );
		}
		$changes = [ [ 'label' => __( 'Put back', 'alastor' ), 'path' => $item['path'], 'detail' => size_format( $item['size'] ) . ', ' . $item['perms'] ] ];
		if ( '' !== $now ) {
			$changes[] = __( 'The file that is there now is stored first, then replaced.', 'alastor' );
		}
		return [
			'summary'    => __( 'The stored bytes are checked against their recorded hash and written to the original place.', 'alastor' ),
			'changes'    => $changes,
			'reversible' => true,
			'undo'       => __( 'You can move it to quarantine again.', 'alastor' ),
			'warnings'   => $warnings,
			'state'      => $now . $item['state'],
		];
	}

	public static function restore( \WP_REST_Request $q ): array|\WP_Error {
		$item = Vault::get( (int) $q['id'] );
		$done = Vault::restore( (int) $q['id'], [ 'overwrite' => (bool) $q['overwrite'] ] );
		if ( is_wp_error( $done ) ) {
			return $done;
		}
		$finding = $item['finding_id'] ? Findings::get( $item['finding_id'] ) : null;
		if ( $finding && 'resolved' === $finding['status'] && in_array( $item['kind'], [ 'quarantine', 'before_clean' ], true ) ) {
			Findings::set_status( $finding['id'], 'reopened', __( 'The file was restored from quarantine.', 'alastor' ) );
		}
		$incident = $finding ? Incidents::of_finding( $finding['id'] ) : 0;
		if ( $incident ) {
			/* translators: %s: path. */
			Incidents::log( $incident, 'action', sprintf( __( 'Restored from quarantine: %s', 'alastor' ), $item['path'] ), '', [ 'action' => 'vault.restore', 'ok' => true ] );
		}
		return [ 'ok' => true, 'message' => __( 'The file is back in its place.', 'alastor' ) ];
	}

	public static function preview_delete( \WP_REST_Request $q ): array|\WP_Error {
		$items = self::stored_items( (array) $q['ids'] );
		if ( ! $items ) {
			return self::no_item();
		}
		if ( array_filter( $items, [ FileActions::class, 'keeps' ] ) ) {
			return FileActions::kept();
		}
		$held = array_filter( $items, static fn( $i ) => 'evidence' === $i['kind'] );
		return [
			/* translators: %d: number of files. */
			'summary'    => sprintf( _n( '%d stored file is deleted for good. Its path, hash and dates stay as a record.', '%d stored files are deleted for good. Their paths, hashes and dates stay as a record.', count( $items ), 'alastor' ), count( $items ) ),
			'changes'    => array_map( static fn( $i ) => [ 'path' => $i['path'], 'detail' => size_format( $i['size'] ) ], $items ),
			'reversible' => false,
			'warnings'   => $held ? [ __( 'Evidence copies are among them. Reports keep the hash, but the content cannot be shown again.', 'alastor' ) ] : [],
			'state'      => implode( ',', array_column( $items, 'id' ) ),
		];
	}

	public static function delete( \WP_REST_Request $q ): array|\WP_Error {
		$done  = 0;
		$items = self::stored_items( (array) $q['ids'] );
		if ( array_filter( $items, [ FileActions::class, 'keeps' ] ) ) {
			return FileActions::kept();
		}
		foreach ( $items as $item ) {
			$ok = Vault::delete( $item['id'] );
			if ( is_wp_error( $ok ) ) {
				/* translators: 1: number deleted, 2: error message. */
				return new \WP_Error( 'alastor_vault_delete', sprintf( __( '%1$d deleted, then it stopped: %2$s', 'alastor' ), $done, $ok->get_error_message() ), [ 'status' => 500 ] );
			}
			++$done;
		}
		/* translators: %d: number of files. */
		return [ 'ok' => true, 'message' => sprintf( _n( '%d file deleted.', '%d files deleted.', $done, 'alastor' ), $done ) ];
	}

	private static function stored_items( array $ids ): array {
		$list = array_filter( array_map( static fn( $id ) => Vault::get( (int) $id ), array_unique( $ids ) ) );
		return array_values( array_filter( $list, static fn( $i ) => 'deleted' !== $i['state'] ) );
	}

	public static function incident( \WP_REST_Request $q ): array|\WP_Error {
		$i = Incidents::get( (int) $q['id'] );
		if ( ! $i ) {
			return self::no_incident();
		}
		return $i + [
			'guide'    => Steps::for_incident( $i ),
			'timeline' => Timeline::of( $i ),
			'evidence' => array_map( static fn( $e ) => array_diff_key( $e, [ 'finding' => 1 ] ), Evidence::list( [ 'incident_id' => $i['id'] ] ) ),
			'watch'    => Watch::for_incident( $i['id'] ),
			'lockdown' => Lockdown::state() + [ 'default_hours' => Lockdown::default_hours() ],
			'draft'    => 'open' === $i['status'] ? Incidents::draft( $i ) : '',
			'outcomes' => array_map( static fn( $o ) => [ 'value' => $o, 'label' => Incidents::outcome_label( $o ) ], Incidents::OUTCOMES ),
		];
	}

	public static function note( \WP_REST_Request $q ): array|\WP_Error {
		$text = trim( sanitize_textarea_field( (string) $q['text'] ) );
		if ( '' === $text ) {
			return new \WP_Error( 'alastor_note', __( 'Write something first.', 'alastor' ), [ 'status' => 400 ] );
		}
		if ( ! Incidents::get( (int) $q['id'] ) ) {
			return self::no_incident();
		}
		Incidents::log( (int) $q['id'], 'note', __( 'Note', 'alastor' ), $text );
		return self::incident( $q );
	}

	/** Keeps the present state of every finding once more. */
	public static function collect( \WP_REST_Request $q ): array|\WP_Error {
		$incident = Incidents::get( (int) $q['id'] );
		if ( ! $incident ) {
			return self::no_incident();
		}
		foreach ( $incident['findings'] as $f ) {
			if ( ! empty( $f['archived'] ) ) {
				continue;
			}
			$kept = Evidence::capture( $f, $incident['id'], $f['open'] ? 'collected' : 'after' );
			if ( is_wp_error( $kept ) ) {
				return $kept;
			}
		}
		Incidents::log( $incident['id'], 'action', __( 'Evidence kept', 'alastor' ), '', [ 'action' => 'evidence' ] );
		return self::incident( $q );
	}

	public static function report( \WP_REST_Request $q ): array|\WP_Error|\WP_REST_Response {
		$data = Report::data( (int) $q['id'] );
		if ( is_wp_error( $data ) ) {
			return $data;
		}
		if ( 'view' === $q['format'] ) {
			return [ 'title' => $data['incident']['title'], 'html' => Report::html( $data ), 'generated_at' => $data['generated_at'] ];
		}
		Audit::log( 'incident.exported', 'incident:' . $data['incident']['id'], 'success', [ 'format' => $q['format'] ] );
		$name = 'alastor-incident-' . $data['incident']['id'] . '-' . gmdate( 'Ymd' );
		return match ( $q['format'] ) {
			'json'  => Rest::file( "$name.json", Report::json( $data ), 'application/json' ),
			'csv'   => Rest::file( "$name.csv", Report::csv( $data ), 'text/csv; charset=utf-8' ),
			default => Rest::file( "$name.html", Report::html( $data ), 'text/html; charset=utf-8' ),
		};
	}

	/** The incident as it is after a change, or the error. */
	private static function after( \WP_REST_Request $q, mixed $result ): array|\WP_Error {
		return is_wp_error( $result ) ? $result : self::incident( $q );
	}

	private static function no_item(): \WP_Error {
		return new \WP_Error( 'alastor_not_found', __( 'This file is no longer stored.', 'alastor' ), [ 'status' => 404 ] );
	}

	private static function no_incident(): \WP_Error {
		return new \WP_Error( 'alastor_not_found', __( 'This incident does not exist.', 'alastor' ), [ 'status' => 404 ] );
	}
}
