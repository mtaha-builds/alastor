<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Reports;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Notifier;
use Alastor\Core\Rest;
use Alastor\Core\Settings;
use Alastor\Notifications\Log;

defined( 'ABSPATH' ) || exit;

/**
 * Security summaries for a period: on screen, on paper, as CSV or JSON, and by email.
 */
final class Module extends \Alastor\Core\Module {

	public const LOGO = 'alastor_report_logo';
	private const KEEP = 100;

	public function id(): string {
		return 'reports';
	}

	public function label(): string {
		return __( 'Reports', 'alastor' );
	}

	public function defaults(): array {
		return [
			'brand_name' => '',
			'note'       => '',
			'schedule'   => 'off',
			'recipients' => [],
		];
	}

	public function sanitize( array $in, array $old ): array {
		$in               = Settings::coerce( $in, $this->defaults() );
		$in['brand_name'] = mb_substr( sanitize_text_field( $in['brand_name'] ), 0, 100 );
		$in['note']       = mb_substr( $in['note'], 0, 600 );
		$in['schedule']   = in_array( $in['schedule'], [ 'off', 'weekly', 'monthly' ], true ) ? $in['schedule'] : 'off';
		$in['recipients'] = array_slice( array_values( array_unique( array_filter( array_map( static fn( $m ) => trim( (string) $m ), $in['recipients'] ), 'strlen' ) ) ), 0, 20 );
		foreach ( $in['recipients'] as $mail ) {
			if ( ! is_email( $mail ) ) {
				/* translators: %s: text the user entered. */
				throw new \InvalidArgumentException( sprintf( __( '"%s" is not an email address.', 'alastor' ), $mail ) ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- A file for the command line, not a page.
			}
		}
		return $in;
	}

	public function schema( string $charset, string $prefix ): array {
		return [
			"CREATE TABLE {$prefix}alastor_reports (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  created_by bigint(20) unsigned NOT NULL DEFAULT 0,
  source varchar(10) NOT NULL DEFAULT 'manual',
  title varchar(190) NOT NULL DEFAULT '',
  period_from bigint(20) unsigned NOT NULL DEFAULT 0,
  period_to bigint(20) unsigned NOT NULL DEFAULT 0,
  data longtext NULL,
  PRIMARY KEY  (id),
  KEY created_at (created_at)
) $charset;",
		];
	}

	public function boot(): void {}

	public function cron(): array {
		$on = 'off' !== Settings::get( 'reports.schedule', 'off' );
		return [ 'alastor_reports_send' => [ 'interval' => $on ? 'daily' : 'off', 'at' => '07:00', 'callback' => [ $this, 'send_due' ] ] ];
	}

	public function uninstall(): void {
		delete_option( self::LOGO );
	}

	public function routes( Rest $r ): void {
		$r->get( '/reports', [ $this, 'list' ], [ 'page' => [ 'type' => 'integer', 'default' => 1, 'minimum' => 1 ], 'per_page' => [ 'type' => 'integer', 'default' => 25, 'minimum' => 1, 'maximum' => 100 ] ] );
		$r->post( '/reports', [ $this, 'create' ], [ 'days' => [ 'type' => 'integer', 'minimum' => 1, 'maximum' => 366 ], 'from' => 'string', 'to' => 'string', 'title' => [ 'type' => 'string', 'maxLength' => 190 ] ] );
		$r->get( '/reports/logo', static fn() => [ 'logo' => self::logo() ] );
		$r->post( '/reports/logo', [ $this, 'upload_logo' ] );
		$r->delete( '/reports/logo', static function () {
			delete_option( self::LOGO );
			return [ 'logo' => '' ];
		} );
		$r->get( '/reports/{id}', [ $this, 'one' ] );
		$r->delete( '/reports/{id}', [ $this, 'remove' ] );
		$r->get( '/reports/{id}/file/{format}', [ $this, 'file' ] );
		$r->post( '/reports/{id}/send', static function ( \WP_REST_Request $q ) {
			$row = self::load( (int) $q['id'] );
			return $row ? self::send( $row, self::recipients() ) : self::gone();
		} );
	}

	public function list( \WP_REST_Request $q ): array {
		global $wpdb;
		$t    = Db::table( 'reports' );
		$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT id,created_at,created_by,source,title,period_from,period_to FROM $t ORDER BY id DESC LIMIT %d OFFSET %d", $q['per_page'], ( $q['page'] - 1 ) * $q['per_page'] ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return [
			'items' => array_map( [ self::class, 'shape' ], $rows ),
			'total' => (int) $wpdb->get_var( "SELECT COUNT(*) FROM $t" ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		];
	}

	public function create( \WP_REST_Request $q ): array|\WP_Error {
		$zone = wp_timezone();
		$to   = time();
		if ( $q['from'] || $q['to'] ) {
			$a = \DateTimeImmutable::createFromFormat( '!Y-m-d', (string) $q['from'], $zone );
			$b = \DateTimeImmutable::createFromFormat( '!Y-m-d', (string) $q['to'], $zone );
			if ( ! $a || ! $b || $a > $b || $a->getTimestamp() > $to ) {
				return new \WP_Error( 'alastor_invalid', __( 'Choose a start date that is not after the end date and not in the future.', 'alastor' ), [ 'status' => 400 ] );
			}
			$from = $a->getTimestamp();
			$to   = min( $to, $b->modify( '+1 day' )->getTimestamp() - 1 );
			if ( $to - $from > 367 * DAY_IN_SECONDS ) {
				return new \WP_Error( 'alastor_invalid', __( 'A report covers at most one year.', 'alastor' ), [ 'status' => 400 ] );
			}
		} else {
			$from = $to - ( $q['days'] ?: 30 ) * DAY_IN_SECONDS;
		}
		$id = self::make( $from, $to, (string) $q['title'], 'manual' );
		return is_wp_error( $id ) ? $id : self::shape( self::load( $id ) );
	}

	public function one( \WP_REST_Request $q ): array|\WP_Error {
		$row = self::load( (int) $q['id'] );
		return $row ? self::shape( $row ) + [ 'data' => $row['data'], 'html' => View::html( $row, self::brand() ) ] : self::gone();
	}

	public function remove( \WP_REST_Request $q ): array|\WP_Error {
		global $wpdb;
		$row = self::load( (int) $q['id'] );
		if ( ! $row ) {
			return self::gone();
		}
		$wpdb->delete( Db::table( 'reports' ), [ 'id' => $row['id'] ] );
		Audit::log( 'report.deleted', $row['title'], 'success' );
		return [ 'ok' => true ];
	}

	public function file( \WP_REST_Request $q ): array|\WP_Error|\WP_REST_Response {
		$row = self::load( (int) $q['id'] );
		if ( ! $row ) {
			return self::gone();
		}
		$name = 'alastor-report-' . wp_date( 'Y-m-d', (int) $row['period_from'] ) . '-' . wp_date( 'Y-m-d', (int) $row['period_to'] );
		return match ( $q['format'] ) {
			'html'  => Rest::file( "$name.html", View::html( $row, self::brand() ), 'text/html; charset=utf-8' ),
			'csv'   => Rest::file( "$name.csv", Rest::csv( View::rows( $row['data'] ) ), 'text/csv; charset=utf-8' ),
			'json'  => Rest::file( "$name.json", (string) wp_json_encode( [ 'title' => $row['title'], 'created_at' => gmdate( 'c', (int) $row['created_at'] ) ] + $row['data'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ), 'application/json; charset=utf-8' ),
			default => new \WP_Error( 'alastor_not_found', __( 'Reports come as html, csv or json.', 'alastor' ), [ 'status' => 404 ] ),
		};
	}

	/** PNG, JPEG, GIF or WebP. SVG is refused because it can hold scripts. */
	public function upload_logo( \WP_REST_Request $q ): array|\WP_Error {
		$file = $q->get_file_params()['logo'] ?? null;
		if ( ! is_array( $file ) || UPLOAD_ERR_OK !== (int) ( $file['error'] ?? 1 ) || ! is_uploaded_file( (string) $file['tmp_name'] ) ) {
			return new \WP_Error( 'alastor_upload', __( 'The file did not arrive. Choose it again.', 'alastor' ), [ 'status' => 400 ] );
		}
		return self::store_logo( (string) file_get_contents( $file['tmp_name'], false, null, 0, 300 * KB_IN_BYTES + 1 ) );
	}

	public static function store_logo( string $bytes ): array|\WP_Error {
		if ( strlen( $bytes ) > 300 * KB_IN_BYTES ) {
			return new \WP_Error( 'alastor_upload', __( 'The logo must be smaller than 300 KB.', 'alastor' ), [ 'status' => 400 ] );
		}
		$info = @getimagesizefromstring( $bytes ); // phpcs:ignore -- false for anything that is not an image.
		$mime = $info['mime'] ?? '';
		if ( ! in_array( $mime, [ 'image/png', 'image/jpeg', 'image/gif', 'image/webp' ], true ) || $info[0] > 4000 || $info[1] > 4000 ) {
			return new \WP_Error( 'alastor_upload', __( 'Use a PNG, JPEG, GIF or WebP picture of at most 4000 by 4000 pixels.', 'alastor' ), [ 'status' => 400 ] );
		}
		update_option( self::LOGO, "data:$mime;base64," . base64_encode( $bytes ), false );
		return [ 'logo' => self::logo() ];
	}

	/** Creates and stores a report. @return int|\WP_Error */
	public static function make( int $from, int $to, string $title, string $source ): int|\WP_Error {
		global $wpdb;
		$title = trim( sanitize_text_field( $title ) );
		if ( '' === $title ) {
			/* translators: 1: first day, 2: last day. */
			$title = sprintf( __( 'Security summary, %1$s to %2$s', 'alastor' ), wp_date( get_option( 'date_format' ), $from ), wp_date( get_option( 'date_format' ), $to ) );
		}
		$ok = $wpdb->insert( Db::table( 'reports' ), [
			'created_at'  => time(),
			'created_by'  => get_current_user_id(),
			'source'      => $source,
			'title'       => Db::text( $title, 190 ),
			'period_from' => $from,
			'period_to'   => $to,
			'data'        => Db::encode( Builder::build( $from, $to ) ),
		] );
		if ( ! $ok ) {
			return new \WP_Error( 'alastor_db', __( 'The report could not be stored in the database.', 'alastor' ), [ 'status' => 500 ] );
		}
		$id  = (int) $wpdb->insert_id;
		$old = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM ' . Db::table( 'reports' ) . ' ORDER BY id DESC LIMIT 1 OFFSET %d', self::KEEP ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( $old ) {
			$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'reports' ) . ' WHERE id <= %d', $old ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		}
		Audit::log( 'report.created', $title, 'success', [ 'report_id' => $id ] );
		return $id;
	}

	/** Daily cron: weekly on Monday, monthly on the first. Covers the full days before. */
	public function send_due(): void {
		$mode  = Settings::get( 'reports.schedule', 'off' );
		$today = new \DateTimeImmutable( 'today', wp_timezone() );
		if ( 'off' === $mode || ( 'weekly' === $mode && '1' !== $today->format( 'N' ) ) || ( 'monthly' === $mode && '1' !== $today->format( 'j' ) ) || get_option( 'alastor_report_last' ) === $today->format( 'Y-m-d' ) ) {
			return;
		}
		update_option( 'alastor_report_last', $today->format( 'Y-m-d' ), false );
		$id = self::make( $today->modify( 'weekly' === $mode ? '-7 days' : '-1 month' )->getTimestamp(), $today->getTimestamp() - 1, '', 'schedule' );
		if ( ! is_wp_error( $id ) ) {
			self::send( self::load( $id ), self::recipients() );
		}
	}

	/** Mails a summary with the full report attached. */
	public static function send( array $row, array $to ): array|\WP_Error {
		$brand = self::brand();
		$file  = trailingslashit( get_temp_dir() ) . 'alastor-report-' . wp_generate_password( 12, false ) . '.html';
		if ( false === file_put_contents( $file, View::html( $row, $brand ) ) ) {
			return new \WP_Error( 'alastor_file', __( 'The report could not be written to the temporary folder of the server.', 'alastor' ), [ 'status' => 500 ] );
		}
		$why   = '';
		$catch = static function ( \WP_Error $e ) use ( &$why ): void {
			$why = $e->get_error_message();
		};
		$rename = static function ( $mailer ) use ( $file ): void {
			$mailer->clearAttachments();
			$mailer->addAttachment( $file, 'security-report.html' );
		};
		add_action( 'wp_mail_failed', $catch );
		add_action( 'phpmailer_init', $rename );
		$ok = wp_mail( $to, $row['title'] . ' - ' . View::site_name(), View::mail( $row, $brand ), [ 'Content-Type: text/html; charset=UTF-8' ], [ $file ] );
		remove_action( 'wp_mail_failed', $catch );
		remove_action( 'phpmailer_init', $rename );
		unlink( $file );
		if ( class_exists( Log::class ) ) {
			Log::insert_plain( 'email', 'report', $row['title'], 1, $ok ? 'accepted' : 'failed', $why );
		}
		Audit::log( $ok ? 'report.sent' : 'report.failed', $row['title'], $ok ? 'success' : 'failed', [ 'recipients' => count( $to ) ], $ok ? 'info' : 'warning' );
		return $ok
			? [ 'ok' => true, 'message' => sprintf( /* translators: %s: email addresses. */ __( 'The report was handed to the mail server for %s. That does not prove it arrived.', 'alastor' ), implode( ', ', $to ) ) ]
			: new \WP_Error( 'alastor_mail', $why ?: __( 'WordPress could not send the email. Check the mail setup of this server.', 'alastor' ), [ 'status' => 502 ] );
	}

	public static function recipients(): array {
		return Settings::get( 'reports.recipients', [] ) ?: Notifier::recipients();
	}

	public static function logo(): string {
		$logo = (string) get_option( self::LOGO, '' );
		return preg_match( '~^data:image/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/=]+$~', $logo ) ? $logo : '';
	}

	public static function brand(): array {
		return [ 'name' => (string) Settings::get( 'reports.brand_name', '' ), 'note' => (string) Settings::get( 'reports.note', '' ), 'logo' => self::logo() ];
	}

	public static function load( int $id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'reports' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( ! $row ) {
			return null;
		}
		$row['data'] = Db::decode( $row['data'] ) ?? [];
		return $row;
	}

	private static function shape( array $row ): array {
		return [
			'id'          => (int) $row['id'],
			'created_at'  => (int) $row['created_at'],
			'created_by'  => $row['created_by'] ? Findings::user_name( (int) $row['created_by'] ) : '',
			'source'      => $row['source'],
			'title'       => $row['title'],
			'period_from' => (int) $row['period_from'],
			'period_to'   => (int) $row['period_to'],
		];
	}

	private static function gone(): \WP_Error {
		return new \WP_Error( 'alastor_not_found', __( 'This report no longer exists.', 'alastor' ), [ 'status' => 404 ] );
	}

	public function privacy(): array {
		return [ [
			'data'        => __( 'Reports: numbers, findings and important events of a period, without user names or visitor addresses in the event list', 'alastor' ),
			'purpose'     => __( 'Lets you look back and share a summary', 'alastor' ),
			'stored'      => __( 'Database of this site', 'alastor' ),
			/* translators: %d: number of reports. */
			'retention'   => sprintf( __( 'The newest %d reports, or until you delete them', 'alastor' ), self::KEEP ),
			'leaves_site' => 'off' !== Settings::get( 'reports.schedule', 'off' ),
		] ];
	}

	public function commands(): array {
		return [
			/** Usage: wp alastor report --days=30 --format=html > report.html */
			'report' => static function ( array $args, array $assoc ): void {
				$id = self::make( time() - max( 1, min( 366, (int) ( $assoc['days'] ?? 30 ) ) ) * DAY_IN_SECONDS, time(), '', 'cli' );
				if ( is_wp_error( $id ) ) {
					\Alastor\Core\Cli::error( $id->get_error_message() );
				}
				$row = self::load( $id );
				echo match ( $assoc['format'] ?? 'json' ) { // phpcs:ignore -- a file for the shell.
					'html'  => View::html( $row, self::brand() ), // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- A file for the command line, not a page.
					'csv'   => Rest::csv( View::rows( $row['data'] ) ), // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- A file for the command line, not a page.
					default => (string) wp_json_encode( $row['data'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ), // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- A file for the command line, not a page.
				};
			},
		];
	}
}
