<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

defined( 'ABSPATH' ) || exit;

/**
 * The state of ALASTOR on the Site Health page of WordPress. Everything comes from stored results: opening the
 * page starts no check. It speaks of what was found, never of a secure site.
 */
final class SiteHealth {

	/** A task may wait this long for a visitor who starts it. */
	private const LATE = HOUR_IN_SECONDS;

	public static function hooks(): void {
		add_filter( 'site_status_tests', [ self::class, 'tests' ] );
		add_filter( 'debug_information', [ self::class, 'info' ] );
	}

	/** @param mixed $tests */
	public static function tests( $tests ) {
		$own = [
			'findings'   => [ __( 'ALASTOR findings', 'alastor' ), [ self::class, 'findings' ] ],
			'protection' => [ __( 'ALASTOR protection', 'alastor' ), [ self::class, 'protection' ] ],
		];
		if ( Plugin::module( 'scanner' ) ) {
			$own['scan'] = [ __( 'ALASTOR malware scan', 'alastor' ), [ self::class, 'scan' ] ];
		}
		if ( ! Plugin::disabled() ) { // Then there are no tasks, and "protection" says why.
			$own['tasks'] = [ __( 'ALASTOR background tasks', 'alastor' ), [ self::class, 'tasks' ] ];
		}
		$tests = (array) $tests;
		foreach ( $own as $id => [ $label, $do ] ) {
			$tests['direct'][ "alastor_$id" ] = [
				'label' => $label,
				'test'  => static fn() => Plugin::guard( "site health $id", $do, null ) ?? self::result( $id, 'recommended', __( 'ALASTOR could not read its results', 'alastor' ), [ __( 'See Diagnostics in ALASTOR.', 'alastor' ) ], '#/diagnostics' ),
			];
		}
		return $tests;
	}

	public static function findings(): ?array {
		global $wpdb;
		$n = Findings::counts( 'severity', [ 'status' => 'open' ] );
		if ( '' !== $wpdb->last_error ) {
			return null; // No answer is not "no finding".
		}
		$critical = $n['critical'] ?? 0;
		$high     = $n['high'] ?? 0;
		$text     = [ __( 'A finding is something to check. It does not prove that the site was hacked.', 'alastor' ) ];
		if ( $critical ) {
			/* translators: %d: number. */
			return self::result( 'findings', 'critical', sprintf( _n( '%d critical finding is open', '%d critical findings are open', $critical, 'alastor' ), $critical ), $text, '#/findings', self::names( 'critical' ) );
		}
		if ( $high ) {
			/* translators: %d: number. */
			return self::result( 'findings', 'recommended', sprintf( _n( '%d finding of high severity is open', '%d findings of high severity are open', $high, 'alastor' ), $high ), $text, '#/findings', self::names( 'high' ) );
		}
		$rest = array_sum( $n );
		return self::result( 'findings', 'good', __( 'No open finding of critical or high severity', 'alastor' ), [
			__( 'This covers only the checks that ran. No scanner finds everything.', 'alastor' ),
			Jobs::last_completed( 'scanner.scan' ) ? '' : __( 'No malware scan has finished yet.', 'alastor' ),
			/* translators: %d: number. */
			$rest ? sprintf( _n( '%d less serious finding is open.', '%d less serious findings are open.', $rest, 'alastor' ), $rest ) : '',
		], '#/findings' );
	}

	public static function scan(): array {
		$last = Jobs::last_completed( 'scanner.scan' );
		if ( ! $last ) {
			return self::result( 'scan', 'recommended', __( 'No malware scan has finished yet', 'alastor' ), [ __( 'Until then ALASTOR cannot say anything about the files of this site.', 'alastor' ) ], '#/scanner' );
		}
		$plan = (string) Settings::get( 'scanner.schedule', 'daily' );
		$days = [ 'twicedaily' => 3, 'daily' => 3, 'weekly' => 10 ][ $plan ] ?? 30;
		$old  = $last->finished_at < time() - $days * DAY_IN_SECONDS;
		$text = [
			/* translators: 1: date and time, 2: for example "3 days". */
			sprintf( __( 'It finished on %1$s, %2$s ago.', 'alastor' ), wp_date( get_option( 'date_format' ) . ' H:i', $last->finished_at ), human_time_diff( $last->finished_at ) ),
			'completed_with_warnings' === $last->state ? __( 'It had warnings, so parts may not have been read.', 'alastor' ) : '',
			$old ? __( 'Newer changes were not looked at.', 'alastor' ) : '',
			'off' === $plan ? __( 'Scheduled scans are off.', 'alastor' ) : '',
		];
		return $old
			? self::result( 'scan', 'recommended', __( 'The last malware scan is out of date', 'alastor' ), $text, '#/scanner' )
			: self::result( 'scan', 'good', __( 'A malware scan finished recently', 'alastor' ), $text, '#/scanner' );
	}

	public static function protection(): array {
		if ( Plugin::disabled() ) {
			return self::result( 'protection', 'critical', __( 'ALASTOR is switched off by ALASTOR_DISABLE', 'alastor' ), [ __( 'Nothing is protected, checked or scanned. Remove the line with ALASTOR_DISABLE, most often in wp-config.php, when you no longer need it.', 'alastor' ) ] );
		}
		if ( Plugin::firewall_disabled() ) {
			return self::result( 'protection', 'recommended', __( 'The firewall is switched off by ALASTOR_FIREWALL_DISABLE', 'alastor' ), [ __( 'The other parts of ALASTOR still work. Remove the line, most often in wp-config.php, when you no longer need it.', 'alastor' ) ], '#/firewall' );
		}
		$down = array_column( Plugin::errors(), 'module' );
		if ( $down ) {
			/* translators: %s: names of parts. */
			return self::result( 'protection', 'recommended', __( 'A part of ALASTOR did not start', 'alastor' ), [ sprintf( __( 'Not running: %s. The site and the other parts still work.', 'alastor' ), implode( ', ', $down ) ) ], '#/diagnostics' );
		}
		return self::result( 'protection', 'good', __( 'ALASTOR is not switched off by a constant', 'alastor' ), [ __( 'Every part started. Some only record at first, or are off until you switch them on.', 'alastor' ) ] );
	}

	public static function tasks(): array {
		$late = 0;
		foreach ( array_keys( Cron::events() ) as $hook ) {
			$next  = wp_next_scheduled( $hook );
			$late += $next && $next < time() - self::LATE ? 1 : 0;
		}
		return $late
			/* translators: %d: number. */
			? self::result( 'tasks', 'recommended', sprintf( _n( '%d background task of ALASTOR is late', '%d background tasks of ALASTOR are late', $late, 'alastor' ), $late ), [ __( 'Scans, backups and messages wait for them. WordPress starts tasks when somebody visits the site. On a quiet site, let your host call wp-cron.php regularly.', 'alastor' ) ], '#/diagnostics' )
			: self::result( 'tasks', 'good', __( 'No background task of ALASTOR is late', 'alastor' ), [ __( 'Scans, backups and messages run as scheduled tasks of WordPress.', 'alastor' ) ] );
	}

	/** Titles of findings can name files, accounts and holes. Only people who manage ALASTOR see them. */
	private static function names( string $severity ): array {
		return current_user_can( Plugin::CAP ) ? array_column( Findings::query( [ 'status' => 'open', 'severity' => $severity, 'per_page' => 5 ] )['items'], 'title' ) : [];
	}

	/**
	 * @param string[] $text  Sentences.
	 * @param string[] $names List below them.
	 */
	private static function result( string $id, string $status, string $label, array $text, string $link = '', array $names = [] ): array {
		return [
			'label'       => $label, // WordPress escapes it.
			'status'      => $status,
			'badge'       => [ 'label' => __( 'Security', 'alastor' ), 'color' => 'blue' ],
			'description' => '<p>' . esc_html( implode( ' ', array_filter( $text ) ) ) . '</p>' . ( $names ? '<ul><li>' . implode( '</li><li>', array_map( 'esc_html', $names ) ) . '</li></ul>' : '' ),
			'actions'     => '' !== $link && current_user_can( Plugin::CAP ) ? '<p><a href="' . esc_url( admin_url( 'admin.php?page=alastor' ) . $link ) . '">' . esc_html__( 'Open in ALASTOR', 'alastor' ) . '</a></p>' : '',
			'test'        => "alastor_$id",
		];
	}

	/**
	 * Facts for support. People paste this text into public forums, so what tells about weak points is private:
	 * WordPress shows it but leaves it out of the copy.
	 *
	 * @param mixed $info
	 */
	public static function info( $info ) {
		$own = Plugin::guard( 'site health info', [ self::class, 'fields' ], [] );
		return $own ? (array) $info + [ 'alastor' => [ 'label' => 'ALASTOR', 'fields' => $own ] ] : $info;
	}

	/** @internal */
	public static function fields(): array {
		$yes  = static fn( bool $on ): array => [ 'value' => $on ? __( 'Yes', 'alastor' ) : __( 'No', 'alastor' ), 'debug' => $on ];
		$when = static function ( string $type ): array {
			$at = (int) ( Jobs::last_completed( $type )?->finished_at ?? 0 );
			return [ 'value' => $at ? wp_date( get_option( 'date_format' ) . ' H:i', $at ) : __( 'Never', 'alastor' ), 'debug' => $at ? gmdate( 'c', $at ) : 'never' ];
		};
		$rules = [];
		foreach ( Plugin::folders() as $folder ) {
			foreach ( Rules::versions( strtolower( $folder ) ) as $f ) {
				$rules[ strtolower( $folder ) . '/' . $f['file'] ] = $f['version'];
			}
		}
		$out = [
			'version'  => [ 'label' => __( 'Version', 'alastor' ), 'value' => ALASTOR_VERSION ],
			'modules'  => [ 'label' => __( 'Parts that run', 'alastor' ), 'value' => Plugin::disabled() ? 0 : count( Plugin::modules() ), 'debug' => Plugin::disabled() ? 'none' : implode( ', ', array_keys( Plugin::modules() ) ), 'private' => Plugin::disabled() ],
			'failed'   => [ 'label' => __( 'Parts that did not start', 'alastor' ), 'value' => implode( ', ', array_column( Plugin::errors(), 'module' ) ) ?: __( 'None', 'alastor' ), 'debug' => implode( ', ', array_column( Plugin::errors(), 'module' ) ) ?: 'none', 'private' => true ],
			'rules'    => [ 'label' => __( 'Versions of the rules', 'alastor' ), 'value' => $rules ],
			'disabled' => [ 'label' => 'ALASTOR_DISABLE', 'private' => true ] + $yes( Plugin::disabled() ),
			'firewall' => [ 'label' => 'ALASTOR_FIREWALL_DISABLE', 'private' => true ] + $yes( defined( 'ALASTOR_FIREWALL_DISABLE' ) && ALASTOR_FIREWALL_DISABLE ),
			'scan'     => [ 'label' => __( 'Last malware scan', 'alastor' ), 'private' => true ] + $when( 'scanner.scan' ),
			'holes'    => [ 'label' => __( 'Last check for known holes', 'alastor' ), 'private' => true ] + $when( 'vulnerability.check' ),
		];
		if ( current_user_can( Plugin::CAP ) ) {
			$out['findings'] = [ 'label' => __( 'Open findings', 'alastor' ), 'value' => array_sum( Findings::counts( 'severity', [ 'status' => 'open' ] ) ), 'private' => true ];
			$out['updates']  = [ 'label' => __( 'Updates against known holes', 'alastor' ), 'value' => (string) Settings::get( 'vulnerability.auto_update', 'off' ), 'private' => true ];
		}
		return $out;
	}
}
