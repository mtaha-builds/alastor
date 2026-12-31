<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Fleet;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Budget;
use Alastor\Core\Job;
use Alastor\Core\Paths;
use Alastor\Core\StepResult;
use Alastor\Vulnerability\Inventory;

defined( 'ABSPATH' ) || exit;

/**
 * On the site: reads the code files and sends their checksums to the hub, part by part.
 */
final class RecordJob implements \Alastor\Core\JobHandler {

	public const TYPE = 'fleet.record';

	/** Files that a server or a browser can run, or that change how the server works. */
	public const KINDS = '/\.(php\d?|phtml|phar|pht|phps|inc|module|js|mjs|cjs|html?|shtml|cgi|pl|py|sh|so|asp|aspx|jsp)$|(^|\/)(\.htaccess|\.user\.ini|php\.ini|web\.config)$/i';
	private const LARGE = 50 * MB_IN_BYTES;

	/** Test seam: folders to read instead of the whole site. */
	public static ?array $only = null;

	public function type(): string {
		return self::TYPE;
	}

	public function label(): string {
		return __( 'File record for the hub', 'alastor' );
	}

	private static function allowed(): bool {
		return in_array( 'files', Client::fresh()['rights'] ?? [], true );
	}

	public function start( Job $job ): array {
		if ( ! self::allowed() ) {
			throw new \RuntimeException( __( 'This site is not connected to a hub, or does not send file records.', 'alastor' ) );
		}
		return [ 'record' => time(), 'part' => 1, 'dirs' => self::$only ?? array_map( static fn( $r ) => rtrim( $r, '/' ), Paths::roots() ), 'i' => 0, 'walk' => [], 'files' => 0, 'skipped' => [], 'parts' => self::parts() ];
	}

	/** WordPress and the plugins from WordPress.org, by folder, with the version that is installed now. */
	private static function parts(): array {
		if ( ! class_exists( Inventory::class ) ) {
			return [];
		}
		$out = [];
		foreach ( Inventory::components() as $c ) {
			$dir = Status::folder( $c );
			if ( '' !== $c['version'] && '' !== $c['slug'] && $c['listed'] && 'theme' !== $c['kind'] && count( $out ) < 401 ) {
				$out[ $dir ] = [ $c['kind'], $c['slug'], $c['version'], $dir, 'core' === $c['kind'] ? Status::locale() : '' ];
			}
		}
		return $out;
	}

	/** One part per step. If the step is repeated, the hub gets the same part again and changes nothing. */
	public function step( Job $job, array $c, Budget $budget ): StepResult {
		if ( ! self::allowed() ) {
			throw new \RuntimeException( __( 'The connection has ended, or file records are no longer allowed.', 'alastor' ) );
		}
		$files = [];
		$end   = false;
		while ( count( $files ) < Record::PART && ! $end && $budget->ok() ) {
			$got = Paths::walk( $c['dirs'][ $c['i'] ] ?? '', $c['walk'], $budget, [ 'max' => Record::PART - count( $files ) ] );
			foreach ( $got['files'] as $path ) {
				$rel = Paths::rel( $path );
				if ( ! preg_match( self::KINDS, $rel ) ) {
					continue;
				}
				$size = @filesize( $path ); // phpcs:ignore -- the file may be gone by now.
				$sha  = false !== $size && $size <= self::LARGE ? @hash_file( 'sha256', $path ) : false; // phpcs:ignore
				$md5  = false !== $sha ? @hash_file( 'md5', $path ) : false; // phpcs:ignore
				if ( false === $md5 ) {
					$c['skipped'][] = $rel;
					continue;
				}
				$files[ $rel ] = [ $size, $sha, $md5 ];
			}
			foreach ( $got['skipped'] as $s ) {
				if ( 'gone' !== $s['reason'] ) {
					$c['skipped'][] = Paths::rel( $s['path'] );
				}
			}
			$c['walk'] = $got['state'];
			if ( $got['done'] ) {
				++$c['i'];
				$c['walk'] = [];
				$end       = $c['i'] >= count( $c['dirs'] );
			}
		}
		$c['skipped'] = array_slice( $c['skipped'], 0, 1000 );
		$answer       = Client::ask( 'files', [ 'record' => $c['record'], 'part' => $c['part'], 'files' => $files ?: new \stdClass(), 'last' => $end ] + ( $end ? [
			'skipped' => $c['skipped'],
			// What was updated in the middle of the record fits no official list. The next record has it again.
			'parts'   => array_values( array_uintersect_assoc( self::parts(), $c['parts'], static fn( $a, $b ) => strcmp( (string) wp_json_encode( $a ), (string) wp_json_encode( $b ) ) ) ),
		] : [] ) );
		if ( is_wp_error( $answer ) ) {
			throw new \RuntimeException( $answer->get_error_message() );
		}
		if ( true !== ( $answer['ok'] ?? false ) ) {
			throw new \RuntimeException( match ( $answer['why'] ?? '' ) {
				'many'  => __( 'The hub keeps at most 200,000 files per site.', 'alastor' ),
				'right' => __( 'The hub has not heard yet that file records are allowed. Send a report first.', 'alastor' ),
				'often' => __( 'The hub takes at most 20 new records per hour from a site. Try again later.', 'alastor' ),
				'store' => __( 'The database of the hub did not store the record.', 'alastor' ),
				default => __( 'The hub did not take this part of the record. Start a new one.', 'alastor' ),
			} );
		}
		$c['files'] += count( $files );
		++$c['part'];
		/* translators: %s: number of files. */
		return $end ? StepResult::done( $c ) : StepResult::next( $c, $c['files'], null, sprintf( __( '%s files sent', 'alastor' ), number_format_i18n( $c['files'] ) ) );
	}

	public function finish( Job $job, array $c ): array {
		return [ 'files' => $c['files'], 'skipped' => count( $c['skipped'] ) ];
	}
}
