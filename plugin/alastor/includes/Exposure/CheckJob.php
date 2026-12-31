<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Exposure;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Budget;
use Alastor\Core\Findings;
use Alastor\Core\Job;
use Alastor\Core\JobHandler;
use Alastor\Core\StepResult;
use Alastor\Hardening\Checks;
use Alastor\Hardening\Htaccess;

defined( 'ABSPATH' ) || exit;

/**
 * Looks at this site from outside: files, certificate, headers, mail records
 * and different answers for search engines.
 */
final class CheckJob implements JobHandler {

	public const TYPE   = 'exposure.check';
	public const RESULT = 'alastor_exposure';
	private const PARTS = [ 'certificate', 'headers', 'mail' ];

	public function type(): string {
		return self::TYPE;
	}

	public function label(): string {
		return __( 'Outside view', 'alastor' );
	}

	public function start( Job $job ): array {
		$none = Paths::nothing();
		if ( ! $none['status'] ) {
			/* translators: %s: error text. */
			throw new \RuntimeException( sprintf( __( 'This server cannot open its own site, so nothing could be checked. %s', 'alastor' ), $none['error'] ) );
		}
		return [ 'at' => 0, 'open' => [], 'unknown' => 0, 'tested' => 0, 'list' => Paths::candidates(), 'out' => [], 'urls' => self::pages() ];
	}

	public function step( Job $job, array $cp, Budget $budget ): StepResult {
		$files = count( $cp['list'] );
		$parts = array_merge( self::PARTS, array_fill( 0, count( $cp['urls'] ), 'cloak' ) );
		$total = $files + count( $parts );
		while ( $cp['at'] < $files && $budget->ok() ) {
			foreach ( Paths::test_many( array_slice( $cp['list'], $cp['at'], 6 ) ) as $r ) {
				++$cp['tested'];
				++$cp['at'];
				if ( 'open' === $r['state'] ) {
					$cp['open'][] = $r;
				} elseif ( 'unknown' === $r['state'] ) {
					++$cp['unknown'];
				}
			}
		}
		if ( $cp['at'] < $files ) {
			return StepResult::next( $cp, $cp['at'], $total, __( 'Trying files that should be closed', 'alastor' ) );
		}
		$part = $parts[ $cp['at'] - $files ] ?? '';
		if ( $part && $budget->ok() ) {
			if ( 'cloak' === $part ) {
				$cp['out']['cloak'][] = Outside::cloak( $cp['urls'][ $cp['at'] - $files - count( self::PARTS ) ] );
			} else {
				$cp['out'][ $part ] = match ( $part ) {
					'certificate' => Outside::certificate(),
					'headers'     => Outside::headers(),
					'mail'        => Outside::mail(),
				};
			}
			++$cp['at'];
		}
		return $cp['at'] < $total
			? StepResult::next( $cp, $cp['at'], $total, __( 'Reading certificate, headers, mail records and pages', 'alastor' ) )
			: ( $cp['unknown'] ? StepResult::done( $cp )->warn( sprintf( /* translators: %d: number */ _n( '%d address did not answer.', '%d addresses did not answer.', $cp['unknown'], 'alastor' ), $cp['unknown'] ) ) : StepResult::done( $cp ) );
	}

	public function finish( Job $job, array $cp ): array {
		$result = $cp['out'] + [ 'at' => time(), 'files' => $cp['open'], 'tested' => $cp['tested'], 'unknown' => $cp['unknown'] ];
		update_option( self::RESULT, $result, false );
		self::findings( $result, $job->id );
		return [ 'tested' => $cp['tested'], 'open' => count( $cp['open'] ), 'unknown' => $cp['unknown'] ];
	}

	/** @return string[] Home page and the two newest entries. */
	private static function pages(): array {
		$urls = [ home_url( '/' ) ];
		foreach ( get_posts( [ 'post_type' => [ 'page', 'post' ], 'numberposts' => 2, 'post_status' => 'publish', 'has_password' => false ] ) as $p ) {
			$urls[] = (string) get_permalink( $p );
		}
		return array_values( array_unique( $urls ) );
	}

	public static function findings( array $r, int $scan ): void {
		$ids  = [];
		$log  = Checks::log_url();
		$base = [ 'module' => 'exposure', 'scan_id' => $scan, 'rule_version' => '1' ];
		foreach ( $r['files'] as $f ) {
			// The WordPress log has its own check under Hardening.
			if ( 'info' === $f['severity'] || $f['url'] === $log ) {
				continue;
			}
			$file  = $f['on_disk'] && ! str_ends_with( $f['path'], '/' );
			$ids[] = Findings::upsert( $base + [
				'type' => 'open_' . $f['kind'], 'rule_id' => 'AL-EXP-' . strtoupper( $f['kind'] ),
				/* translators: %s: path. */
				'title' => sprintf( __( 'Anyone can open %s', 'alastor' ), $f['path'] ), 'severity' => $f['severity'], 'confidence' => 'same' === $f['why'] ? 'confirmed' : 'high', 'method' => 'configuration',
				'object_type' => $file ? 'file' : 'url', 'object' => $file ? $f['path'] : $f['url'],
				'reason' => 'same' === $f['why'] ? __( 'The answer of the server is the content of this file.', 'alastor' ) : ( 'listing' === $f['why'] ? __( 'The server shows a list of the files in this folder.', 'alastor' ) : __( 'The answer has the form of such a file.', 'alastor' ) ),
				'evidence' => array_filter( [ 'address' => $f['url'], 'status' => $f['status'], 'bytes' => $f['size'], 'kind' => $f['kind'] ] ),
				'recommendation' => self::advice( $f['kind'] ),
				'limitation' => __( 'ALASTOR does not know whether somebody already opened it. Look for the address in the access log of your server.', 'alastor' ),
				'actions' => self::closable( $f['path'] ) ? [ 'exposure.close' ] : [],
			] );
		}
		$c = $r['certificate'] ?? [];
		if ( in_array( $c['state'] ?? '', [ 'attention', 'problem' ], true ) && $c['until'] ) {
			$ids[] = Findings::upsert( $base + [ 'type' => 'certificate', 'rule_id' => 'AL-EXP-CERT', 'title' => __( 'The certificate needs attention', 'alastor' ), 'severity' => 'problem' === $c['state'] ? 'high' : 'medium', 'confidence' => 'confirmed', 'method' => 'configuration', 'object_type' => 'url', 'object' => home_url( '/' ), 'reason' => $c['text'], 'evidence' => [ 'valid_until' => gmdate( 'Y-m-d H:i', $c['until'] ) . ' UTC', 'issuer' => $c['issuer'] ], 'recommendation' => __( 'Renew it in the panel of your host, or ask why the automatic renewal did not run.', 'alastor' ) ] );
		}
		foreach ( $r['cloak'] ?? [] as $page ) {
			$bad = array_filter( $page['notes'], static fn( $n ) => 'problem' === $n['level'] );
			if ( $bad ) {
				$ids[] = Findings::upsert( $base + [ 'type' => 'cloaking', 'rule_id' => 'AL-EXP-CLOAK', 'title' => __( 'Search engines get a different page than visitors', 'alastor' ), 'severity' => 'high', 'confidence' => 'medium', 'method' => 'behaviour', 'object_type' => 'url', 'object' => $page['url'], 'reason' => implode( ' ', array_column( $bad, 'text' ) ), 'evidence' => [ 'differences' => array_column( $page['notes'], 'text' ) ], 'recommendation' => __( 'Hacked sites often show spam to search engines only. Run a malware scan, and look at the page with the URL inspection of Google Search Console.', 'alastor' ), 'limitation' => __( 'Rotating content, tests of page versions and some cache plugins can cause differences too.', 'alastor' ) ] );
			}
		}
		if ( ! $r['unknown'] ) {
			$open = Findings::query( [ 'module' => 'exposure', 'status' => 'open', 'per_page' => 200 ] );
			foreach ( $open['items'] as $f ) {
				if ( ! in_array( (int) $f['id'], $ids, true ) ) {
					Findings::set_status( (int) $f['id'], 'resolved', __( 'The last check no longer saw it.', 'alastor' ) );
				}
			}
		}
	}

	public static function advice( string $kind ): string {
		return [
			'config'  => __( 'Move the file out of the web folder or delete it. Then change every password and key in it, because others may have read it.', 'alastor' ),
			'backup'  => __( 'Download the file if you need it, then remove it from the web folder. If it holds a database, change the passwords of all users.', 'alastor' ),
			'log'     => __( 'Close it with the fix, or delete the log and switch off logging when you no longer need it.', 'alastor' ),
			'code'    => __( 'Close the folder with the fix, or remove it from the server. It can hold the whole code history with passwords.', 'alastor' ),
			'phpinfo' => __( 'Delete the file. It shows paths, versions and server settings.', 'alastor' ),
			'tool'    => __( 'Remove the tool from the server when you are done with it, or protect it with a password.', 'alastor' ),
			'listing' => __( 'Switch folder lists off under Hardening.', 'alastor' ),
		][ $kind ] ?? __( 'Close it with the fix under Hardening.', 'alastor' );
	}

	/** True when the rule "files" of the hardening part covers this path. */
	public static function closable( string $path ): bool {
		if ( ! Htaccess::supported() ) {
			return false;
		}
		preg_match( '/<FilesMatch "(.+?)">/', Htaccess::rules()['files']['text'], $m );
		return (bool) preg_match( '~' . str_replace( '~', '\~', $m[1] ?? '$^' ) . '~', basename( $path ) ) || (bool) preg_match( '~(^|/)\.(git|svn|hg)/~', $path );
	}
}
