<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\ExpertHelp;

use Alastor\Core\Audit;
use Alastor\Core\Findings;
use Alastor\Core\Rest;

defined( 'ABSPATH' ) || exit;

/**
 * Help for the owner of a hacked site: a guided path in plain words, and a
 * case file for a specialist the owner chooses. ALASTOR has no staff and does
 * not pass anything on.
 */
final class Module extends \Alastor\Core\Module {

	public function id(): string {
		return 'expert';
	}

	public function label(): string {
		return __( 'Hacked site help', 'alastor' );
	}

	public function boot(): void {}

	public function routes( Rest $r ): void {
		$r->get( '/expert/guide', static fn() => Guide::view() );
		$r->post( '/expert/start', [ $this, 'start' ], [ 'noticed' => [ 'type' => 'string', 'maxLength' => 25, 'default' => '' ] ] );
		$r->post( '/expert/steps/{step}', static fn( $q ) => Guide::mark( (string) $q['step'], (bool) $q['done'] ), [ 'done' => [ 'type' => 'boolean', 'required' => true ] ] );
		$r->post( '/expert/notes', static fn( $q ) => Guide::notes( (string) $q['text'] ), [ 'text' => [ 'type' => 'string', 'maxLength' => 8000, 'required' => true ] ] );
		$r->confirmed( '/expert/end', static fn() => Guide::end_preview(), static fn() => Guide::end() );
		$r->get( '/expert/case', static fn() => [ 'parts' => CaseFile::parts(), 'files' => CaseFile::files(), 'max_files' => CaseFile::FILES, 'has_notes' => '' !== ( Guide::saved()['notes'] ?? '' ) ] );
		$r->post( '/expert/case', [ $this, 'case' ], [
			'parts'   => [ 'type' => 'array', 'items' => [ 'type' => 'string', 'maxLength' => 40 ], 'maxItems' => 40, 'required' => true ],
			'files'   => [ 'type' => 'array', 'items' => [ 'type' => 'integer', 'minimum' => 1 ], 'maxItems' => CaseFile::FILES, 'default' => [] ],
			'message' => [ 'type' => 'string', 'maxLength' => 5000, 'default' => '' ],
			'contact' => [ 'type' => 'string', 'maxLength' => 500, 'default' => '' ],
		] );
	}

	/** "2026-12-28T09:30" in the time zone of the site, or nothing for now. */
	public function start( \WP_REST_Request $q ): array|\WP_Error {
		$text = trim( (string) $q['noticed'] );
		if ( '' === $text ) {
			return Guide::start( null );
		}
		$date = \DateTimeImmutable::createFromFormat( '!Y-m-d\TH:i', substr( $text, 0, 16 ), wp_timezone() );
		if ( ! $date || $date->format( 'Y-m-d\TH:i' ) !== substr( $text, 0, 16 ) ) {
			return new \WP_Error( 'alastor_date', __( 'This is not a date and time.', 'alastor' ), [ 'status' => 400, 'fields' => [ 'noticed' => __( 'Enter a date and a time.', 'alastor' ) ] ] );
		}
		return Guide::start( $date->getTimestamp() );
	}

	/** Returns the finished files. The browser shows and saves the same text; the server keeps nothing. */
	public function case( \WP_REST_Request $q ): array|\WP_Error {
		$case = CaseFile::build( array_map( 'strval', $q['parts'] ), (string) $q['message'], (string) $q['contact'], $q['files'] );
		$json = wp_json_encode( $case['data'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE );
		if ( ! is_string( $json ) ) {
			return new \WP_Error( 'alastor_case', __( 'The case file could not be put together.', 'alastor' ), [ 'status' => 500 ] );
		}
		$html = CaseView::html( $case['data'] );
		$in   = array_column( $case['data']['sections'], 'id' );
		Audit::log( 'expert.case_created', 'site', 'success', [ 'sections' => $in, 'added_by_owner' => array_values( array_intersect( [ 'names', 'addresses', 'evidence' ], $q['parts'] ) ), 'whole_files' => count( array_column( $case['data']['sections'], null, 'id' )['files']['rows'] ?? [] ) ], 'notice' );
		return [
			'name'        => 'alastor-case-' . sanitize_title( (string) wp_parse_url( home_url(), PHP_URL_HOST ) ) . '-' . wp_date( 'Y-m-d-His' ),
			'html'        => $html,
			'json'        => $json,
			'html_sha256' => hash( 'sha256', $html ),
			'json_sha256' => hash( 'sha256', $json ),
			'contains'    => array_map( static fn( $s ) => [ 'id' => $s['id'], 'title' => $s['title'], 'rows' => isset( $s['rows'] ) ? count( $s['rows'] ) : null, 'total' => $s['total'] ?? null ], $case['data']['sections'] ),
			'left_out'    => $case['data']['left_out'],
			'warnings'    => $case['warnings'],
		];
	}

	public function overview(): array {
		$s = Guide::saved();
		if ( $s ) {
			return [
				'state' => [ 'level' => 'attention', 'text' => __( 'The guide for a hacked site is open.', 'alastor' ), 'checked_at' => time() ],
				'next'  => [ [ 'title' => __( 'Continue the guide for a hacked site', 'alastor' ), 'why' => __( 'It shows which steps are done and what comes next.', 'alastor' ), 'link' => '#/expert', 'priority' => 1 ] ],
			];
		}
		$n = Findings::counts( 'severity', [ 'status' => 'open', 'confidence' => [ 'confirmed', 'high' ], 'method' => [ 'signature', 'heuristic', 'integrity', 'persistence', 'behaviour' ] ] );
		return empty( $n['critical'] ) ? [] : [
			'next' => [ [ 'title' => __( 'Follow the guide for a hacked site', 'alastor' ), 'why' => __( 'A critical finding with high confidence is open. The guide tells you what to do first.', 'alastor' ), 'link' => '#/expert', 'priority' => 2 ] ],
		];
	}

	public function privacy(): array {
		return [
			[
				'data'        => __( 'Guide for a hacked site: ticked steps, who ticked them, times and your notes', 'alastor' ),
				'purpose'     => __( 'Shows what is done and what is left', 'alastor' ),
				'stored'      => __( 'Database of this site', 'alastor' ),
				'retention'   => __( 'Until you end the guide', 'alastor' ),
				'leaves_site' => false,
			],
			[
				'data'        => __( 'Case file: the results you choose', 'alastor' ),
				'purpose'     => __( 'You can hand it to a specialist', 'alastor' ),
				'stored'      => __( 'Not stored on the server. Your browser saves it on your computer', 'alastor' ),
				'retention'   => __( 'You decide', 'alastor' ),
				'leaves_site' => false,
			],
		];
	}
}
