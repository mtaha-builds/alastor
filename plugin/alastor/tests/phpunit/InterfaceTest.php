<?php
/**
 * Rules for the admin app that can be read from its source. A copy without the source skips them.
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use PHPUnit\Framework\TestCase;

final class InterfaceTest extends TestCase {

	private const SRC = __DIR__ . '/../../admin/src/';

	protected function setUp(): void {
		if ( ! is_dir( self::SRC ) ) {
			$this->markTestSkipped( 'This copy has no admin/src.' );
		}
	}

	/** @return array<string,string> */
	private static function files( string $end ): array {
		$out = [];
		foreach ( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( self::SRC, FilesystemIterator::SKIP_DOTS ) ) as $f ) {
			if ( str_ends_with( $f->getFilename(), $end ) ) {
				$out[ str_replace( '\\', '/', substr( $f->getPathname(), strlen( self::SRC ) ) ) ] = (string) file_get_contents( $f->getPathname() );
			}
		}
		return $out;
	}

	public function test_no_raw_html_goes_into_the_page(): void {
		foreach ( self::files( '.js' ) as $name => $text ) {
			$this->assertStringNotContainsString( 'dangerouslySetInnerHTML', $text, $name );
			$this->assertDoesNotMatchRegularExpression( '/\.(inner|outer)HTML\s*=/', $text, $name );
		}
	}

	public function test_every_drawing_that_is_used_exists_and_every_one_is_used(): void {
		$art = (string) file_get_contents( self::SRC . 'kit/art.js' );
		preg_match_all( '/^\t([a-z]+): \[/m', $art, $m );
		$known = array_unique( $m[1] );
		$this->assertCount( 9, $known );
		$used = [];
		foreach ( self::files( '.js' ) as $name => $text ) {
			preg_match_all( '/(?:\bart=|<Art name=)(?:"([a-z]+)"|\{ [^}]*?\? \'([a-z]+)\' : \'([a-z]+)\' \})/', $text, $m );
			foreach ( array_filter( array_merge( $m[1], $m[2], $m[3] ) ) as $one ) {
				$this->assertContains( $one, $known, "$name asks for a drawing that does not exist" );
				$used[ $one ] = 1;
			}
		}
		$this->assertEqualsCanonicalizing( $known, array_keys( $used ) );
	}

	public function test_the_menu_names_only_screens_that_exist(): void {
		preg_match( '/const PARTS = \{(.*?)\n\};/s', (string) file_get_contents( self::SRC . 'app/registry.js' ), $m );
		preg_match_all( "/'([a-z-]+)'/", $m[1] ?? '', $ids );
		$this->assertNotEmpty( $ids[1] );
		$this->assertSame( $ids[1], array_values( array_unique( $ids[1] ) ), 'A screen stands in one group only.' );
		$all = implode( '', array_filter( self::files( 'index.js' ), static fn( $n ) => str_starts_with( $n, 'screens/' ), ARRAY_FILTER_USE_KEY ) );
		foreach ( $ids[1] as $id ) {
			$this->assertMatchesRegularExpression( "/export default \{\s*id: '" . $id . "'/", $all );
		}
	}

	public function test_drawings_move_once_and_not_for_people_who_want_less_motion(): void {
		$css = (string) file_get_contents( self::SRC . 'styles/_art.scss' );
		$this->assertStringNotContainsString( 'infinite', $css . file_get_contents( self::SRC . 'styles/_patterns.scss' ) );
		$start = strpos( $css, '@media (prefers-reduced-motion: no-preference) {' );
		$end   = strpos( $css, "\n}\n", (int) $start );
		$this->assertNotFalse( $start );
		$rest = substr( $css, 0, (int) $start ) . substr( $css, (int) $end );
		$this->assertDoesNotMatchRegularExpression( '/\banimation(-name)?:/', $rest );
		preg_match_all( '/@keyframes [^{]+\{(.*)\}/', $css, $m );
		foreach ( $m[1] as $frames ) {
			$this->assertDoesNotMatchRegularExpression( '/(?<![a-z-])(?!transform|opacity|from|to)[a-z-]+\s*:/', $frames, 'Only transform and opacity move.' );
		}
	}

	public function test_a_form_that_folds_has_a_line_for_every_group(): void {
		foreach ( [ 'screens/login/index.js', 'screens/backups/Settings.js', 'screens/firewall/settings.js', 'screens/tripwires/index.js', 'screens/session-guard/index.js' ] as $name ) {
			$text = (string) file_get_contents( self::SRC . $name );
			preg_match_all( "/\{ id: '[a-z_0-9]+',(?: groupNow: (?<now>.*?),)? group: (?<group>[a-z]+(?:\.[a-z]+)*|__\( '[^']+', 'alastor' \))/", $text, $m, PREG_SET_ORDER );
			$groups = [];
			foreach ( $m as $one ) {
				$groups[ $one['group'] ] = ( $groups[ $one['group'] ] ?? false ) || '' !== $one['now'];
			}
			$this->assertGreaterThan( 2, count( $groups ), $name );
			$this->assertSame( [], array_keys( array_filter( $groups, static fn( $has ) => ! $has ) ), $name );
		}
	}

	/** A tab or a screen that is renamed must not leave the search pointing at nothing. */
	public function test_the_search_for_a_setting_leads_to_a_page_that_exists(): void {
		$text = (string) file_get_contents( self::SRC . 'screens/settings/fields.js' );
		preg_match( '/const HOME = \{(.*?)\n\};/s', $text, $home );
		preg_match( '/const ELSEWHERE = \[(.*?)\n\];/s', $text, $else );
		preg_match_all( "#'(/[a-z/-]+)'#", ( $home[1] ?? '' ) . ( $else[1] ?? '' ), $pages );
		$this->assertGreaterThan( 20, count( $pages[1] ) );
		$screens = array_filter( self::files( '.js' ), static fn( $n ) => str_starts_with( $n, 'screens/' ) && 'screens/settings/fields.js' !== $n, ARRAY_FILTER_USE_KEY );
		foreach ( array_unique( $pages[1] ) as $page ) {
			[ , $id, $tab ] = array_pad( explode( '/', $page ), 3, '' );
			$own = implode( '', array_filter( $screens, static fn( $text ) => 1 === preg_match( "/export default \{\s*id: '" . $id . "'/", $text ) ) );
			$this->assertNotSame( '', $own, "$page has no screen" );
			if ( '' !== $tab ) {
				$dir = implode( '', array_filter( $screens, static fn( $n ) => 1 === preg_match( "#^screens/" . $id . "/#", $n ), ARRAY_FILTER_USE_KEY ) );
				$this->assertMatchesRegularExpression( "#'(?:/" . $id . "/)?" . $tab . "'#", $dir . $own, "$page has no tab" );
			}
		}
	}
}
