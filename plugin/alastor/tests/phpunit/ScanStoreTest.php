<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\Db;
use Alastor\Scanner\Store;
use PHPUnit\Framework\TestCase;

/** The state of many files is saved with one query. No file may get lost on the way. */
final class ScanStoreTest extends TestCase {

	private const SCAN = 987654321;

	protected function tearDown(): void {
		global $wpdb;
		$wpdb->delete( Db::table( 'scan_files' ), [ 'scan_id' => self::SCAN ] );
	}

	private static function row( string $path, array $more = [] ): array {
		return $more + [ 'path' => $path, 'size' => 12, 'mtime' => 1700000000, 'ctime' => 1700000001, 'sha256' => hash( 'sha256', $path ), 'engine' => 'test', 'hits' => 0, 'read_at' => 1700000002, 'scan_id' => self::SCAN ];
	}

	private static function saved( array $rows ): array {
		$got = Store::files( array_column( $rows, 'path' ) );
		ksort( $got );
		return $got;
	}

	public function test_one_query_saves_the_same_as_one_query_per_file(): void {
		global $wpdb;
		$rows = [ self::row( 'alastor-test/a.php' ), self::row( 'alastor-test/Größe 100% \'x\' "y" \\z %s.php', [ 'hits' => 3, 'engine' => '' ] ), self::row( "alastor-test/bad\xC3\x28.php" ), self::row( 'alastor-test/' . str_repeat( 'long/', 900 ) . 'b.php', [ 'size' => 5000000000 ] ) ];
		array_map( [ Store::class, 'save_file' ], $rows );
		$one = self::saved( $rows );
		$this->assertCount( 4, $one );
		$this->tearDown();
		$this->assertSame( [], self::saved( $rows ) );
		$n = $wpdb->num_queries;
		Store::save_files( $rows );
		$this->assertSame( 1, $wpdb->num_queries - $n );
		$this->assertSame( $one, self::saved( $rows ) );
		Store::save_files( [ self::row( 'alastor-test/a.php', [ 'hits' => 1 ] ) ] );
		$this->assertSame( '1', self::saved( $rows )[ sha1( 'alastor-test/a.php' ) ]['hits'] );
		Store::save_files( [] );
	}

	public function test_a_refused_query_loses_nothing(): void {
		global $wpdb;
		$rows  = [ self::row( 'alastor-test/a.php' ), self::row( 'alastor-test/b.php' ) ];
		$break = static fn( $sql ) => str_contains( $sql, 'alastor-test/a.php' ) && str_contains( $sql, 'alastor-test/b.php' ) && str_starts_with( $sql, 'REPLACE' ) ? 'REPLACE INTO nothing_here' : $sql;
		$quiet = $wpdb->suppress_errors( true );
		add_filter( 'query', $break );
		try {
			Store::save_files( $rows );
		} finally {
			remove_filter( 'query', $break );
			$wpdb->suppress_errors( $quiet );
		}
		$this->assertCount( 2, self::saved( $rows ) );
	}
}
