<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Db, Findings, Settings};
use Alastor\Exposure\{CheckJob, Csp, Outside, Paths, SecurityTxt};
use PHPUnit\Framework\TestCase;

final class ExposureTest extends TestCase {

	private static mixed $settings;

	public static function setUpBeforeClass(): void {
		self::$settings = get_option( 'alastor_settings' );
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
	}

	public static function tearDownAfterClass(): void {
		global $wpdb;
		update_option( 'alastor_settings', self::$settings );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'csp' ) . " WHERE source LIKE '%alastor-test.example'" );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'findings' ) . " WHERE module = 'exposure' AND object LIKE '%alastor-test%'" );
	}

	private static function answer( int $status, string $body ): array {
		return [ 'status' => $status, 'headers' => [], 'body' => $body, 'error' => '' ];
	}

	public function test_only_real_content_counts_as_open(): void {
		$env = [ '.env', 'config', 'high', false ];
		$this->assertSame( 'open', Paths::test( $env, self::answer( 200, "APP_NAME=demo\n" ) )['state'] );
		$this->assertSame( 'closed', Paths::test( $env, self::answer( 200, '<!DOCTYPE html><title>Not found</title>' ) )['state'], 'a friendly error page' );
		$this->assertSame( 'closed', Paths::test( $env, self::answer( 403, 'Forbidden' ) )['state'] );
		$this->assertSame( 'unknown', Paths::test( $env, self::answer( 0, '' ) )['state'], 'no answer is not good news' );
		$this->assertSame( 'open', Paths::test( [ 'backup.sql', 'backup', 'critical', false ], self::answer( 206, '-- MySQL dump' ) )['state'] );
	}

	public function test_mail_records(): void {
		$this->assertSame( 'unknown', Outside::spf( null )['state'] );
		$this->assertSame( 'attention', Outside::spf( [] )['state'] );
		$this->assertSame( 'ok', Outside::spf( [ 'v=spf1 include:mail.example ~all' ] )['state'] );
		$this->assertSame( 'problem', Outside::spf( [ 'v=spf1 +all' ] )['state'] );
		$this->assertSame( 'problem', Outside::spf( [ 'v=spf1 -all', 'v=spf1 ~all' ] )['state'] );
		$this->assertSame( 'info', Outside::dmarc( [ 'v=DMARC1; p=none' ] )['state'] );
		$this->assertSame( 'ok', Outside::dmarc( [ 'v=DMARC1; p=reject' ] )['state'] );
		$this->assertSame( 'problem', Outside::dmarc( [ 'v=DMARC1; rua=mailto:a@b.example' ] )['state'] );
	}

	public function test_cloaking(): void {
		$page = '<title>My shop</title><p>' . str_repeat( 'word ', 40 ) . '</p>';
		$a    = Outside::view( self::answer( 200, $page ) );
		$this->assertSame( [], Outside::compare( [ 'visitor' => $a, 'search' => $a, 'bot' => $a ] ) );
		$b     = Outside::view( self::answer( 200, $page . '<a href="https://pills.example/x">x</a>' ) );
		$notes = Outside::compare( [ 'visitor' => $a, 'search' => $a, 'bot' => $b ] );
		$this->assertCount( 1, $notes );
		$this->assertSame( 'problem', $notes[0]['level'] );
		$this->assertStringContainsString( 'pills.example', $notes[0]['text'] );
		$c = [ 'status' => 302, 'location' => 'https://elsewhere.example/' ] + $a;
		$this->assertSame( 'problem', Outside::compare( [ 'visitor' => $a, 'search' => $c, 'bot' => $a ] )[0]['level'] );
	}

	public function test_security_txt(): void {
		$s = Settings::update( 'exposure', [ 'txt_on' => true, 'txt_contact' => [ 'security@example.com' ], 'txt_languages' => 'en, fr, <b>', 'txt_expires' => '' ] );
		$t = SecurityTxt::text( $s );
		$this->assertMatchesRegularExpression( '/^Contact: mailto:security@example\.com\nExpires: \d{4}-\d\d-\d\dT23:59:59Z\nPreferred-Languages: en, fr\nCanonical: http/', $t );
		$this->expectException( InvalidArgumentException::class );
		Settings::update( 'exposure', [ 'txt_contact' => [ "a@b.example\nX: y z" ] ] );
	}

	public function test_policy_is_checked(): void {
		$this->assertSame( "script-src 'self' cdn.example\nimg-src data:", Csp::clean( "script-src 'self' cdn.example; img-src data:" ) );
		foreach ( [ 'report-to x', "script-src 'evil'", "script-src a,b" ] as $bad ) {
			try {
				Csp::clean( $bad );
				$this->fail( $bad );
			} catch ( InvalidArgumentException $e ) {
				$this->assertNotSame( '', $e->getMessage() );
			}
		}
		$p = Csp::build( Csp::sources( '<script src="https://cdn.example/a.js"></script><img src="https://pics.example/a.png" style="x"><iframe src="//video.example/1"></iframe><script>1</script>' ) );
		$this->assertStringContainsString( "script-src 'self' 'unsafe-inline' cdn.example", $p );
		$this->assertStringContainsString( "frame-src 'self' video.example", $p );
		$this->assertStringContainsString( "img-src 'self' pics.example", $p );
	}

	public function test_reports_are_limited_and_can_be_allowed(): void {
		Settings::update( 'exposure', [ 'csp_policy' => "default-src 'self'\nscript-src 'self'", 'csp_on' => false ] );
		$send = static function ( array $r ) {
			$q = new WP_REST_Request( 'POST', '/alastor/v1/csp-report' );
			$q->set_header( 'Content-Type', 'application/csp-report' );
			$q->set_body( (string) wp_json_encode( [ 'csp-report' => $r ] ) );
			return rest_do_request( $q )->get_status();
		};
		$good = [ 'effective-directive' => 'script-src-elem', 'blocked-uri' => 'https://cdn.alastor-test.example/a.js?user=1', 'document-uri' => home_url( '/shop/?mail=a' ) ];
		$mine = static fn() => array_values( array_filter( Csp::reports(), static fn( $r ) => str_ends_with( $r['source'], 'alastor-test.example' ) ) );
		$this->assertSame( 204, $send( $good ) );
		$this->assertCount( 0, $mine(), 'nothing is stored while it is off' );
		Settings::update( 'exposure', [ 'csp_on' => true ] );
		$send( $good );
		$send( $good );
		$send( [ 'document-uri' => 'https://other.example/' ] + $good );
		$send( [ 'blocked-uri' => 'https://<b>.alastor-test.example' ] + $good );
		$r = $mine();
		$this->assertCount( 1, $r );
		$this->assertSame( 2, $r[0]['hits'] );
		$this->assertStringNotContainsString( '?', $r[0]['page'] );
		$this->assertFalse( $r[0]['allowed'] );
		$this->assertStringContainsString( "script-src 'self' cdn.alastor-test.example", Csp::allow( $r[0]['id'] )['policy'] );
		$this->assertTrue( $mine()[0]['allowed'] );
	}

	public function test_findings_close_when_gone(): void {
		$file = [ 'path' => 'alastor-test.sql', 'url' => site_url( 'alastor-test.sql' ), 'kind' => 'backup', 'severity' => 'critical', 'state' => 'open', 'status' => 200, 'on_disk' => false, 'size' => null, 'why' => 'form' ];
		$had  = array_column( Findings::query( [ 'module' => 'exposure', 'status' => 'open', 'per_page' => 200 ] )['items'], 'id' );
		CheckJob::findings( [ 'files' => [ $file ], 'cloak' => [], 'unknown' => 1 ], 0 );
		$mine = static fn() => Findings::query( [ 'module' => 'exposure', 'status' => 'open', 'object' => $file['url'] ] )['total'];
		$this->assertSame( 1, $mine() );
		CheckJob::findings( [ 'files' => [], 'cloak' => [], 'unknown' => 1 ], 0 );
		$this->assertSame( 1, $mine(), 'an incomplete check closes nothing' );
		CheckJob::findings( [ 'files' => [], 'cloak' => [], 'unknown' => 0 ], 0 );
		$this->assertSame( 0, $mine() );
		foreach ( $had as $id ) {
			Findings::set_status( (int) $id, 'investigating' );
		}
	}
}
