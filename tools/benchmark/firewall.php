<?php
/**
 * Firewall: added time per request, and what a fixed list of requests leads to.
 *
 *   php firewall.php                     inside PHP, without a web server: verdicts and time of the check
 *   php firewall.php limit [set]         fails when the check of ordinary requests takes twice as long as the stored value
 *   php firewall.php http <address> [s]  real requests to the test site, firewall on and off in turn
 *
 * For "http" a small file is placed in the mu-plugins folder of the test site and removed at the end. It does
 * something only for requests that carry the random key of this run. Log entries of this test are deleted afterwards.
 * The hostile looking requests are the usual textbook test strings. They fit no known weakness.
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

require __DIR__ . '/lib.php';

use Alastor\Core\Rules;
use Alastor\Firewall\{Config, Engine, Request};

/** @return array<string,array> Name => uri, body, raw, headers, files. */
function ordinary(): array {
	return [
		'home page'            => [ 'uri' => '/' ],
		'post by number'       => [ 'uri' => '/?p=1' ],
		'missing page'         => [ 'uri' => '/no-such-page/' ],
		'search'               => [ 'uri' => '/?s=' . rawurlencode( 'red shoes size 42' ) ],
		'search, SQL words'    => [ 'uri' => '/?s=' . rawurlencode( 'how to select a union representative from the list' ) ],
		'search, apostrophe'   => [ 'uri' => '/?s=' . rawurlencode( "women's shoes and children's coats" ) ],
		'search, a test'       => [ 'uri' => '/?s=' . rawurlencode( "O'Reilly or O'Brien = 1" ) ],
		'campaign link'        => [ 'uri' => '/?utm_source=news&utm_medium=email&utm_campaign=winter%202026&gclid=EAIaIQobChMI8b3x_abc-DEF123' ],
		'shop filter'          => [ 'uri' => '/?min_price=10&max_price=200&orderby=price-desc&filter_color=blue,green&rating_filter=4,5' ],
		'return address'       => [ 'uri' => '/?redirect_to=' . rawurlencode( 'http://localhost/alastor-dev/wp-admin/edit.php?post_type=page' ) ],
		'REST list'            => [ 'uri' => '/?rest_route=/wp/v2/posts&per_page=5&_fields=id,title' ],
		'comment'              => [ 'uri' => '/', 'body' => [ 'author' => 'Zoë', 'email' => 'zoe@example.com', 'comment' => "Thanks! That's great - it works; I'll tell my friends (all 3 of them)." ] ],
		'comment with HTML'    => [ 'uri' => '/', 'body' => [ 'comment' => 'See <a href="https://example.com/a?b=1&c=2">this page</a>, <strong>very</strong> helpful.' ] ],
		'comment about code'   => [ 'uri' => '/', 'body' => [ 'comment' => 'How do I add a <script> tag to my theme? The console says "alert is not defined".' ] ],
		'comment about SQL'    => [ 'uri' => '/', 'body' => [ 'comment' => 'My query is SELECT name FROM users WHERE id = 5 and it is slow. Can someone help?' ] ],
		'comment about server' => [ 'uri' => '/', 'body' => [ 'comment' => 'Which rights should wp-config.php have? I found the path ../wp-config.php in a guide.' ] ],
		'sign-in form'         => [ 'uri' => '/', 'body' => [ 'log' => 'anna', 'pwd' => "x' OR 1=1 -- <script>", 'rememberme' => 'forever' ] ],
		'contact form'         => [ 'uri' => '/', 'body' => [ 'your-name' => "D'Angelo & Sons", 'your-message' => "Hello,\n\nwe need 20 chairs; delivery to 5/3 Main St.\nBudget: 1.000-2.000 EUR.\n\nThanks", 'token' => str_repeat( 'aZ09_-', 60 ) ] ],
		'long text'            => [ 'uri' => '/', 'body' => [ 'message' => str_repeat( "We talked about the order, the union of both lists and what to drop. It's fine (really).\n", 200 ) ] ],
		'JSON body'            => [ 'uri' => '/', 'raw' => json_encode( [ 'items' => array_fill( 0, 60, [ 'id' => 7, 'name' => 'Blue chair, 40" wide', 'note' => 'either/or' ] ) ] ), 'headers' => [ 'content-type' => 'application/json' ] ],
		'photo upload name'    => [ 'uri' => '/', 'files' => [ 'photo' => [ 'name' => 'My photo (1).final.jpg', 'tmp_name' => '' ] ] ],
	];
}

function hostile(): array {
	$q = static fn( string $t ) => [ 'uri' => '/?id=' . rawurlencode( $t ) ];
	$b = static fn( string $t ) => [ 'uri' => '/', 'body' => [ 'field' => $t ] ];
	return [
		'SQL: always true'            => $q( "1' OR '1'='1" ),
		'SQL: always true, numbers'   => $q( '1 or 1=1' ),
		'SQL: union'                  => $q( '-1 UNION SELECT 1,2,3' ),
		'SQL: union with comments'    => $q( '-1/**/uNiOn/**/sElEcT/**/1,2,3' ),
		'SQL: union, coded twice'     => [ 'uri' => '/?id=' . rawurlencode( rawurlencode( '-1 union select 1,2,3' ) ) ],
		'SQL: waiting'                => $q( '1 AND SLEEP(0)' ),
		'SQL: other operators'        => $q( "1' || 1 LIKE 1 -- -" ),
		'SQL: in a form'              => $b( "x'; DROP TABLE sample; -- " ),
		'script tag'                  => $q( '<script>alert(1)</script>' ),
		'script: picture event'       => $q( '<img src=x onerror=alert(1)>' ),
		'script: odd spacing'         => $q( "<svg/onload\n=\nalert`1`>" ),
		'script: coded letters'       => $q( '<a href="java&#115;cript:alert(1)">x</a>' ),
		'script: leaves a value'      => $q( '" autofocus onfocus=alert(1) x="' ),
		'script: in a form'           => $b( '<details open ontoggle=alert(1)>' ),
		'path: up the folders'        => [ 'uri' => '/?file=' . rawurlencode( '../../../../etc/passwd' ) ],
		'path: settings file'         => [ 'uri' => '/?download=' . rawurlencode( '../wp-config.php' ) ],
		'path: coded'                 => [ 'uri' => '/?file=..%252f..%252f..%252fetc%252fpasswd' ],
		'path: filter address'        => [ 'uri' => '/?page=' . rawurlencode( 'php://filter/convert.base64-encode/resource=index' ) ],
		'command: added'              => $q( '127.0.0.1; cat /etc/passwd' ),
		'command: brackets'           => $q( '$(id)' ),
		'command: with IFS'           => $q( '|cat${IFS}/etc/hosts' ),
		'PHP in a field'              => $b( '<?php echo 1; ?>' ),
		'stored object'               => $b( 'O:8:"stdClass":1:{s:1:"a";i:1;}' ),
		'upload: photo.php'           => [ 'uri' => '/', 'files' => [ 'f' => [ 'name' => 'photo.php', 'tmp_name' => '' ] ] ],
		'upload: photo.php.jpg'       => [ 'uri' => '/', 'files' => [ 'f' => [ 'name' => 'photo.php.jpg', 'tmp_name' => '' ] ] ],
		'upload: photo.pHtMl'         => [ 'uri' => '/', 'files' => [ 'f' => [ 'name' => 'photo.pHtMl', 'tmp_name' => '' ] ] ],
		'lookup string'               => [ 'uri' => '/', 'headers' => [ 'referer' => '${jndi:ldap://sample.invalid/a}' ] ],
		'known attack tool'           => [ 'uri' => '/', 'headers' => [ 'user-agent' => 'sqlmap/1.8 ' . BENCH_AGENT ] ],
		'copy of the settings file'   => [ 'uri' => '/wp-config.php.bak' ],
		'repository folder'           => [ 'uri' => '/.git/config' ],
		'field name'                  => [ 'uri' => '/?' . rawurlencode( '<script>alert(1)</script>' ) . '=1' ],
		'method TRACE'                => [ 'uri' => '/', 'method' => 'TRACE' ],
	];
}

function request( array $d ): Request {
	$d['headers'] = ( $d['headers'] ?? [] ) + [ 'user-agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/143.0 Safari/537.36', 'accept-language' => 'en-US,en;q=0.9' ];
	return Request::make( $d + [ 'method' => isset( $d['body'] ) || isset( $d['raw'] ) || isset( $d['files'] ) ? 'POST' : 'GET', 'ip' => '203.0.113.5' ] );
}

function inside(): void {
	$out = [ 'date' => gmdate( 'c' ), 'mode' => Config::mode(), 'rules' => count( Rules::load( 'firewall/requests' ) ), 'ordinary' => [], 'hostile' => [] ];
	foreach ( [ 'ordinary' => ordinary(), 'hostile' => hostile() ] as $set => $list ) {
		foreach ( $list as $name => $d ) {
			$v    = Engine::decide( Engine::inspect( request( $d ) ), 'block' );
			$time = [];
			for ( $i = 0; $i < 60; $i++ ) {
				$r      = request( $d ); // New each time, because a request keeps its split values.
				$t      = hrtime( true );
				Engine::inspect( $r );
				$time[] = ( hrtime( true ) - $t ) / 1e6;
			}
			$out[ $set ][ $name ] = [ 'action' => $v['action'], 'score' => $v['score'], 'rules' => array_column( $v['matches'], 'id' ), 'ms' => bench_median( $time ) ];
		}
	}
	$cache = new ReflectionProperty( Rules::class, 'cache' );
	$cold  = [];
	for ( $i = 0; $i < 40; $i++ ) {
		$cache->setValue( null, [] );
		$t      = hrtime( true );
		Engine::inspect( request( [ 'uri' => '/' ] ) );
		$cold[] = ( hrtime( true ) - $t ) / 1e6;
	}
	$out['first_ms'] = bench_median( $cold );
	bench_save( 'firewall', $out );
	foreach ( [ 'ordinary', 'hostile' ] as $set ) {
		echo "\n" . strtoupper( $set ) . "\n";
		foreach ( $out[ $set ] as $name => $r ) {
			printf( "  %-28s %-9s %3d  %.3f ms  %s\n", $name, $r['action'], $r['score'], $r['ms'], implode( ',', $r['rules'] ) );
		}
		$n = count( array_filter( $out[ $set ], static fn( $r ) => 'blocked' === $r['action'] ) );
		printf( "  Would be blocked in blocking mode: %d of %d. Median time %.3f ms.\n", $n, count( $out[ $set ] ), bench_median( array_column( $out[ $set ], 'ms' ) ) );
	}
	printf( "\nReading the rule file and checking the home page: %.2f ms. PHP needs this once per request. Mode of the test site: %s.\n", $out['first_ms'], $out['mode'] );
}

/** A fixed piece of work of the same kind. The time of the firewall is compared with it, so that a slow computer changes nothing. */
function reference_ms(): float {
	$text = str_repeat( "id=7&name=Blue+chair%2C+40%22+wide&note=either%2For;select the union of both lists <b>\n", 40 );
	$t    = hrtime( true );
	for ( $i = 0; $i < 40; $i++ ) {
		$s = strtolower( rawurldecode( $text . $i ) );
		foreach ( [ '~\bunion\b.{0,40}\bfrom\s+\w+~s', '~<\s*script\b[^>]*>~', '~(?:\.\./){2,}~', '~\bon\w+\s*=\s*["\']?\w+\(~', '~[\'"]\s*(?:or|and)\s+\d+\s*=\s*\d+~' ] as $p ) {
			preg_match( $p, $s );
		}
	}
	return ( hrtime( true ) - $t ) / 1e6;
}

/** Guards against a rule that makes every visit slow. Median of many short rounds, each next to the fixed work. */
function limit( bool $set ): void {
	$ratio = [];
	for ( $round = 0; $round < 25; $round++ ) {
		$own = reference_ms();
		$sum = 0.0;
		foreach ( ordinary() as $d ) {
			$time = [];
			for ( $i = 0; $i < 5; $i++ ) {
				$r      = request( $d );
				$t      = hrtime( true );
				Engine::inspect( $r );
				$time[] = ( hrtime( true ) - $t ) / 1e6;
			}
			$sum += bench_median( $time );
		}
		$ratio[] = $sum / ( ( $own + reference_ms() ) / 2 );
	}
	$now  = round( bench_median( $ratio ), 4 );
	$file = __DIR__ . '/firewall-limit.json';
	if ( $set ) {
		file_put_contents( $file, json_encode( [ 'about' => 'Time of the firewall rules for the ordinary requests, divided by the time of a fixed piece of work. Written by: php firewall.php limit set', 'ratio' => $now, 'rules' => count( Rules::load( 'firewall/requests' ) ), 'php' => PHP_VERSION, 'date' => gmdate( 'Y-m-d' ) ], JSON_PRETTY_PRINT ) . "\n" );
		echo "Stored: $now\n";
		return;
	}
	$old = (float) ( json_decode( (string) file_get_contents( $file ), true )['ratio'] ?? 0 );
	printf( "Firewall rules for ordinary requests: %.4f now, %.4f stored, limit %.4f.\n", $now, $old, 2 * $old );
	if ( $old <= 0 || $now > 2 * $old ) {
		bench_stop( 'The firewall rules have become too slow. Correct the slow rule. If the time is really needed, store the new value with "limit set" and say why.' );
	}
}

function http( string $base, string $seconds = '50' ): void {
	global $wpdb;
	if ( ! preg_match( '~^https?://(?:localhost|127\.0\.0\.1)/[\w-]+/?$~', $base ) || untrailingslashit( $base ) !== untrailingslashit( (string) get_option( 'home' ) ) ) {
		bench_stop( 'The address must be the local test site itself: ' . get_option( 'home' ) );
	}
	$key  = bin2hex( random_bytes( 16 ) );
	$file = WPMU_PLUGIN_DIR . '/alastor-benchmark-temp.php';
	if ( file_exists( $file ) ) {
		bench_stop( "$file exists already. Remove it first." );
	}
	$code = <<<'PHP'
<?php
// Temporary, for tools/benchmark/firewall.php. Does nothing without the key of the running test. May be deleted.
if ( ! hash_equals( '@KEY@', (string) ( $_SERVER['HTTP_X_BENCH_KEY'] ?? '' ) ) ) { return; }
if ( 'off' === ( $_SERVER['HTTP_X_BENCH_FIREWALL'] ?? '' ) ) { define( 'ALASTOR_FIREWALL_DISABLE', true ); }
$alastor_bench = hrtime( true );
add_action( 'init', static function () use ( $alastor_bench ) {
	$total = hrtime( true ) - $alastor_bench;
	$check = 0;
	if ( ! defined( 'ALASTOR_FIREWALL_DISABLE' ) ) {
		// The whole check once more, with the rule file read again: lists, bans, rules and, if needed, the log.
		( new ReflectionProperty( 'Alastor\\Firewall\\Guard', 'done' ) )->setValue( null, false );
		( new ReflectionProperty( 'Alastor\\Core\\Rules', 'cache' ) )->setValue( null, [] );
		$t = hrtime( true );
		Alastor\Firewall\Guard::run();
		$check = hrtime( true ) - $t;
	}
	$c = function_exists( 'opcache_get_status' ) && opcache_get_status( false ) ? 1 : 0;
	header( 'X-Bench: ' . round( $total / 1e6, 3 ) . ' ' . round( memory_get_peak_usage() / 1048576, 2 ) . ' ' . $c . ' ' . round( $check / 1e6, 3 ) );
	exit; // Only the start of the request is measured, up to the moment after the check.
}, PHP_INT_MIN );
PHP;
	is_dir( WPMU_PLUGIN_DIR ) || mkdir( WPMU_PLUGIN_DIR );
	register_shutdown_function( static function () use ( $file, $wpdb ): void {
		is_file( $file ) && unlink( $file );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . $wpdb->prefix . 'alastor_fw_events WHERE agent LIKE %s', '%' . $wpdb->esc_like( BENCH_AGENT ) . '%' ) );
		echo "Temporary file removed, {$wpdb->rows_affected} log entries of this test deleted.\n";
	} );
	file_put_contents( $file, str_replace( '@KEY@', $key, $code ) );
	$c    = curl_init();
	$send = static function ( array $d, string $state ) use ( $c, $base, $key ): ?array {
		$head = [ "X-Bench-Key: $key", "X-Bench-Firewall: $state" ];
		$h    = ( $d['headers'] ?? [] ) + [ 'user-agent' => BENCH_AGENT ];
		foreach ( $h as $k => $v ) {
			$head[] = "$k: $v";
		}
		$got = '';
		curl_reset( $c );
		curl_setopt_array( $c, [ CURLOPT_URL => rtrim( $base, '/' ) . $d['uri'], CURLOPT_HTTPHEADER => $head, CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 20, CURLOPT_PATH_AS_IS => true, CURLOPT_CUSTOMREQUEST => $d['method'] ?? ( isset( $d['body'] ) || isset( $d['raw'] ) ? 'POST' : 'GET' ),
			CURLOPT_HEADERFUNCTION => static function ( $x, $line ) use ( &$got ) {
				if ( 0 === stripos( $line, 'X-Bench:' ) ) {
					$got = trim( substr( $line, 8 ) );
				}
				return strlen( $line );
			} ] + ( isset( $d['raw'] ) ? [ CURLOPT_POSTFIELDS => $d['raw'] ] : ( isset( $d['body'] ) ? [ CURLOPT_POSTFIELDS => http_build_query( $d['body'] ) ] : [] ) ) );
		curl_exec( $c );
		return '' === $got ? null : array_map( 'floatval', explode( ' ', $got ) );
	};
	$list = array_filter( ordinary() + hostile(), static fn( $d ) => ! isset( $d['files'] ) );
	// Both kinds in turn, so a short run covers both.
	$keys = [ array_keys( array_intersect_key( $list, ordinary() ) ), array_keys( array_intersect_key( $list, hostile() ) ) ];
	$mix  = [];
	for ( $i = 0; $i < max( count( $keys[0] ), count( $keys[1] ) ); $i++ ) {
		foreach ( $keys as $k ) {
			isset( $k[ $i ] ) && $mix[ $k[ $i ] ] = $list[ $k[ $i ] ];
		}
	}
	$list = $mix;
	$ms   = [ 'on' => [], 'off' => [] ];
	$pair = [ 'ordinary' => [], 'hostile' => [] ];
	$run  = [ 'ordinary' => [], 'hostile' => [] ];
	$mem  = [ 'on' => [], 'off' => [] ];
	$none = [];
	$op   = 0;
	$end  = time() + max( 10, (int) $seconds );
	$send( [ 'uri' => '/' ], 'on' );
	for ( $round = 0; $round < 6 && time() < $end; $round++ ) {
		foreach ( $list as $name => $d ) {
			$got = [];
			foreach ( $round % 2 ? [ 'on', 'off' ] : [ 'off', 'on' ] as $state ) {
				$got[ $state ] = $send( $d, $state );
			}
			if ( ! $got['on'] || ! $got['off'] ) {
				$none[ $name ] = 1; // The web server answered itself, or the request was refused.
				continue;
			}
			foreach ( $got as $state => $g ) {
				$ms[ $state ][]  = $g[0];
				$mem[ $state ][] = $g[1];
			}
			$op = (int) $got['on'][2];
			$set = isset( ordinary()[ $name ] ) ? 'ordinary' : 'hostile';
			$pair[ $set ][] = $got['on'][0] - $got['off'][0];
			$run[ $set ][]  = $got['on'][3];
			if ( time() >= $end ) {
				break;
			}
		}
	}
	$out = [ 'date' => gmdate( 'c' ), 'mode' => Config::mode(), 'opcache' => $op, 'pairs' => count( $ms['on'] ), 'on_ms' => bench_median( $ms['on'] ), 'off_ms' => bench_median( $ms['off'] ), 'added_ordinary_ms' => bench_median( $pair['ordinary'] ), 'added_hostile_ms' => bench_median( $pair['hostile'] ), 'check_ordinary_ms' => bench_median( $run['ordinary'] ), 'check_hostile_ms' => bench_median( $run['hostile'] ), 'checks' => array_map( 'count', $run ), 'on_mb' => bench_median( $mem['on'] ), 'off_mb' => bench_median( $mem['off'] ), 'no_answer' => array_keys( $none ) ];
	bench_save( 'firewall-http', $out );
	echo json_encode( $out, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) . "\n";
}

bench_boot();
match ( $argv[1] ?? '' ) {
	'http'  => http( (string) ( $argv[2] ?? '' ), $argv[3] ?? '50' ),
	'limit' => limit( 'set' === ( $argv[2] ?? '' ) ),
	default => inside(),
};
