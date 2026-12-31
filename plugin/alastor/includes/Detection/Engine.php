<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Detection;

use Alastor\Core\{Rules, Settings};

defined( 'ABSPATH' ) || exit;

/**
 * Applies the rules to one file or one piece of text. It only reads. Files are
 * never included, unpacked, unserialized or run.
 */
final class Engine {

	public const VERSION = '3';
	/** More than this much PHP is not read as tokens, because that needs about a hundred times the memory. */
	private const TOKENS = 1572864;

	private const KINDS = [
		'php'      => [ 'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'phps', 'phar', 'pht', 'inc', 'module', 'suspected' ],
		'js'       => [ 'js', 'mjs', 'cjs' ],
		'html'     => [ 'html', 'htm', 'xhtml', 'shtml', 'tpl', 'twig', 'mustache' ],
		'svg'      => [ 'svg' ],
		'image'    => [ 'jpg', 'jpeg', 'png', 'gif', 'webp', 'ico', 'bmp', 'avif', 'tif', 'tiff', 'heic' ],
		'binary'   => [ 'pdf', 'zip', 'gz', 'rar', '7z', 'tar', 'woff', 'woff2', 'ttf', 'otf', 'eot', 'mp3', 'mp4', 'm4a', 'm4v', 'mov', 'webm', 'ogg', 'wav', 'avi', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'mo', 'wasm', 'so', 'exe', 'dll' ],
		'htaccess' => [ 'htaccess' ],
		'ini'      => [ 'ini' ],
	];

	/** @var array[]|null Rules in use, by id. */
	private ?array $rules = null;
	private array $off;
	/** @var string[] Ids of rules that gave up on the last text. */
	public array $gave_up = [];
	/** True when the last text was too long for the token analysis, or built so that it would take too long. */
	public bool $partial = false;

	/** @param string[]|null $off Ids of rules that are switched off. Null: from the settings. */
	public function __construct( ?array $off = null ) {
		$this->off = array_flip( $off ?? (array) Settings::get( 'scanner.disabled_rules', [] ) );
	}

	/** Every rule that is on. */
	public function rules(): array {
		return $this->rules ??= array_diff_key( Rules::load( 'scanner' ), $this->off );
	}

	/** Changes when the rules, their versions or the list of disabled rules change. */
	public function version(): string {
		return substr( sha1( self::VERSION . (string) wp_json_encode( [ Rules::versions( 'scanner' ), array_map( static fn( $r ) => $r['version'] . $r['severity'], $this->rules() ) ] ) ), 0, 12 );
	}

	/** What a file is, by its name. "text" for everything without rules of its own. */
	public static function kind( string $name ): string {
		$name = strtolower( basename( $name ) );
		if ( preg_match( '/\.ph(?:p\d?|tml|ps|ar|t)(?:\.|$)/', $name ) && ! preg_match( '/\.(?:js|css|json|md|xml|html?|txt)$/', $name ) ) {
			return 'php'; // Also x.php.jpg: some servers run it.
		}
		$dot = strrpos( $name, '.' );
		$ext = false === $dot ? '' : substr( $name, $dot + 1 );
		foreach ( self::KINDS as $kind => $list ) {
			if ( in_array( $ext, $list, true ) ) {
				return $kind;
			}
		}
		return 'text';
	}

	/** Rules that need only the path. The content decides whether an empty guard file counts. */
	public function file( string $rel, string $code ): array {
		$hits = [];
		foreach ( $this->rules() as $rule ) {
			if ( 'path' !== ( $rule['on'] ?? '' ) || ! preg_match( $rule['regex'], $rel ) ) {
				continue;
			}
			if ( ! empty( $rule['code'] ) && ! ( str_contains( $code, '<?' ) && PhpCode::has_code( $code ) ) ) {
				continue;
			}
			if ( false === ( $rule['data'] ?? null ) && strlen( $code ) <= self::TOKENS && PhpCode::is_data( $code ) ) {
				continue;
			}
			$hits[] = $this->make( $rule, [ 'path' => $rel ] );
		}
		return array_merge( $hits, $this->text( $code, self::kind( $rel ), $rel ) );
	}

	/** Some rules count only in one place: the uploads folder, or the settings of the site. A text from an unknown place counts as a setting. */
	private static function belongs( string $only, string $rel ): bool {
		return match ( $only ) {
			'uploads' => 1 === preg_match( '~(?:^|/)uploads/~', $rel ),
			'options' => '' === $rel || str_starts_with( $rel, 'options: ' ),
			default   => true,
		};
	}

	/** Rules for content. @param string $kind A kind from the list above, or "db". $rel is then "table: name". */
	public function text( string $code, string $kind, string $rel = '' ): array {
		$this->gave_up = [];
		$this->partial = false;
		$hits          = [];
		$php           = in_array( $kind, [ 'php', 'text', 'image', 'binary', 'db', 'html', 'svg', 'js' ], true ) && ( str_contains( $code, '<?php' ) || str_contains( $code, '<?=' ) || preg_match( '/<\?\s/', $code ) );
		$limit         = ini_get( 'pcre.backtrack_limit' );
		ini_set( 'pcre.backtrack_limit', '300000' ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- put back below.
		// Comments between the parts of the code hide it from the patterns, so such a file is also compared without them.
		$bare = $php && in_array( $kind, [ 'php', 'text' ], true ) && strlen( $code ) <= self::token_limit() ? PhpCode::bare( $code ) : null;
		foreach ( $this->rules() as $rule ) {
			$in = (array) ( $rule['in'] ?? [] );
			if ( isset( $rule['on'] ) || ! array_intersect( [ 'any', $kind ], $in ) || ! self::belongs( (string) ( $rule['only'] ?? '' ), $rel ) ) {
				continue;
			}
			$hit = $this->match( $rule, $code ) ?? ( null !== $bare ? $this->match( $rule, $bare ) : null );
			if ( $hit ) {
				$hits[] = $hit;
			}
		}
		ini_set( 'pcre.backtrack_limit', (string) $limit ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- A limit for one check, put back afterwards.
		if ( $php && in_array( $kind, [ 'php', 'text' ], true ) && PhpCode::worth( $bare ?? $code ) ) {
			if ( strlen( $code ) > self::token_limit() ) {
				$this->partial = true;
			} else {
				$hits = array_merge( $hits, $this->tokens( $code ) );
			}
		}
		return self::tidy( $hits );
	}

	private static function token_limit(): int {
		$max  = wp_convert_hr_to_bytes( (string) ini_get( 'memory_limit' ) );
		$free = $max > 0 ? max( 0, $max - memory_get_usage() ) : PHP_INT_MAX;
		return (int) min( self::TOKENS, $free / 220 );
	}

	private function match( array $rule, string $code ): ?array {
		if ( isset( $rule['max'] ) && strlen( $code ) > $rule['max'] ) {
			return null;
		}
		if ( isset( $rule['hint'] ) ) {
			$found = false;
			foreach ( $rule['hint'] as $h ) {
				$found = $found || false !== stripos( $code, $h );
			}
			if ( ! $found ) {
				return null;
			}
		}
		$all    = $rule['regexes'] ?? ( isset( $rule['regex'] ) ? [ $rule['regex'] ] : [] );
		if ( ! $all ) {
			return null;
		}
		$ok = $this->all( $rule, $all, $code, $m );
		if ( ! $ok ) {
			return null;
		}
		if ( isset( $rule['follow'] ) && ! $this->follow( $rule, $all[0], $code, $m ) ) {
			return null;
		}
		foreach ( (array) ( $rule['not'] ?? [] ) as $not ) {
			if ( preg_match( Rules::regex( $not, (string) ( $rule['flags'] ?? '' ) ), $code ) ) {
				return null;
			}
		}
		$items = [];
		foreach ( $m as [ $text, $at ] ) {
			$line             = Text::line( $code, $at );
			$items[ $line ] ??= [ 'line' => $line, 'code' => Text::snippet( $code, $at, min( 200, strlen( $text ) ) ) ];
		}
		ksort( $items );
		$first = array_shift( $items );
		return $this->make( $rule, $first + ( $items ? [ 'also' => array_slice( array_values( $items ), 0, 4 ) ] : [] ) );
	}

	/** Counts another pattern in the text after a match, for example links inside a hidden block. */
	private function follow( array $rule, string $re, string $code, array &$m ): bool {
		$f     = $rule['follow'];
		$flags = (string) ( $rule['flags'] ?? '' );
		preg_match_all( $re, $code, $all, PREG_OFFSET_CAPTURE );
		foreach ( array_slice( $all[0] ?? [], 0, 200 ) as $s ) {
			$part = substr( $code, $s[1] + strlen( $s[0] ), (int) $f['within'] );
			if ( isset( $f['until'] ) && preg_match( Rules::regex( $f['until'], $flags ), $part, $end, PREG_OFFSET_CAPTURE ) ) {
				$part = substr( $part, 0, $end[0][1] );
			}
			if ( preg_match_all( Rules::regex( $f['pattern'], $flags ), $part ) >= (int) $f['min'] ) {
				$m = [ $s ];
				return true;
			}
		}
		return false;
	}

	/** All patterns must match, within "window" bytes of a match of the first one if the rule says so. */
	private function all( array $rule, array $all, string $code, ?array &$found ): bool {
		$first = array_shift( $all );
		$n     = $all ? preg_match_all( $first, $code, $m, PREG_OFFSET_CAPTURE ) : preg_match( $first, $code, $m, PREG_OFFSET_CAPTURE );
		if ( false === $n ) {
			$this->gave_up[] = $rule['id'];
			return false;
		}
		if ( ! $n ) {
			return false;
		}
		$starts = $all ? array_slice( $m[0], 0, 40 ) : [ $m[0] ];
		$w      = (int) ( $rule['window'] ?? 0 );
		foreach ( $starts as $s ) {
			$from  = $w ? max( 0, $s[1] - $w ) : 0;
			$part  = $w ? substr( $code, $from, strlen( $s[0] ) + 2 * $w ) : $code;
			$found = [ $s ];
			foreach ( $all as $re ) {
				$r = preg_match( $re, $part, $x, PREG_OFFSET_CAPTURE );
				if ( false === $r ) {
					$this->gave_up[] = $rule['id'];
				}
				if ( ! $r ) {
					continue 2;
				}
				$found[] = [ $x[0][0], $x[0][1] + $from ];
			}
			return true;
		}
		return false;
	}

	private function tokens( string $code ): array {
		$rules = $this->rules();
		$seen  = PhpCode::analyse( $code );
		$this->partial = $seen['stopped'];
		$lines = explode( "\n", $code );
		$at    = static function ( int $line ) use ( $lines ): string {
			return Text::clean( substr( trim( $lines[ $line - 1 ] ?? '' ), 0, 4000 ) );
		};
		$by = [];
		foreach ( $seen['hits'] as $h ) {
			$by[ $h['rule'] ][] = $h;
		}
		$hits = [];
		foreach ( $by as $id => $list ) {
			if ( isset( $rules[ $id ] ) ) {
				$items  = array_map( static fn( $h ) => [ 'line' => $h['line'], 'code' => $at( $h['line'] ), 'found' => $h['what'] ], array_slice( $list, 0, 5 ) );
				$hits[] = $this->make( $rules[ $id ], array_shift( $items ) + ( $items ? [ 'also' => $items ] : [] ) + ( count( $list ) > 5 ? [ 'places' => count( $list ) ] : [] ) );
			}
		}
		$model = Rules::data( 'scanner/analysis' );
		foreach ( [ 'AL-PHP-120' => 'obfuscation', 'AL-PHP-121' => 'webshell' ] as $id => $name ) {
			if ( ! isset( $rules[ $id ], $model[ $name ] ) ) {
				continue;
			}
			[ $points, $why ] = self::score( $model[ $name ], $seen['signs'] );
			$level            = null;
			foreach ( [ 'high', 'medium' ] as $l ) {
				if ( null === $level && isset( $model[ $name ][ $l ] ) && $points >= $model[ $name ][ $l ] ) {
					$level = $l;
				}
			}
			if ( $level ) {
				$line   = min( array_column( $why, 'line' ) ?: [ 1 ] );
				$hits[] = $this->make( [ 'severity' => $level ] + $rules[ $id ], [ 'line' => $line, 'code' => $at( $line ), 'points' => $points, 'signs' => $why ] );
			}
		}
		return $hits;
	}

	/** @return array{0:int,1:array} */
	private static function score( array $model, array $signs ): array {
		$sum = 0;
		$why = [];
		foreach ( $model['signs'] as $name => $s ) {
			if ( isset( $signs[ $name ] ) ) {
				$p     = (int) $s[0] * ( isset( $s[2] ) ? min( (int) $s[2], $signs[ $name ]['count'] ) : 1 );
				$sum  += $p;
				$why[] = [ 'line' => $signs[ $name ]['line'], 'sign' => (string) $s[1], 'points' => $p ];
			}
		}
		foreach ( $model['minus'] ?? [] as $name => $s ) {
			if ( isset( $signs[ $name ] ) ) {
				$sum  -= (int) $s[0];
				$why[] = [ 'line' => $signs[ $name ]['line'], 'sign' => (string) $s[1], 'points' => - (int) $s[0] ];
			}
		}
		return [ $sum, $why ];
	}

	private function make( array $rule, array $evidence ): array {
		return [
			'rule_id'        => $rule['id'],
			'rule_version'   => $rule['version'],
			'type'           => (string) ( $rule['type'] ?? 'malware' ),
			'title'          => $rule['title'],
			'severity'       => $rule['severity'],
			'confidence'     => $rule['confidence'],
			'method'         => (string) ( $rule['method'] ?? 'heuristic' ),
			'reason'         => (string) ( $rule['reason'] ?? '' ),
			'recommendation' => (string) ( $rule['recommendation'] ?? '' ),
			'limitation'     => (string) ( $rule['limitation'] ?? '' ),
			'evidence'       => $evidence,
		];
	}

	/** The scores repeat what a precise rule already said, so they step back then. */
	private static function tidy( array $hits ): array {
		$ids   = array_column( $hits, 'rule_id' );
		$exact = array_filter( $ids, static fn( $id ) => preg_match( '/^AL-PHP-1(?:0\d|1[0-5])$/', $id ) );
		// Three text rules see the direct form of what PhpCode follows through variables. One report is enough.
		$twice = array_intersect_key( [ 'AL-PHP-207' => 'AL-PHP-116', 'AL-PHP-204' => 'AL-PHP-117', 'AL-PHP-209' => 'AL-PHP-118' ], array_flip( $ids ) );
		return array_values( array_filter( $hits, static fn( $h ) => ( 'AL-PHP-120' !== $h['rule_id'] || ! $exact ) && ! in_array( $h['rule_id'], $twice, true ) ) );
	}
}
