<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 *
 * Runs before WordPress. No function of WordPress and no other class of ALASTOR may be used in this file, and it
 * must never define ABSPATH: many plugin files refuse to run because that constant is missing.
 */

namespace Alastor\Firewall;

if ( ! defined( 'ABSPATH' ) && ! defined( 'ALASTOR_EARLY' ) ) {
	return;
}

/**
 * Compares a request with the built-in rules, from a data file that ALASTOR keeps up to date.
 *
 * Two kinds of request are treated differently. Where WordPress starts anyway, only clear cases are refused here and
 * everything else is left to the normal firewall, which knows who is signed in. Where a program file is opened
 * directly, nobody else looks, so the result is kept here.
 */
final class EarlyCheck {

	public const LINE    = '<?php exit; ?>';
	private const LIMIT  = 10;
	private const WORK   = 1048576;
	private const VALUES = 2000;
	private const DEPTH  = 64;
	private const TIME   = 0.5;
	private const PIECE  = 32768;
	private const LAP    = 2048;
	private const SPOOL  = 524288;

	/** The same as in Engine. EarlyTest compares both. */
	private const PASSWORD = '/(?:^|[\[_-])(?:pwd|pass|pass[12]|password\w*|user_pass|passwd)\]?$/i';
	private const ACCOUNT  = '/^(?:\w*[_-])?(?:user|account|login|signin|signup|register|registration|customer|member|profile|auth|credentials|password)(?:[_-]?(?:data|form|info|details|fields|request|credentials))?\[/i';
	private const CONTENT  = [ 'query', 'body' ];

	/**
	 * Rules that also match when somebody quotes a line of code in a question. The rules for delays, files, data in error
	 * messages and conditions that are always true are not here: no ordinary query needs those.
	 */
	private const QUOTES = [ 'AL-FW-SQL-001' => 'sql', 'AL-FW-SQL-006' => 'sql', 'AL-FW-SQL-008' => 'sql', 'AL-FW-CMD-003' => 'php' ];
	/** Points of quoted code in one request, however many lines it is. */
	public const QUOTE   = 4;

	/** Words that can go on after a value in SQL. */
	private const SQL_WORDS = 'and|or|xor|not|union|except|intersect|from|where|as|on|is|in|like|rlike|regexp|between|div|mod|collate|sounds|escape|order|group|having|limit|offset|into|for|procedure|join|inner|cross|natural|left|right|using|when|then|else|end|case|window|lock|values|set|with|over|partition|separator|against|member|fetch|returning|glob|ilike';
	/** Words that cannot stand in a row of three words of a sentence without SQL reading them as its own. */
	private const SQL_JOINS = 'and|or|xor|not|union|except|intersect|from|where|as|on|is|in|by|with|for|left|right|outer|straight|lateral|use|force|ignore|partition|procedure|window|fetch|returning|member|like|ilike|rlike|regexp|glob|match|similar|between|div|mod|collate|sounds|escape|order|group|having|limit|offset|into|join|inner|cross|natural|using|when|then|else|end|case|values|set|zone|null|true|false|unknown|distinct|all|rollup|update|select|insert|delete|drop|truncate|create|grant|binary|interval|exists|rows|row|share|asc|desc';
	/** A list, a form or an object packed into one field. A plugin takes it apart, so its parts stand alone. */
	private const PACKED = '~^\s*(?:\{.*\}|\[.*\]|"[^"]*"|[abcdios]:\d+[:;].*|<\?xml\b.*|[\w.\[\]-]+=.*)\s*$|&[\w.\[\]-]+=~si';
	/** One piece of PHP code. A closing tag inside a text of the code does not end it, and code with an open text is no match. */
	private const PHP_PART = '~<\?(?:php\b|=)?((?:\'[^\']*\'|"[^"]*"|\?(?!>)|[^\'"?])*+)(?:\?>|$)~s';
	/** Nobody needs these to ask about an ordinary line: passwords and keys, tables of the database itself, files, delays. */
	private const SECRETS = '~user_pass|\bpassw(?:or)?d\b\s*(?:,|\)|=|from\b)|activation_key|session_token|information_schema|performance_schema|load_file|outfile|dumpfile|sleep\s*\(|benchmark\s*\(|@@|\bdb_(?:user|name|host|password)\b|dbpassword|_(?:key|salt)\b~';
	/** Functions of PHP that only calculate or show something. */
	private const SHOWS = 'array count sizeof printf sprintf number_format round floor ceil min max abs intval floatval strval date gmdate time strtotime trim ltrim rtrim substr strlen strpos str_replace str_contains str_starts_with str_ends_with ucfirst ucwords lcfirst strtolower strtoupper implode explode join nl2br htmlspecialchars htmlentities strip_tags is_array is_string is_numeric in_array array_keys array_values array_merge array_slice array_reverse mb_substr mb_strlen urlencode rawurlencode define defined function_exists class_exists';
	/** Words of PHP that can stand before a bracket. */
	private const WORDS = 'if elseif while for foreach switch match catch function fn list isset empty unset echo print return exit die and or xor';
	/** Functions of WordPress that show a page or read what a page shows. A function that is not named here counts as unknown. */
	private const TAGS = '(?:the|is|has|have|esc)_\w+|(?:get_)?(?:header|footer|sidebar|search_form|bloginfo)|get_(?:the_\w+|template_part|posts?|pages?|page_\w+|post_\w+|permalink|terms?|term_\w+|categor\w+|cat_\w+|tags?|tag_link|taxonom\w+|object_taxonomies|comments_\w+|template_directory\w*|stylesheet\w*|theme_file_ur[il]|theme_mod|queried_\w+|search_\w+|option|site_url|home_url|locale|custom_logo|avatar|day_link|month_link|year_link|post_meta|current_blog_id)|wp_(?:nav_menu|head|footer|body_open|title|list_\w+|link_pages|page_menu|tag_cloud|reset_postdata|reset_query|trim_words|kses_post|date|enqueue_(?:style|script)|get_(?:attachment_\w+|post_\w+|nav_menu\w*|current_user|document_title|archives|theme)|query|term_query)|body_class|post_class|comment_class|language_attributes|dynamic_sidebar|single_\w+_title|(?:next|previous)_posts?_link|posts_nav_link|paginate_links|comments_template|comments_open|comment_form|current_user_can|do_shortcode|add_(?:action|filter|shortcode|theme_support|image_size)|home_url|site_url|admin_url|absint|_e|_x|_n|__|number_format_i18n|date_i18n|human_time_diff|selected|checked|setup_postdata|sanitize_(?:text_field|title)|shortcode_atts';
	/** Places of WordPress where own code usually only changes how a page looks. */
	private const HOOKS = 'init|wp|wp_head|wp_footer|wp_body_open|wp_enqueue_scripts|template_redirect|after_setup_theme|widgets_init|the_\w+|get_the_\w+|excerpt_\w+|body_class|post_class|(?:wp_)?nav_menu_\w+|comment_form\w*|widget_\w+|loop_\w+|woocommerce_(?:before|after)_\w+';

	/** Files in the main folder that load WordPress themselves. */
	private const ENTRY = '~^(?:(?:index|xmlrpc|wp-login|wp-cron|wp-comments-post|wp-signup|wp-activate|wp-trackback|wp-mail|wp-links-opml|wp-blog-header|wp-load)\.php$|wp-admin/(?!load-(?:scripts|styles)\.php$))~';

	private array $values = [];
	private bool $partial = false;

	private function __construct( private array $d, private array $in ) {}

	public static function run( array $data, string $script, string $dir ): void {
		$test = $_SERVER['HTTP_X_ALASTOR_EARLY'] ?? ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The firewall has to see the request as it came. Cleaning it first would hide an attack, and WordPress has not started here.
		if ( is_string( $test ) && '' !== $test && hash_equals( (string) $data['token'], $test ) && ! headers_sent() ) {
			header( 'X-Alastor-Early: running' );
		}
		if ( 'off' === $data['mode'] || ! preg_match( '~^(?:[^/]+$|wp-admin/|wp-includes/|' . preg_quote( (string) $data['content'], '~' ) . '/)~', $script ) ) {
			return; // Programs in other folders do not belong to WordPress.
		}
		$entry = 1 === preg_match( self::ENTRY, $script );
		if ( $entry && ( 'xmlrpc.php' === $script || self::wait( $_SERVER, $_GET, $_COOKIE ) || array_intersect_key( $_COOKIE, array_flip( $data['cookies'] ) ) ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Every request is looked at, also from visitors without a nonce. Nothing is changed with it.
			return;
		}
		$in      = self::current( $data );
		$verdict = self::verdict( $data, $in );
		if ( 'allowed' === $verdict['action'] || ( $entry && 'blocked' !== $verdict['action'] ) || self::disabled( $data ) ) {
			return;
		}
		if ( 'blocked' === $verdict['action'] && ! $entry && self::known( $data, $_COOKIE ) ) {
			$verdict['action'] = 'monitored'; // Somebody who works on this site.
		}
		$row = self::row( $data, $in, $verdict );
		if ( 'blocked' === $verdict['action'] ) {
			self::keep( $dir, $row );
			self::refuse( $data, $row['ref'] );
		}
		register_shutdown_function( static function () use ( $dir, $row ): void {
			if ( ! class_exists( Guard::class, false ) ) { // The file has loaded WordPress after all, and the normal firewall has looked.
				self::keep( $dir, $row );
			}
		} );
	}

	/** Requests that only WordPress can judge: a sign-in, a signature, a recovery link, a shop key, a test by ALASTOR. */
	public static function wait( array $server, array $query, array $cookies ): bool {
		if ( ! empty( $server['HTTP_AUTHORIZATION'] ) || ! empty( $server['REDIRECT_HTTP_AUTHORIZATION'] ) || ! empty( $server['PHP_AUTH_USER'] ) || ! empty( $server['HTTP_X_ALASTOR_CHECK'] )
			|| isset( $query['alastor_recovery'] ) || isset( $query['alastor_helper'] ) || isset( $query['consumer_key'] ) || isset( $query['signature'] ) ) {
			return true;
		}
		foreach ( array_keys( $cookies ) as $name ) {
			if ( str_starts_with( (string) $name, 'wordpress_' ) || in_array( $name, [ 'alastor_recovery', 'alastor_helper' ], true ) ) {
				return true;
			}
		}
		return false;
	}

	/** A real sign-in of somebody who may write posts. The secret part of the cookie must fit one that WordPress has given out. */
	public static function known( array $data, array $cookies ): bool {
		foreach ( array_intersect_key( $cookies, array_flip( $data['cookies'] ) ) as $value ) {
			if ( null === $data['sessions'] ) {
				return true; // WordPress keeps its sign-ins somewhere else, so nobody can tell here.
			}
			$token = is_string( $value ) ? ( explode( '|', $value )[2] ?? '' ) : '';
			if ( '' !== $token && ( $data['sessions'][ hash( 'sha256', $token ) ] ?? 0 ) > time() ) {
				return true;
			}
		}
		return false;
	}

	/** True when wp-config.php mentions one of the off switches, or cannot be read. Read only before something would happen. */
	private static function disabled( array $data ): bool {
		$text = is_file( (string) $data['config'] ) ? file_get_contents( $data['config'] ) : false;
		return false === $text || str_contains( $text, 'ALASTOR_DISABLE' ) || str_contains( $text, 'ALASTOR_FIREWALL_DISABLE' );
	}

	/** The request as plain data: ip, method, path, query, body, cookies, headers, files, raw. */
	private static function current( array $data ): array {
		$headers = [];
		foreach ( [ 'user-agent', 'referer', 'x-forwarded-for', 'x-forwarded-host', 'x-api-version', 'accept-language' ] as $name ) {
			$headers[ $name ] = $_SERVER[ 'HTTP_' . strtoupper( strtr( $name, '-', '_' ) ) ] ?? ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The firewall has to see the request as it came. Cleaning it first would hide an attack, and WordPress has not started here.
		}
		$in   = [ 'ip' => self::client( $data ), 'method' => $_SERVER['REQUEST_METHOD'] ?? 'GET', 'uri' => $_SERVER['REQUEST_URI'] ?? '/', 'query' => $_GET, 'body' => $_POST, 'cookies' => $_COOKIE, 'headers' => $headers, 'files' => $_FILES, 'raw' => '', 'type' => (string) ( $_SERVER['CONTENT_TYPE'] ?? '' ) ]; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing -- The firewall has to see the request as it came. Cleaning it first would hide an attack, and WordPress has not started here. Every request is looked at, also from visitors without a nonce. Nothing is changed with it.
		$form = str_starts_with( strtolower( $in['type'] ), 'multipart/' );
		if ( ! $_POST && ! $form && ! in_array( strtoupper( $in['method'] ), [ 'GET', 'HEAD', 'OPTIONS' ], true ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Every request is looked at, also from visitors without a nonce. Nothing is changed with it.
			$in['raw'] = (string) file_get_contents( 'php://input', false, null, 0, self::WORK + 1 );
		}
		return $in;
	}

	/**
	 * What follows from the lists and the rules. Changes nothing, so the tests can compare it with the normal firewall.
	 *
	 * @param array $in ip, method, uri, and optional query, body, cookies, headers, files, raw, type.
	 * @return array{action:string,score:int,matches:array,partial:bool}
	 */
	public static function verdict( array $data, array $in ): array {
		$ip   = (string) ( $in['ip'] ?? '' );
		$list = self::listed( $data, $ip );
		$safe = ( $data['owners'][ $ip ] ?? 0 ) > time();
		$one  = static fn( array $hit ): array => [ 'action' => 'blocked', 'score' => self::LIMIT, 'matches' => [ $hit + [ 'severity' => 'medium', 'score' => self::LIMIT, 'where' => 'request', 'field' => '', 'value' => '', 'mode' => 'block' ] ], 'partial' => false ];
		if ( 'allow' === $list ) {
			return [ 'action' => 'allowed', 'score' => 0, 'matches' => [], 'partial' => false ];
		}
		if ( ! $safe && 'block' === $list ) {
			return $one( [ 'id' => 'AL-FW-LIST', 'title' => $data['texts']['list'], 'category' => 'address' ] );
		}
		if ( ! $safe && ( $data['bans'][ $ip ] ?? 0 ) > time() ) {
			return $one( [ 'id' => 'AL-FW-BAN', 'title' => $data['texts']['ban'], 'category' => 'address' ] );
		}
		$me      = new self( $data, $in );
		$matches = $me->inspect();
		$total   = 0;
		$block   = 0;
		$quoted  = false;
		foreach ( $matches as $i => $m ) {
			if ( ! empty( $m['quote'] ) ) { // As in Engine::decide().
				$m['score']   = $quoted ? 0 : self::QUOTE;
				$matches[ $i ] = $m;
				$quoted       = true;
			}
			$total += $m['score'];
			$block += 'block' === $m['mode'] ? $m['score'] : 0;
		}
		usort( $matches, static fn( $a, $b ) => $b['score'] <=> $a['score'] );
		$action = ! $matches ? 'allowed' : ( $block >= self::LIMIT && ! $safe ? 'blocked' : ( $total >= self::LIMIT ? 'monitored' : 'noted' ) );
		return [ 'action' => $action, 'score' => $total, 'matches' => $matches, 'partial' => $me->partial ];
	}

	private function inspect(): array {
		$this->read();
		$by = [];
		foreach ( $this->d['rules'] as $rule ) {
			foreach ( $rule['targets'] as $target ) {
				$by[ $target ][] = $rule;
			}
		}
		$hits = [];
		$end  = microtime( true ) + self::TIME;
		foreach ( $this->pieces() as [ $target, $name, $raw ] ) {
			if ( empty( $by[ $target ] ) ) {
				continue;
			}
			if ( microtime( true ) > $end ) {
				$this->partial = true;
				break;
			}
			if ( 'body' === $target && preg_match( self::PASSWORD, $name ) && ( ! str_contains( $name, '[' ) || preg_match( self::ACCOUNT, $name ) ) ) {
				$raw = null; // A password is never compared.
			}
			$plain = null === $raw || self::is_plain( $raw );
			$text  = $plain ? strtolower( (string) $raw ) : self::normal( $raw );
			foreach ( null === $raw ? [] : $by[ $target ] as $rule ) {
				$named = isset( $rule['name'] );
				if ( ( isset( $hits[ $rule['id'] ] ) && empty( $hits[ $rule['id'] ]['quote'] ) ) || ( $named && ! preg_match( $rule['name'], $name ) ) || ( $plain && ! $named && ! in_array( $target, [ 'method', 'path', 'header', 'file_name' ], true ) ) ) {
					continue;
				}
				if ( isset( $rule['regex'] ) ? preg_match( $rule['regex'], ! empty( $rule['raw'] ) ? $raw : $text ) : $named ) {
					$quote = 'body' === $target && '(text)' !== $name && ! $this->partial && empty( $rule['strict'] ) && self::quotes( $rule['id'], $raw, $text );
					if ( ! $quote || ! isset( $hits[ $rule['id'] ] ) ) {
						$hits[ $rule['id'] ] = self::hit( $rule, $target, $name, (int) ( $rule['scores'][ "$target:$name" ] ?? $rule['scores'][ $target ] ?? $rule['score'] ) ) + ( $quote ? [ 'quote' => true ] : [] );
					}
				}
			}
			if ( in_array( $target, self::CONTENT, true ) && preg_match( '/[<\'"(;]/', $name ) ) {
				$label = self::normal( $name );
				foreach ( $by[ $target ] as $rule ) {
					if ( ! isset( $rule['name'] ) && empty( $rule['raw'] ) && ( ! isset( $hits[ $rule['id'] ] ) || ! empty( $hits[ $rule['id'] ]['quote'] ) ) && preg_match( $rule['regex'], $label ) ) {
						$hits[ $rule['id'] ] = self::hit( $rule, $target, '(field name)', (int) $rule['score'] );
					}
				}
			}
		}
		foreach ( $by['file_content'] ?? [] as $rule ) {
			foreach ( $this->files() as [ $field, , $tmp ] ) {
				if ( isset( $hits[ $rule['id'] ] ) || '' === $tmp || ! is_file( $tmp ) || ! is_readable( $tmp ) ) {
					continue;
				}
				$size = (int) filesize( $tmp );
				$text = (string) file_get_contents( $tmp, false, null, 0, 131072 ) . ( $size > 131072 ? (string) file_get_contents( $tmp, false, null, max( 131072, $size - 32768 ) ) : '' );
				if ( preg_match( $rule['regex'], $text ) ) {
					$hits[ $rule['id'] ] = self::hit( $rule, 'file', $field, (int) $rule['score'] );
				}
			}
		}
		if ( $this->partial ) {
			// No points, as in the normal firewall: only a note that a part was not compared.
			$hits['AL-FW-PART'] = self::hit( [ 'id' => 'AL-FW-PART', 'title' => $this->d['texts']['part'], 'category' => 'size', 'severity' => 'info', 'mode' => 'monitor' ], 'request', '', 0 );
		}
		$path = $this->path();
		return array_values( array_filter( $hits, fn( $h ) => ! $this->excepted( $path, $h ) ) );
	}

	/** The text itself is not kept: here nothing could remove passwords from it. */
	private static function hit( array $rule, string $where, string $field, int $score ): array {
		return [ 'id' => $rule['id'], 'title' => $rule['title'], 'category' => $rule['category'], 'severity' => $rule['severity'], 'score' => $score, 'where' => $where, 'field' => $field, 'value' => '', 'mode' => $rule['mode'] ];
	}

	private function excepted( string $path, array $hit ): bool {
		foreach ( $this->d['exceptions'] as [ $rule, $wanted, $field, $until ] ) {
			if ( $rule === $hit['id'] && ( ! $until || $until > time() ) && ( '' === $field || $field === $hit['field'] )
				&& ( str_ends_with( $wanted, '*' ) ? str_starts_with( $path, substr( $wanted, 0, -1 ) ) : rtrim( $path, '/' ) === rtrim( $wanted, '/' ) ) ) {
				return true;
			}
		}
		return false;
	}

	private function raw_path(): string {
		$path = (string) preg_replace( '~^https?://[^/]*~i', '', explode( '?', (string) ( $this->in['uri'] ?? '/' ), 2 )[0] );
		$home = (string) $this->d['home'];
		$path = '' !== $home && str_starts_with( $path, $home . '/' ) ? substr( $path, strlen( $home ) ) : $path;
		return '/' . ltrim( substr( $path, 0, 4096 ), '/' );
	}

	private function path(): string {
		return '/' . ltrim( rawurldecode( $this->raw_path() ), '/' );
	}

	private function files(): array {
		$out = [];
		$add = static function ( string $field, mixed $name, mixed $tmp ) use ( &$add, &$out ): void {
			if ( is_array( $name ) ) {
				foreach ( $name as $key => $one ) {
					$add( $field, $one, is_array( $tmp ) ? ( $tmp[ $key ] ?? '' ) : '' );
				}
			} elseif ( '' !== (string) $name && count( $out ) < 50 ) {
				$out[] = [ $field, (string) $name, (string) $tmp ];
			}
		};
		foreach ( (array) ( $this->in['files'] ?? [] ) as $field => $file ) {
			$add( (string) $field, $file['name'] ?? '', $file['tmp_name'] ?? '' );
		}
		return $out;
	}

	private function read(): void {
		$body = (array) ( $this->in['body'] ?? [] );
		$raw  = (string) ( $this->in['raw'] ?? '' );
		if ( '' !== $raw ) {
			$type = strtolower( (string) ( $this->in['type'] ?? '' ) );
			$one  = ltrim( substr( $raw, 0, 64 ) )[0] ?? '';
			if ( strlen( $raw ) > self::WORK ) {
				$this->partial = true;
				$raw           = substr( $raw, 0, self::WORK );
			} elseif ( str_contains( $type, 'json' ) || '{' === $one || '[' === $one ) {
				$json = substr_count( $raw, '[' ) + substr_count( $raw, '{' ) + substr_count( $raw, ',' ) <= 20000 ? json_decode( $raw, true ) : null;
				$body = is_array( $json ) ? $json : [];
				$raw  = is_array( $json ) ? '' : $raw;
			} elseif ( str_contains( $type, 'x-www-form-urlencoded' ) ) {
				parse_str( $raw, $body );
				$raw = '';
			}
		}
		$this->values = [ [ 'path', '', $this->raw_path() ], [ 'method', '', strtoupper( substr( (string) ( $this->in['method'] ?? 'GET' ), 0, 20 ) ) ] ];
		foreach ( [ 'query' => (array) ( $this->in['query'] ?? [] ), 'body' => $body, 'cookie' => (array) ( $this->in['cookies'] ?? [] ) ] as $target => $values ) {
			$left = self::VALUES;
			$this->flatten( $target, $values, '', $left );
		}
		foreach ( (array) ( $this->in['headers'] ?? [] ) as $name => $value ) {
			if ( is_string( $value ) && '' !== $value ) {
				$this->values[] = [ 'header', $name, substr( $value, 0, 2048 ) ];
			}
		}
		if ( '' !== $raw ) {
			$this->values[] = [ 'body', '(text)', $raw ];
		}
		foreach ( $this->files() as [ $field, $name ] ) {
			$this->values[] = [ 'file_name', $field, substr( $name, -512 ) ];
		}
		usort( $this->values, static fn( $a, $b ) => strlen( $a[2] ) <=> strlen( $b[2] ) ); // Long ones cannot use up the time of the short ones.
	}

	private function flatten( string $target, array $data, string $prefix, int &$left, int $depth = 0 ): void {
		foreach ( $data as $key => $value ) {
			if ( $left <= 0 || $depth > self::DEPTH ) {
				$this->partial = true;
				return;
			}
			--$left;
			$key  = is_int( $key ) && '' !== $prefix ? '*' : substr( (string) $key, 0, 200 );
			$name = '' === $prefix ? $key : $prefix . '[' . $key . ']';
			if ( is_array( $value ) ) {
				$this->flatten( $target, $value, $name, $left, $depth + 1 );
			} elseif ( is_string( $value ) || is_int( $value ) || is_float( $value ) ) {
				$this->values[] = [ $target, substr( $name, 0, 300 ), (string) $value ];
			}
		}
	}

	private function pieces(): \Generator {
		$left = self::WORK;
		foreach ( $this->values as $v ) {
			for ( $at = 0, $size = strlen( $v[2] ); 0 === $at || $at + self::LAP < $size; $at += self::PIECE - self::LAP ) {
				if ( $left < 0 ) {
					$this->partial = true;
					return;
				}
				$left -= min( $size, self::PIECE );
				yield $size <= self::PIECE ? $v : [ $v[0], $v[1], ( $at ? '. ' : '' ) . substr( $v[2], $at, self::PIECE ) ];
				if ( $at + self::PIECE >= $size ) {
					break;
				}
			}
		}
	}

	/** The same as Text::normal(). */
	private static function normal( string $t ): string {
		for ( $i = 0; $i < 3 && str_contains( $t, '%' ); $i++ ) {
			$next = rawurldecode( (string) preg_replace( '/%u00([0-9a-f]{2})/i', '%$1', $t ) );
			if ( $next === $t ) {
				break;
			}
			$t = $next;
		}
		if ( str_contains( $t, '&' ) ) {
			$t = html_entity_decode( (string) preg_replace( '/&(tab|newline);/i', '', $t ), ENT_QUOTES | ENT_HTML5, 'UTF-8' );
		}
		$t = str_replace( [ "\xc0\xae", "\xc0\xaf", "\xc1\x9c" ], [ '.', '/', '\\' ], $t );
		$t = (string) preg_replace( '/[\x00-\x08\x0e-\x1f\x7f]+/', '', $t );
		if ( str_contains( $t, '/*' ) ) {
			$t = (string) preg_replace( '~/\*!\d*(.{0,500}?)\*/~s', ' $1 ', $t );
			$t = (string) preg_replace( '~/\*.{0,500}?\*/~s', ' ', $t );
		}
		return strtolower( (string) preg_replace( '/\s+/', ' ', $t ) );
	}

	/** The same as Text::is_plain(). */
	private static function is_plain( string $raw ): bool {
		return ! preg_match( '/[^\w .,@:+-]|\.\.|select|script:|^\s*Tzo|administrator/i', $raw );
	}

	/* ------------------------------------------------ quoted code in a normal text */

	/**
	 * True for normal sentences that quote a harmless line of code, such as a question in a contact form. The normal
	 * firewall asks here too. The text is read twice, as it was sent and without disguises, and both must be harmless.
	 * What is too long, cut or disguised is never a quote.
	 *
	 * @param string $id   Rule that has matched.
	 * @param string $raw  The whole value as it was sent.
	 * @param string $text The same value from normal().
	 */
	public static function quotes( string $id, string $raw, string $text ): bool {
		$kind = self::QUOTES[ $id ] ?? '';
		$size = strlen( $raw );
		if ( '' === $kind || $size < 40 || $size > 8000 || str_starts_with( $raw, '. ' ) || ! preg_match( '//u', $raw )
			|| preg_match( '~[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|/\*|%(?:[0-7][0-9a-f]|u[0-9a-f]{4})~i', $raw ) || str_contains( $text, '/*' ) || preg_match( self::PACKED, $raw ) || preg_match( self::PACKED, $text ) ) {
			return false;
		}
		$plain = strtolower( (string) preg_replace( '/\s+/', ' ', $raw ) );
		$prose = 'php' === $kind ? (string) preg_replace( self::PHP_PART, ' | ', $plain ) : $plain;
		if ( preg_match( self::SECRETS, $plain ) || preg_match( self::SECRETS, $text ) || ! self::sentences( $prose ) ) {
			return false;
		}
		return 'php' === $kind ? ( ! str_contains( $plain, '<?' ) || self::shows( $plain ) ) && self::shows( $text ) : self::stays_text( $plain ) && self::stays_text( $text );
	}

	/** At least five words, three of them in a row, or a row of letters in a script that puts no spaces between words. */
	private static function sentences( string $text ): bool {
		$word = '(?<![^\s"(>])\p{L}[\p{L}\p{M}\'\x{2019}-]*(?=[\s.,:;?!)"]|$)';
		return 1 === preg_match( '/[\p{Han}\p{Hiragana}\p{Katakana}\p{Thai}\p{Lao}\p{Khmer}\p{Myanmar}]{6}/u', $text )
			|| ( preg_match_all( "/$word/u", $text ) >= 5 && 1 === preg_match( "/$word\\s$word\\s$word/u", $text ) );
	}

	/**
	 * SQL: true when the text stays a text, or only breaks the query, wherever a weak plugin puts it.
	 *
	 * Without quotes around it, three words in a row before the code are no valid SQL, so the whole query fails. What SQL
	 * itself reads as a text in quotes is no such row. Inside quotes, code can start only behind a quote sign that ends
	 * the text. What comes first there decides: when SQL cannot go on with it, the query fails too.
	 */
	private static function stays_text( string $t ): bool {
		// A sign that cuts off the rest of a query belongs to an attack. A quote behind a backslash can be read in two ways.
		if ( preg_match( '~(?:--|\#)[\s\'"-]*$|--\s*-|\\\\(?:[\'"\x60\\\\]|$)~', $t ) ) {
			return false;
		}
		$bare = (string) preg_replace( '~\'(?:[^\']|\'\')*+(?:\'|$)|"(?:[^"]|"")*+(?:"|$)|\x60[^\x60]*+(?:\x60|$)~', ' | ', $t );
		$head = preg_split( '~;|\#|--|\(|\bunion\b|\bselect\b~', $bare, 2 )[0];
		$next = substr( $bare, strlen( $head ), 6 );
		$word = '(?<![^\s">])(?!(?:' . self::SQL_JOINS . ')\b)[a-z\x80-\xff][a-z\x80-\xff-]*';
		$row  = "/$word\\s$word\\s$word(?![\\w(.=])/";
		if ( ! preg_match( $row, $head ) && ! preg_match( "/$word\\s$word\\s+\\|/", $head ) && preg_match( '~;|\bselect\b|\bunion\b~', $bare )
			&& ! ( preg_match( '/^[^\x00-\x7f]{18}/', $head ) && ! in_array( $next[0] ?? '', [ 'u', ';' ], true ) )
			&& ! ( preg_match( '/^\s*select\s/', $bare ) && preg_match( $row, preg_split( '~;|\#|--~', $bare, 2 )[0] ) ) ) {
			return false;
		}
		// Read twice for "can't": as SQL reads it, and as a person means it.
		$means = (string) preg_replace( "/(?<=[a-z])'(?=[a-z])/", '', $t );
		foreach ( [ [ "'", $t ], [ "'", $means ], [ '"', $t ], [ '`', $t ] ] as [ $q, $read ] ) {
			if ( ! preg_match( "~^(?:[^$q]|$q$q)*+$q([^$q]*)($q.*)?$~s", $read, $out ) ) { // Two of them stand for the sign itself.
				continue;
			}
			$name = '(?!(?:' . self::SQL_WORDS . ')\b)[a-z0-9_]';
			$dead = '(?:select|insert|update|delete|drop|truncate|create|alter|grant|show|describe)\s|\d+(?![a-z0-9_$\x80-\xff])|' . $name . '[a-z0-9_]*\s*(?:$|[:?!]|\s' . $name . ')';
			if ( ! preg_match( "/^\\s*(?:$dead)/", $out[1] ) && ! ( isset( $out[2] ) && preg_match( '/^(?=.*%)%?[a-z0-9_]*%?$/', $out[1] ) && 1 === substr_count( $out[2], $q ) ) ) {
				return false;
			}
		}
		return true;
	}

	/** PHP: true when all code in the text only shows something. It reads no request, builds no names and changes nothing. */
	private static function shows( string $t ): bool {
		if ( ! preg_match_all( self::PHP_PART, $t, $m ) || count( $m[0] ) !== substr_count( $t, '<?' ) || preg_match( '/\$_[a-z]|\$globals|\bphp:|\.\./', $t ) ) {
			return false;
		}
		$code = implode( ' ; ', $m[1] );
		// Names that are put together, calls of a variable, text that runs as a command, other files, and objects of PHP itself.
		if ( strlen( $code ) > 600 || preg_match( '~\$\$|\$\{|\{\$|\x60|[\])}\'"]\s*\(|\\\\|[\'"]\s*\.\s*[\'"]|<<<|<\?|(?<!:)//|\#|::|->\s*[\$\{]|\$\w+\s*\(|\b(?:ev[a]l|include|require|include_once|require_once|goto|declare|namespace|use|extends|__halt_compiler)\b|\bnew\s+(?!wp_(?:query|term_query|user_query|comment_query)\b)~', $code ) ) {
			return false;
		}
		// Objects and lists of WordPress itself, and data of its users. What a text calls back, or loads, needs a plain and harmless name.
		if ( preg_match( '~\|>|\bwhile\s*\(\s*(?:true|\d)|\bfor\s*\([^;]*;\s*;|\$(?:wp(?!_query\b)\w*|shortcode_tags|authordata|userdata)\b|->\s*data\b|[\'"=](?:shop_order\w*|private|draft|pending|future|trash|any)\b|->\s*(?!(?:have_posts|the_post|get_(?:title|name|price\w*|permalink|id))\s*\()\w+\s*\(|(?:callback|_cb)[\'"]?\s*=>?\s*(?!false\b|null\b|\'\'|"")~', $code )
			|| preg_match( '~\b(?:get_option|(?:get_)?the_author_meta|get_theme_mod)\s*\((?!\s*([\'"])(?!\w*(?:pass|secret|token|key|salt|auth|licen|cred|smtp|mail|cron|session|api))\w+\1\s*[,)])~', $code )
			|| preg_match( '~\bdo_shortcode\s*\((?!\s*([\'"])\[[\w-]+(?:\s[^\[\]]*)?\]\1\s*\))~', $code )
			|| preg_match( '~\b(?:get_template_part|(?:get_)?(?:header|footer|sidebar|search_form)|comments_template|comment_form|wp_(?:nav_menu|page_menu|list_\w+))\s*\((?!(?:\s|array\s*\(|[\[\]),]|=>|\d+|(?:true|false|null)\b|get_post_(?:type|format)\s*\(|\'[^\'$]*\'|"[^"$]*")*+(?:;|$))~', $code )
			|| preg_match( '~\bdefine\s*\((?!\s*[\'"]wp_(?:debug|memory|max_memory|post_revisions))~', $code ) || ( str_contains( $code, 'wp_enqueue_' ) && str_contains( $code, '://' ) ) ) {
			return false;
		}
		// Own functions of the text, when they stand there without a condition. PHP does not start with a second one of the same name.
		$free = preg_split( '~\b(?:if|else|while|for|foreach|switch|return|exit|die|try|do|match|class|trait|interface|enum)\b~', $code, 2 )[0];
		$own  = preg_match_all( '~\bfunction\s+(\w+)\s*\(~', $free, $m ) ? $m[1] : [];
		preg_match_all( '~\badd_(?:action|filter|shortcode)\b(?:\s*\(\s*[\'"]([\w-]+)[\'"]\s*,\s*(?:[\'"](\w+)[\'"]|function\b|fn\b))?~', $code, $adds, PREG_SET_ORDER );
		foreach ( $adds as $add ) {
			if ( ! isset( $add[1] ) || ( ! str_starts_with( $add[0], 'add_shortcode' ) && ! preg_match( '/^(?:' . self::HOOKS . ')$/', $add[1] ) ) || ( isset( $add[2] ) && ! in_array( $add[2], $own, true ) ) ) {
				return false;
			}
		}
		// Texts of the code call nothing by themselves. The code itself may call only what is known.
		preg_match_all( '~(?<![\w$])([a-z_]\w*)\s*\(~', (string) preg_replace( '~\'[^\']*\'|"[^"]*"|(?<!-)->\s*\w+~', "''", $code ), $calls );
		$fine = explode( ' ', self::SHOWS . ' ' . self::WORDS );
		foreach ( $calls[1] as $name ) {
			if ( ! in_array( $name, $fine, true ) && ( ( ! in_array( $name, $own, true ) && ! preg_match( '/^(?:' . self::TAGS . ')$/', $name ) ) || ( function_exists( $name ) && ( new \ReflectionFunction( $name ) )->isInternal() ) ) ) {
				return false;
			}
		}
		return true;
	}

	/** Address of the visitor, by the same rules as Ip::client(). */
	private static function client( array $data ): string {
		$remote = self::ip( (string) ( $_SERVER['REMOTE_ADDR'] ?? '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Only an IP address passes the check in ip().
		if ( '' === $remote || ! $data['proxies'] || ! self::in_any( $remote, $data['proxies'] ) ) {
			return $remote;
		}
		$raw = (string) ( $_SERVER[ $data['proxy_header'] ] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Taken apart below; only IP addresses are used.
		foreach ( array_reverse( array_map( 'trim', explode( ',', substr( $raw, -2000 ) ) ) ) as $hop ) {
			$ip = self::ip( $hop );
			if ( '' === $ip ) {
				break;
			}
			if ( ! self::in_any( $ip, $data['proxies'] ) ) {
				return $ip;
			}
		}
		return $remote;
	}

	private static function ip( string $ip ): string {
		$ip = trim( $ip );
		if ( preg_match( '/^(\d+\.\d+\.\d+\.\d+):\d+$/', $ip, $m ) || preg_match( '/^\[([0-9a-f:.]+)\](?::\d+)?$/i', $ip, $m ) ) {
			$ip = $m[1];
		}
		$bin = filter_var( $ip, FILTER_VALIDATE_IP ) ? (string) inet_pton( $ip ) : '';
		if ( 16 === strlen( $bin ) && str_starts_with( $bin, "\0\0\0\0\0\0\0\0\0\0\xff\xff" ) ) {
			$bin = substr( $bin, 12 );
		}
		return '' === $bin ? '' : (string) inet_ntop( $bin );
	}

	private static function net( string $bin, int $bits ): string {
		$out = substr( $bin, 0, intdiv( $bits, 8 ) );
		if ( $bits % 8 ) {
			$out .= chr( ord( $bin[ intdiv( $bits, 8 ) ] ) & ( 0xff << ( 8 - $bits % 8 ) & 0xff ) );
		}
		return bin2hex( str_pad( $out, strlen( $bin ), "\0" ) );
	}

	private static function in_any( string $ip, array $ranges ): bool {
		$a = (string) inet_pton( $ip );
		foreach ( $ranges as $range ) {
			[ $net, $bits ] = array_pad( explode( '/', trim( (string) $range ), 2 ), 2, null );
			$b              = filter_var( $net, FILTER_VALIDATE_IP ) ? (string) inet_pton( self::ip( $net ) ) : '';
			$bits           = null === $bits ? strlen( $b ) * 8 : min( (int) $bits, strlen( $b ) * 8 );
			if ( '' !== $b && strlen( $a ) === strlen( $b ) && self::net( $a, $bits ) === self::net( $b, $bits ) ) {
				return true;
			}
		}
		return false;
	}

	/** 'allow', 'block' or ''. The lists have the form that Lists writes. */
	private static function listed( array $data, string $ip ): string {
		$bin = '' === $ip ? '' : (string) inet_pton( $ip );
		foreach ( '' === $bin ? [] : [ 'allow', 'block' ] as $kind ) {
			foreach ( $data['lists'][ $kind ] ?? [] as $key => $nets ) {
				[ $family, $bits ] = explode( '-', (string) $key );
				$until             = strlen( $bin ) === ( '6' === $family ? 16 : 4 ) ? ( $nets[ self::net( $bin, (int) $bits ) ] ?? null ) : null;
				if ( null !== $until && ( 0 === $until || $until > time() ) ) {
					return $kind;
				}
			}
		}
		return '';
	}

	/** One entry for the request list. "same" joins repeated requests of ten minutes, as in Log. */
	private static function row( array $data, array $in, array $verdict ): array {
		$path = ( new self( $data, $in ) )->path();
		$same = hash_hmac( 'md5', implode( '|', [ $in['ip'], $verdict['matches'][0]['id'], $path, $verdict['action'], intdiv( time(), 600 ) ] ), (string) $data['token'] );
		return [
			'at'      => time(),
			'same'    => $same,
			'ref'     => strtoupper( substr( $same, 0, 4 ) . '-' . substr( $same, 4, 4 ) . '-' . substr( $same, 8, 4 ) ),
			'ip'      => $in['ip'],
			'method'  => strtoupper( substr( (string) $in['method'], 0, 20 ) ),
			'path'    => substr( $path, 0, 500 ),
			'agent'   => substr( (string) $in['headers']['user-agent'], 0, 300 ),
			'action'  => $verdict['action'],
			'score'   => $verdict['score'],
			'partial' => $verdict['partial'],
			'matches' => array_slice( $verdict['matches'], 0, 12 ),
		];
	}

	/** Puts an entry aside until WordPress runs the next time. The file cannot be opened from outside and has a size limit. */
	private static function keep( string $dir, array $row ): void {
		$file = $dir . '/found.php';
		clearstatcache( true, $file );
		$size = is_file( $file ) ? (int) filesize( $file ) : 0;
		$text = json_encode( $row, JSON_HEX_TAG | JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES );
		if ( $size < self::SPOOL && is_string( $text ) ) {
			@file_put_contents( $file, ( $size ? '' : self::LINE . "\n" ) . $text . "\n", FILE_APPEND | LOCK_EX );
		}
	}

	private static function refuse( array $data, string $ref ): never {
		if ( ! headers_sent() ) {
			http_response_code( 403 );
			header( 'Cache-Control: no-cache, must-revalidate, max-age=0, no-store, private' );
			header( 'X-Robots-Tag: noindex' );
		}
		if ( str_contains( (string) ( $_SERVER['HTTP_ACCEPT'] ?? '' ), 'application/json' ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Only compared.
			headers_sent() || header( 'Content-Type: application/json; charset=utf-8' );
			echo json_encode( [ 'code' => 'alastor_blocked', 'message' => $data['texts']['message'], 'data' => [ 'status' => 403, 'reference' => $ref ] ] );
			exit;
		}
		if ( ! headers_sent() ) {
			header( 'Content-Type: text/html; charset=utf-8' );
			header( 'Referrer-Policy: no-referrer' );
			header( "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'" );
		}
		echo str_replace( '{ref}', $ref, (string) $data['texts']['page'] ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- The page was escaped when WordPress built it, and the number has only letters, digits and dashes.
		exit;
	}
}
