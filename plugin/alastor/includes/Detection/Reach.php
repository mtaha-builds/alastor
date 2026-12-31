<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Detection;

defined( 'ABSPATH' ) || exit;

/**
 * Part of PhpCode: does the visitor decide who gets a mail, which account is signed in, or does everything the
 * visitor typed go to another server? Also follows a value one step into a function of the same file.
 *
 * What is known about a variable, next to the kinds in PhpCode:
 * who = the visitor names an account, owner = an administrator was looked up, all = the complete form,
 * each = one field of a loop over the complete form, kept = read from the database,
 * found = the answer to a search with two values of the visitor, such as an account and its token, ipn = PayPal's own check,
 * raw = nothing was taken out of the form, text = fixed words stand next to the value, pass = a password typed at login, card = a card number or its check code,
 * file = an open file, one = a fixed account number. "who:0", "all:0" and "input:0" stand for the first parameter.
 */
trait Reach {

	/** Functions that hand on which account is meant. A number or a cleaned name still names the account. */
	private const NAMES = [ 'absint' => 1, 'intval' => 1, 'sanitize_text_field' => 1, 'sanitize_user' => 1, 'sanitize_email' => 1, 'sanitize_key' => 1, 'esc_attr' => 1, 'esc_html' => 1, 'esc_sql' => 1, 'get_user_by' => 1, 'get_userdata' => 1, 'username_exists' => 1, 'email_exists' => 1, 'wp_user' => 1, 'base64_decode' => 1 ];
	/** Functions that pack a list without choosing from it. */
	private const PACKS = [ 'json_encode' => 1, 'wp_json_encode' => 1, 'serialize' => 1, 'maybe_serialize' => 1, 'http_build_query' => 1, 'build_query' => 1, 'base64_encode' => 1, 'bin2hex' => 1, 'print_r' => 1, 'var_export' => 1, 'implode' => 1, 'join' => 1, 'urlencode' => 1, 'rawurlencode' => 1, 'gzcompress' => 1, 'gzdeflate' => 1, 'gzencode' => 1, 'str_rot13' => 1, 'strrev' => 1, 'openssl_encrypt' => 1, 'array_merge' => 1, 'wp_unslash' => 1, 'stripslashes' => 1, 'stripslashes_deep' => 1, 'array_filter' => 1, 'file_get_contents' => 1, 'json_decode' => 1, 'trim' => 1, 'stream_context_create' => 1 ];
	private const KEPT  = [ 'get_option' => 1, 'get_site_option' => 1, 'get_transient' => 1, 'get_site_transient' => 1, 'get_user_meta' => 1, 'get_metadata' => 1 ];
	/** Names of functions that ask for a permission or a proof that the form is their own. */
	private const ASKS  = '~nonce|csrf|referer|captcha|hash_equals|signature|permission|capabilit|(?:^|_)can(?:_|$)~';
	/** Names of functions that check who the visitor is. */
	private const PROOF = '~verif|validat|authenti|check|is_valid|hash_equals|signon|permission|capabilit|(?:^|_)can(?:_|$)~';
	private const NO_PROOF = [ 'validate_username' => 1, 'wp_verify_nonce' => 1, 'check_admin_referer' => 1, 'check_ajax_referer' => 1, 'checked' => 1, 'wp_check_filetype' => 1, 'checkdate' => 1 ];
	private const FUNCTIONS = 200;
	/** Functions around a password or card number that still hand on all of it. A hash or its last four digits do not count. */
	private const CARRIES = self::PACKS + [ 'sprintf' => 1, 'vsprintf' => 1, 'add_query_arg' => 1, 'sanitize_text_field' => 1, 'esc_attr' => 1, 'esc_html' => 1, 'esc_sql' => 1, 'esc_url' => 1, 'esc_url_raw' => 1, 'htmlspecialchars' => 1, 'htmlentities' => 1, 'addslashes' => 1, 'str_replace' => 1, 'strval' => 1, 'wp_slash' => 1, 'array_map' => 1, 'array_values' => 1, 'compact' => 1, 'filter_input' => 1, 'chunk_split' => 1 ];
	/** Hooks of WordPress that hand over the password of somebody who signs in, and its place among the values. */
	private const HOOKS  = [ 'authenticate' => 2, 'wp_authenticate_user' => 1, 'wp_authenticate' => 1, 'check_password' => 1 ];
	/** The same for functions of WordPress. A changed copy of them can pass the password on. */
	private const LOGINS = [ 'wp_authenticate' => 1, 'wp_authenticate_username_password' => 2, 'wp_authenticate_email_password' => 2, 'wp_check_password' => 0 ];
	/** Cheap test for both, and for the password field of the login form. */
	private const LOGIN  = '~\badd_(?:filter|action)\s*\(\s*[\'"](?:authenticate|wp_authenticate(?:_user)?|check_password)[\'"]|\bfunction\s+(?:wp_authenticate(?:_(?:username|email)_password)?|wp_check_password)\s*\(|\$_(?:POST|REQUEST)\s*\[\s*[\'"]pwd[\'"]~i';
	/** Functions that write to a file, with the place of the text among the values. */
	private const WRITES = [ 'file_put_contents' => 1, 'fwrite' => 1, 'fputs' => 1, 'fputcsv' => 1, 'error_log' => 0 ];
	private const WRITE  = '~\b(?:file_put_contents|fwrite|fputs|fputcsv|error_log)\s*\(~i';
	/** Name of a form field for a card number or its check code. */
	private const CARD   = '(?<![a-z])(?:(?:credit|debit|payment|billing)?[_-]?(?:card|cc)[_-]?(?:num(?:ber)?|no|nr|cvv2?|cvc2?|cvn|csc|security[_-]?code)|cvv2?|cvc2?)(?![a-z])';
	/** Other cards have numbers too, and a masked number is no secret. */
	private const NO_CARD = '~gift|loyal|member|coupon|voucher|reward|prepaid|business|last|mask|hash|token|label|length~i';

	/** The file uses a function of the kind this part looks at. */
	private bool $follow = false;
	/** @var array<string,array<string,int>> */
	private array $flow = [];
	private string $class = '';
	/** Class and name of the function being read, "" outside of functions with a name. */
	private string $fn = '';
	/** @var array<string,string[]> Functions of this file with the names of their parameters. */
	private array $params = [];
	/** @var array<string,int> */
	private array $known = [];
	/** @var array<string,array[]> Dangerous places that a parameter reaches, by function. */
	private array $places = [];
	/** @var array[] Calls of functions of this file with text from the visitor. */
	private array $calls = [];
	/** @var array<string|int,int> Functions that get the password of a login: name, or place of the word "function" => number of the parameter. */
	private array $logins = [];

	/** The file handles the password of a login or a card field, and could send it away or write it down. */
	private static function watched( string $code ): bool {
		$write = 1 === preg_match( self::WRITE, $code );
		return ( ( $write || 1 === preg_match( self::SEND, $code ) ) && 1 === preg_match( self::LOGIN, $code ) )
			|| ( $write && ( 1 === preg_match( self::INPUT, $code ) || str_contains( $code, 'filter_input' ) ) && 1 === preg_match( '~' . self::CARD . '~i', $code ) );
	}

	private function prepare( string $code ): void {
		$this->follow = 1 === preg_match( self::SEND, $code ) || self::watched( $code );
		if ( $this->follow && 1 === preg_match( self::LOGIN, $code ) ) {
			$this->hooked();
		}
		foreach ( $this->t as $i => $t ) {
			if ( T_FUNCTION === $t[0] && count( $this->known ) < self::FUNCTIONS ) {
				$at = '&' === ( $this->t[ $i + 1 ][1] ?? '' ) ? $i + 2 : $i + 1;
				if ( '(' === ( $this->t[ $at + 1 ][0] ?? '' ) ) {
					$this->known[ strtolower( $this->t[ $at ][1] ) ] = 1;
				}
			}
		}
	}

	/** Finds the functions that WordPress hands the password of a login. */
	private function hooked(): void {
		$this->logins = self::LOGINS;
		foreach ( $this->t as $i => $t ) {
			if ( T_STRING !== $t[0] || '(' !== ( $this->t[ $i + 1 ][0] ?? '' ) || ! in_array( strtolower( $t[1] ), [ 'add_filter', 'add_action' ], true ) ) {
				continue;
			}
			if ( $this->left < 0 ) {
				return;
			}
			$args = $this->args( $i + 1, $this->close( $i + 1 ) );
			$at   = isset( $args[1] ) ? self::HOOKS[ strtolower( trim( $this->t[ $args[0][0] ][1], '\'"' ) ) ] ?? null : null;
			if ( null === $at ) {
				continue;
			}
			[ $from, $to ] = $args[1];
			$from         += T_STATIC === $this->t[ $from ][0] ? 1 : 0;
			if ( in_array( $this->t[ $from ][0] ?? 0, [ T_FUNCTION, T_FN ], true ) ) {
				$this->logins[ $from ] = $at;
				continue;
			}
			// 'name', 'Class::name', [ $object, 'name' ] or name( ... ): the last word is the function.
			for ( $j = $to - 1; $j >= $from; $j-- ) {
				if ( in_array( $this->t[ $j ][0], [ T_CONSTANT_ENCAPSED_STRING, T_STRING ], true ) && preg_match( '~(\w+)[\'"]?$~', $this->t[ $j ][1], $m ) ) {
					$this->logins[ strtolower( $m[1] ) ] = $at;
					break;
				}
			}
		}
	}

	/** fn( $user, $name, $password ) => ... on such a hook. */
	private function arrow( int $i ): void {
		$v = isset( $this->logins[ $i ] ) ? $this->given( $i + 1, $this->close( $i + 1 ) )[ $this->logins[ $i ] ] ?? null : null;
		if ( null !== $v ) {
			$this->flow[ $v ] = [ 'pass' => 1 ];
		}
	}

	/** Names of the parameters between two brackets. @return string[] */
	private function given( int $open, int $close ): array {
		$this->left -= $close - $open;
		$depth = 0;
		$names = [];
		for ( $j = $open + 1; $j < $close; $j++ ) {
			$c = $this->t[ $j ][0];
			if ( '(' === $c || '[' === $c || T_ATTRIBUTE === $c ) {
				++$depth;
			} elseif ( ')' === $c || ']' === $c ) {
				--$depth;
			} elseif ( 0 === $depth && T_VARIABLE === $c ) {
				$names[] = $this->t[ $j ][1];
			}
		}
		return $names;
	}

	/** The body of a function begins: its parameters are the only values known there. */
	private function enter( int $i ): void {
		$outer = [ $this->vars, $this->flow, $this->guards ];
		$at    = '&' === ( $this->t[ $i + 1 ][1] ?? '' ) ? $i + 2 : $i + 1;
		$name  = '(' === ( $this->t[ $at ][0] ?? '' ) ? '' : strtolower( $this->t[ $at ][1] ?? '' );
		$open  = '' === $name ? $at : $at + 1;
		$this->vars   = [];
		$this->flow   = [];
		$this->guards = [];
		$this->fn     = '' === $name || ! isset( $this->known[ $name ] ) ? '' : $this->class . '::' . $name;
		$close        = $this->close( $open );
		if ( '' === $name ) {
			// A function without a name belongs to the code around it.
			$this->guards = array_intersect_key( $outer[2], [ 'asked' => 1, 'proof' => 1, 'own' => 1, 'key' => 1, 'card' => 1, 'login' => 1 ] );
			$secret       = isset( $this->logins[ $i ] ) ? $this->given( $open, $close )[ $this->logins[ $i ] ] ?? null : null;
			if ( null !== $secret ) {
				$this->flow[ $secret ] = [ 'pass' => 1 ];
			}
			if ( isset( $this->logins[ $i ] ) ) {
				$this->guards['login'] = 1;
			}
			if ( T_USE === ( $this->t[ $close + 1 ][0] ?? 0 ) ) {
				for ( $j = $close + 2, $end = $this->close( $j ); $j < $end; $j++ ) {
					$v = $this->t[ $j ][1];
					if ( isset( $outer[0][ $v ] ) ) {
						$this->vars[ $v ] = $outer[0][ $v ];
					}
					if ( isset( $outer[1][ $v ] ) ) {
						$this->flow[ $v ] = $outer[1][ $v ];
					}
				}
			}
			return;
		}
		$names = $this->given( $open, $close );
		if ( '' !== $this->fn ) {
			foreach ( $names as $n => $v ) {
				$this->vars[ $v ] = [ "input:$n" => 1 ];
				$this->flow[ $v ] = [ "who:$n" => 1, "all:$n" => 1, "pass:$n" => 1, "card:$n" => 1 ];
			}
			$this->params[ $this->fn ] = $names;
		}
		$secret = $names[ $this->logins[ $name ] ?? -1 ] ?? null;
		if ( null !== $secret ) {
			$this->flow[ $secret ]['pass'] = 1;
		}
		if ( isset( $this->logins[ $name ] ) ) {
			$this->guards['login'] = 1;
		}
	}

	/** foreach ( list as $key => $value ): the value comes from where the list comes from. */
	private function each( int $i ): void {
		$close = $this->close( $i + 1 );
		for ( $as = $i + 2; $as < $close && T_AS !== $this->t[ $as ][0]; $as++ ); // phpcs:ignore -- finds the word "as".
		$this->left -= $as - $i;
		if ( T_VARIABLE !== ( $this->t[ $close - 1 ][0] ?? 0 ) ) {
			return;
		}
		$value = $this->t[ $close - 1 ][1];
		$kinds = $this->kinds( $i + 2, $as );
		if ( isset( $kinds['input'] ) && ! $this->pure( $i + 2, $as ) ) {
			$kinds['part'] = 1;
		}
		$flow = $this->flows( $i + 2, $as );
		if ( isset( $flow['all'] ) ) {
			unset( $flow['all'] );
			$flow['each'] = 1;
		}
		$this->vars[ $value ] = $kinds;
		$this->flow[ $value ] = $flow;
		if ( T_DOUBLE_ARROW === ( $this->t[ $as + 2 ][0] ?? 0 ) && T_VARIABLE === $this->t[ $as + 1 ][0] ) {
			$this->flow[ $this->t[ $as + 1 ][1] ] = array_intersect_key( $flow, [ 'each' => 1 ] );
		}
	}

	/** Remembers what a variable or an entry of a list holds from now on. */
	private function keep( int $i ): void {
		$name = $this->t[ $i ][1];
		$key  = $name;
		$at   = $i + 1;
		$open = false; // An entry without a fixed name: $list[] or $list[ $k ].
		while ( '[' === ( $this->t[ $at ][0] ?? '' ) ) {
			$end = $this->skip( $at );
			if ( $end === $at + 2 && T_VARIABLE !== $this->t[ $at + 1 ][0] ) {
				$key .= '[' . trim( $this->t[ $at + 1 ][1], '\'"' ) . ']';
			} else {
				$open = true;
			}
			$at = $end + 1;
		}
		$op   = $this->t[ $at ][0] ?? '';
		$set  = in_array( $op, [ '=', T_CONCAT_EQUAL, T_PLUS_EQUAL, T_COALESCE_EQUAL ], true );
		$end  = $set ? $this->until( $at + 1 ) : $at;
		$flow = $set ? $this->flows( $at + 1, $end ) : [];
		if ( $at > $i + 1 && ( $set || T_UNSET === ( $this->t[ $i - 2 ][0] ?? 0 ) ) && array_diff_key( $this->field( $i ), $flow ) ) {
			unset( $this->flow[ $name ]['raw'] ); // The card number or password is taken out of this list before anything is done with it.
			$this->flow[ $name ]['masked'] = 1;
		}
		if ( ! $set ) {
			return;
		}
		if ( $end === $at + 2 && T_LNUMBER === $this->t[ $at + 1 ][0] && (int) $this->t[ $at + 1 ][1] > 0 ) {
			$flow['one'] = 1;
		}
		if ( ! $this->near( $at + 1, $end ) || ( $end === $at + 2 && T_CONSTANT_ENCAPSED_STRING === $this->t[ $at + 1 ][0] && $this->words( $this->plain( $this->t[ $at + 1 ][1] ) ) ) ) {
			$flow['text'] = 1;
		}
		if ( isset( $flow['each'] ) && ( $open || T_CONCAT_EQUAL === $op ) ) {
			$flow['all'] = 1; // Field by field, the whole form comes together.
		}
		if ( '=' !== $op ) {
			$flow += $this->flow[ $key ] ?? [];
		}
		if ( $key !== $name || $open ) {
			$this->flow[ $name ] = array_intersect_key( $flow, [ 'all' => 1, 'raw' => 1, 'ipn' => 1, 'pass' => 1, 'card' => 1 ] ) + ( $this->flow[ $name ] ?? [] );
		}
		if ( ! $open ) {
			$this->flow[ $key ] = $flow;
		}
	}

	/** if ( ... ) and switch ( ... ): is something asked of the visitor, and is it compared with a stored secret? */
	private function ask( int $i ): void {
		$input   = false;
		$server  = false;
		$kept    = false;
		$compare = false;
		$found   = false;
		for ( $j = $i + 1, $end = $this->close( $i + 1 ); $j < $end; $j++ ) {
			--$this->left;
			[ $id, $text ] = $this->t[ $j ];
			if ( T_VARIABLE === $id ) {
				$flow = $this->flow[ $text ] ?? [];
				if ( isset( $flow['each'] ) ) {
					// The loop chooses among the fields, so it does not send all of them.
					$this->left -= count( $this->flow );
					foreach ( $this->flow as $v => $x ) {
						unset( $this->flow[ $v ]['each'] );
					}
				}
				$input = $input || in_array( $text, [ '$_GET', '$_POST', '$_REQUEST', '$_COOKIE' ], true ) || isset( $this->vars[ $text ]['input'] );
				$server = $server || ( '$_SERVER' === $text && 1 === preg_match( '~^[\'"](?:HTTP_(?!HOST)|QUERY_STRING|REQUEST_URI)~', $this->t[ $j + 2 ][1] ?? '' ) );
				if ( $this->follow && str_starts_with( $text, '$_' ) ) {
					$this->whose( $this->field( $j ) );
				}
				$found = $found || isset( $flow['found'] ) || ( '$wpdb' === $text && $this->finds_pair( $j + 3 ) );
				$kept  = $kept || isset( $flow['kept'] ) || ( ( isset( $flow['who'] ) || isset( $flow['owner'] ) ) && T_OBJECT_OPERATOR === ( $this->t[ $j + 1 ][0] ?? 0 ) && 'id' !== strtolower( $this->t[ $j + 2 ][1] ?? '' ) );
			} elseif ( T_STRING === $id && isset( self::KEPT[ strtolower( $text ) ] ) ) {
				$kept  = true;
				$found = $found || $this->finds_pair( $j + 1 );
			} elseif ( T_STRING === $id && 'in_array' === strtolower( $text ) ) {
				$compare = true;
				// A parameter that is looked up in a list first is a choice, not free text.
				$v = $this->t[ $j + 2 ][1] ?? '';
				if ( isset( $this->vars[ $v ] ) ) {
					$this->vars[ $v ] = array_filter( $this->vars[ $v ], static fn( $k ) => ! str_starts_with( $k, 'input:' ), ARRAY_FILTER_USE_KEY );
				}
			} elseif ( in_array( $id, [ T_IS_EQUAL, T_IS_IDENTICAL, T_IS_NOT_EQUAL, T_IS_NOT_IDENTICAL ], true ) ) {
				$compare = true;
			}
		}
		if ( $found ) {
			$this->guards['proof'] = 1;
		}
		if ( $input ) {
			$this->guards['asked'] = 1;
			if ( $kept && $compare ) {
				$this->guards['proof'] = 1;
			}
		} elseif ( $server ) {
			$this->guards['asked'] = 1;
			if ( $kept && $compare ) {
				$this->guards['key'] = 1; // A header with a stored key. That is no proof for an account which the visitor names.
			}
		}
	}

	/** match ( ... ) only answers with a value. It asks the visitor something, but it does not choose or prove anything. */
	private function ask_match( int $i ): void {
		$was = [ $this->vars, $this->flow, $this->guards ];
		$this->ask( $i );
		$asked                                     = array_intersect_key( $this->guards, [ 'asked' => 1, 'card' => 1, 'login' => 1 ] );
		[ $this->vars, $this->flow, $this->guards ] = $was;
		$this->guards                             += $asked;
	}

	/** Any call: checks by their name, and functions of the same file. */
	private function own( int $i ): void {
		$name = strtolower( $this->t[ $i ][1] );
		$prev = $this->t[ $i - 1 ][0] ?? '';
		if ( T_FUNCTION === $prev || T_NEW === $prev || '&' === ( $this->t[ $i - 1 ][1] ?? '' ) && T_FUNCTION === ( $this->t[ $i - 2 ][0] ?? '' ) ) {
			return;
		}
		if ( $this->follow ) {
			if ( preg_match( self::ASKS, $name ) ) {
				$this->guards['own'] = 1;
			}
			if ( ! isset( self::NO_PROOF[ $name ] ) && preg_match( self::PROOF, $name ) && ! $this->secret_word( $name, $i + 1 ) ) {
				$this->guards['proof'] = 1;
			}
		}
		if ( ! isset( $this->known[ $name ] ) || count( $this->calls ) >= 2000 ) {
			return;
		}
		$class = '';
		if ( in_array( $prev, [ T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON ], true ) ) {
			$of    = strtolower( $this->t[ $i - 2 ][1] ?? '' );
			$class = in_array( $of, [ '$this', 'self', 'static' ], true ) ? $this->class : ( T_DOUBLE_COLON === $prev ? $of : null );
			if ( null === $class || '' === $class ) {
				return; // An object whose class is not known here.
			}
		}
		$args = [];
		foreach ( $this->args( $i + 1, $this->close( $i + 1 ) ) as $n => [ $from, $to ] ) {
			$key = $n;
			if ( ':' === ( $this->t[ $from + 1 ][0] ?? '' ) && T_STRING === $this->t[ $from ][0] ) {
				$key   = '$' . $this->t[ $from ][1];
				$from += 2;
			}
			$kinds = $this->kinds( $from, $to );
			$flow  = $this->flows( $from, $to );
			$tags  = array_intersect_key( $flow, [ 'who' => 1, 'all' => 1, 'pass' => 1, 'card' => 1 ] );
			if ( isset( $flow['all'], $flow['raw'], $this->guards['card'] ) ) {
				$tags['card'] = 1;
			}
			if ( isset( $kinds['input'] ) ) {
				$tags['input'] = 1;
				if ( $this->pure( $from, $to ) && ! isset( $kinds['part'] ) && ! $this->method( $from, $to ) ) {
					$tags['pure'] = 1;
				}
				$tags += array_intersect_key( $this->whole( $from, $to ), [ 'whole' => 1 ] );
			}
			if ( $tags ) {
				$args[ $key ] = $tags;
			}
		}
		if ( $args ) {
			$this->calls[] = [ $class . '::' . $name, $this->t[ $i ][2], $args, $this->guards ];
		}
	}

	/** hash_equals( 'a word', ... ): a word that stands in the code is a hidden key, not the password of the account. */
	private function secret_word( string $name, int $open ): bool {
		if ( 'hash_equals' !== $name && 'password_verify' !== $name ) {
			return false;
		}
		foreach ( $this->args( $open, $this->close( $open ) ) as [ $from, $to ] ) {
			if ( T_CONSTANT_ENCAPSED_STRING === $this->t[ $from ][0] && $to === $from + 1 ) {
				$this->guards['asked'] = 1;
				return true;
			}
		}
		return false;
	}

	/** Functions that write to a file: a password or a card number does not belong there. */
	private function write( string $name, int $open, int $close, int $line ): void {
		$args = $this->follow ? $this->args( $open, $close ) : [];
		$n    = self::WRITES[ $name ];
		if ( ! isset( $args[ $n ] ) || 1 === preg_match( '~^[\'"]php:~i', $this->t[ $args[0][0] ][1] ) ) {
			return;
		}
		$flow = $this->flows( ...$args[ $n ] );
		if ( isset( $flow['all'], $flow['raw'], $this->guards['login'] ) ) {
			$flow['pass'] = 1; // The whole form of a login.
		}
		$this->place( 'AL-PHP-119', 'pass', [ $flow ], $line, $name );
		if ( isset( $flow['all'], $flow['raw'], $this->guards['card'] ) ) {
			$flow['card'] = 1; // The whole form, and a card number is one of its fields.
		}
		// An older payment plugin sends the number to the bank over an open connection. Only a file counts.
		if ( ! str_starts_with( $name, 'f' ) || 'file_put_contents' === $name || isset( $this->flows( ...$args[0] )['file'] ) ) {
			$this->place( 'AL-PHP-122', 'card', [ $flow ], $line, $name );
		}
	}

	/** Functions that mail, sign in or send. */
	private function send( string $name, int $open, int $close, int $line ): void {
		if ( ! $this->follow ) {
			return;
		}
		$args  = [];
		$names = [ 'wp_mail' => [ 'to', 'subject', 'message' ], 'mail' => [ 'to', 'subject', 'message' ], 'wp_set_auth_cookie' => [ 'user_id' ], 'wp_generate_auth_cookie' => [ 'user_id' ], 'wp_set_current_user' => [ 'id', 'name' ], 'curl_setopt' => [ 'handle', 'option', 'value' ] ][ $name ] ?? [ 'url', 'args' ];
		foreach ( $this->args( $open, $close ) as $n => [ $from, $to ] ) {
			if ( ':' === ( $this->t[ $from + 1 ][0] ?? '' ) && T_STRING === $this->t[ $from ][0] ) {
				$n     = array_search( strtolower( $this->t[ $from ][1] ), $names, true );
				$from += 2;
			}
			if ( false !== $n ) {
				$args[ $n ] = [ $from, $to ];
			}
		}
		$flow = fn( int $n ): array => isset( $args[ $n ] ) ? $this->flows( ...$args[ $n ] ) : [];
		if ( in_array( $name, [ 'mail', 'wp_mail', 'mb_send_mail' ], true ) ) {
			if ( isset( $args[0] ) ) {
				// A mail with fixed words to the visitor is a normal confirmation. Spam needs its own words.
				$words = ( isset( $args[1] ) ? $this->whole( ...$args[1] ) : [] ) + ( isset( $args[2] ) ? $this->whole( ...$args[2] ) : [] );
				$this->place( 'AL-PHP-116', 'whole', [ $this->whole( ...$args[0] ), $words ], $line, $name, [ 'nonce', 'right', 'own' ] );
			}
			$this->place( 'AL-PHP-119', 'pass', [ $flow( 1 ) + $flow( 2 ) + $flow( 3 ) ], $line, $name );
		} elseif ( in_array( $name, [ 'wp_set_auth_cookie', 'wp_generate_auth_cookie', 'wp_set_current_user' ], true ) ) {
			$who = $flow( 0 ) + ( 'wp_set_current_user' === $name ? $flow( 1 ) : [] );
			if ( $this->place( 'AL-PHP-117', 'who', [ $who ], $line, $name, [ 'right', 'proof' ] ) || 'wp_set_current_user' === $name ) {
				return;
			}
			$fixed = isset( $who['one'] ) || ( isset( $args[0] ) && 1 === $args[0][1] - $args[0][0] && T_LNUMBER === $this->t[ $args[0][0] ][0] );
			if ( ( $fixed || isset( $who['owner'] ) ) && ( isset( $this->guards['asked'] ) || $this->asked_here( $open ) ) ) {
				$this->place( 'AL-PHP-117', 'owner', [ [ 'owner' => 1 ] ], $line, $name, [ 'right', 'proof', 'key' ] );
			}
		} else {
			if ( 'curl_setopt' === $name ) {
				$option = isset( $args[1] ) ? $this->text( ...$args[1] ) : '';
				if ( ! preg_match( '/^(?:CURLOPT_(?:POSTFIELDS|URL)|10015|10002)$/', $option ) ) {
					if ( preg_match( '/^CURLOPT_(?:USERPWD|HTTPHEADER|COOKIE|USERAGENT|REFERER)$/', $option ) ) {
						$this->place( 'AL-PHP-119', 'pass', [ $flow( 2 ) ], $line, $name );
					}
					return;
				}
				$all = $flow( 2 );
			} else {
				$all = $flow( 0 ) + $flow( 1 ) + $flow( 2 );
			}
			$first = $args[0][0] ?? $close;
			if ( 'file_get_contents' === $name && $first + 1 === ( $args[0][1] ?? 0 ) && 1 === preg_match( '~^[\'"]php:~i', $this->t[ $first ][1] ) ) {
				return; // Reads the request. Nothing leaves the site.
			}
			$inside = T_STRING === $this->t[ $first ][0] && in_array( strtolower( $this->t[ $first ][1] ), [ 'home_url', 'site_url', 'admin_url', 'rest_url', 'get_rest_url' ], true );
			if ( $inside && '(' === ( $this->t[ $first + 1 ][0] ?? '' ) ) {
				$end    = $this->close( $first + 1 );
				$inside = '.' !== ( $this->t[ $end + 1 ][0] ?? '' ) || 1 !== preg_match( '~^[\'"][.@:]~', $this->t[ $end + 2 ][1] ?? '' ); // site_url() . '.other.example' is another website.
			}
			if ( ! $inside ) {
				$this->place( 'AL-PHP-119', 'pass', [ $all ], $line, $name );
			}
			$host  = T_CONSTANT_ENCAPSED_STRING === $this->t[ $first ][0] ? (string) preg_replace( '~^[\'"]https?://([^/\'"?#:]+).*$~is', '$1', $this->t[ $first ][1] ) : '';
			if ( isset( $all['ipn'] ) && ( '' === $host || preg_match( '~(?:^|\.)paypal\.com$~i', $host ) ) ) {
				return; // PayPal asks a shop to send its message back in full.
			}
			if ( $inside ) {
				return; // To the site itself.
			}
			$this->place( 'AL-PHP-118', 'all', [ $all ], $line, $name, [ 'nonce', 'right', 'own' ] );
		}
	}

	/** $_GET['key'] === 'word' && login(): the question stands in the same line, without an "if". */
	private function asked_here( int $open ): bool {
		for ( $i = $open; $i > 0 && $i > $open - 80 && ! in_array( $this->t[ $i ][0], [ ';', '{', '}' ], true ); $i-- ) {
			--$this->left;
			if ( in_array( $this->t[ $i ][1], [ '$_GET', '$_POST', '$_REQUEST', '$_COOKIE' ], true ) || isset( $this->vars[ $this->t[ $i ][1] ]['input'] ) ) {
				return true;
			}
		}
		return false;
	}

	/** Which field of a form is read here: the password of the login form, or a card number. */
	private function field( int $i ): array {
		$key = '';
		for ( $n = 0, $at = $i + 1; $n < 4 && '[' === ( $this->t[ $at ][0] ?? '' ); $n++, $at = $end + 1 ) {
			$end  = $this->skip( $at );
			$key .= ' ' . $this->literals( $at, $end );
		}
		return '' === $key ? [] : self::about( trim( $key ) );
	}

	/** The code knows such a field, so the whole form holds it too. */
	private function whose( array $field ): void {
		$this->guards += ( isset( $field['card'] ) ? [ 'card' => 1 ] : [] ) + ( isset( $field['pass'] ) ? [ 'login' => 1 ] : [] );
	}

	private static function about( string $key ): array {
		if ( 'pwd' === $key ) {
			return [ 'pass' => 1 ];
		}
		return 1 === preg_match( '~' . self::CARD . '~i', $key ) && 1 !== preg_match( self::NO_CARD, $key ) ? [ 'card' => 1 ] : [];
	}

	/** The fixed text between two tokens, without what stands between the pieces. */
	private function literals( int $from, int $to ): string {
		$text = '';
		for ( $i = $from; $i < $to && $i < $from + 40; $i++ ) {
			--$this->left;
			$text .= T_CONSTANT_ENCAPSED_STRING === $this->t[ $i ][0] ? $this->plain( $this->t[ $i ][1] ) : '';
		}
		return $text;
	}

	/**
	 * A dangerous place. Every condition must hold for text from the visitor. If a parameter decides it instead, the
	 * place is kept for the calls of this function.
	 *
	 * @param array[]  $conditions Tags of the values, one list for each condition.
	 * @param string[] $cleared    Checks that make the place harmless when they come first.
	 */
	private function place( string $rule, string $want, array $conditions, int $line, string $what, array $cleared = [] ): bool {
		if ( array_intersect_key( $this->guards, array_flip( $cleared ) ) ) {
			return false;
		}
		$need = [];
		$mark = ( 'pure' === $want || 'whole' === $want ? 'input' : $want ) . ':';
		foreach ( $conditions as $tags ) {
			$this->left -= count( $tags );
			if ( isset( $tags[ $want ] ) ) {
				continue;
			}
			$list = [];
			foreach ( $tags as $tag => $x ) {
				if ( str_starts_with( $tag, $mark ) ) {
					$list[] = (int) substr( $tag, strlen( $mark ) );
				}
			}
			if ( ! $list ) {
				return false;
			}
			$need[] = $list;
		}
		if ( ! $need ) {
			$this->hit( $rule, $line, $what );
			return true;
		}
		if ( '' !== $this->fn ) {
			$this->places[ $this->fn ][] = [ $rule, $want, $need, $line, $what, $cleared ];
		}
		return false;
	}

	/** One step only: calls with text from the visitor against the places their function leads to. */
	private function join_calls(): void {
		foreach ( $this->calls as [ $fn, $line, $args, $guards ] ) {
			foreach ( $this->places[ $fn ] ?? [] as [ $rule, $want, $need, $at, $what, $cleared ] ) {
				if ( --$this->left < 0 ) {
					return;
				}
				if ( array_intersect_key( $guards, array_flip( $cleared ) ) || ( 'AL-PHP-109' === $rule && isset( $this->hits[ 'AL-PHP-104' . $line ] ) ) ) {
					continue;
				}
				foreach ( $need as $list ) {
					$this->left -= count( $list );
					$ok = false;
					foreach ( $list as $n ) {
						$ok = $ok || isset( $args[ $n ][ $want ] ) || isset( $args[ $this->params[ $fn ][ $n ] ?? '' ][ $want ] );
					}
					if ( ! $ok ) {
						continue 2;
					}
				}
				$this->hit( $rule, $line, substr( $fn, strpos( $fn, '::' ) + 2 ) . "() -> $what:$at" );
			}
		}
	}

	/** The parameters among the kinds of a value, for places in PhpCode. */
	private function passed( array $kinds, bool $pure ): array {
		return $pure && isset( $kinds['joined'] ) ? [] : $kinds;
	}

	/** Text of the visitor with no fixed words around it: "whole", or the parameters it comes from. */
	private function whole( int $from, int $to ): array {
		$kinds = $this->kinds( $from, $to );
		if ( ! $this->near( $from, $to ) || isset( $this->flows( $from, $to )['text'] ) ) {
			return [];
		}
		return isset( $kinds['input'] ) ? [ 'whole' => 1 ] + $kinds : $kinds;
	}

	/** No words are joined to the value. Line ends, brackets and HTML tags do not count. */
	private function near( int $from, int $to ): bool {
		$this->left -= $to - $from;
		$text = '';
		for ( $i = $from; $i < $to; $i++ ) {
			[ $id, $t ] = $this->t[ $i ];
			if ( T_ENCAPSED_AND_WHITESPACE === $id ) {
				$text .= $t . ' ';
			} elseif ( ( T_CONSTANT_ENCAPSED_STRING === $id || T_STRING === $id ) && ( ( $i > $from && '.' === $this->t[ $i - 1 ][0] ) || ( $i + 1 < $to && '.' === $this->t[ $i + 1 ][0] ) ) ) {
				$text .= T_STRING === $id ? ( 'PHP_EOL' === $t || ( T_OBJECT_OPERATOR === ( $this->t[ $i - 1 ][0] ?? 0 ) ) ? '' : $t ) : $this->plain( $t );
			}
		}
		return ! $this->words( $text );
	}

	private function words( string $text ): bool {
		return 1 === preg_match( '/\pL{2}|[a-z]{2}/i', (string) preg_replace( '~<[^>]*>?|\\\\[nrt]~', ' ', $text ) );
	}

	/** What the values between two tokens mean for the places above. */
	private function flows( int $from, int $to ): array {
		if ( ! $this->follow ) {
			return [];
		}
		$out   = [];
		$stack = [];
		$who   = true; // Every function around the value hands the account on.
		$all   = true; // Every function around the value keeps the whole list.
		$keep  = true; // Every function around the value keeps all of its text.
		for ( $i = $this->after_test( $from, $to ); $i < $to; $i++ ) {
			--$this->left;
			[ $id, $text ] = $this->t[ $i ];
			$next          = $this->t[ $i + 1 ][0] ?? '';
			if ( '[' === $id && in_array( $this->t[ $i - 1 ][0] ?? '', [ T_VARIABLE, ']', T_STRING ], true ) ) {
				$i = $this->skip( $i );
			} elseif ( '(' === $id ) {
				$before  = $this->t[ $i - 1 ] ?? [ 0, '' ];
				$fn      = strtolower( $before[1] );
				$plain   = T_STRING === $before[0] && ! in_array( $this->t[ $i - 2 ][0] ?? '', [ T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON ], true );
				$other   = ! $plain && in_array( $before[0], [ T_STRING, T_ISSET, T_EMPTY, ']', T_VARIABLE ], true );
				$stack[] = [ $who, $all, $keep ];
				$keep    = $keep && ! $other && ( ! $plain || isset( self::CARRIES[ $fn ] ) );
				$who     = $who && ! $other && ( ! $plain || isset( self::NAMES[ $fn ] ) || isset( self::PASS[ $fn ] ) );
				$all     = $all && ! $other && ( ! $plain || isset( self::PACKS[ $fn ] ) );
			} elseif ( ')' === $id ) {
				[ $who, $all, $keep ] = array_pop( $stack ) ?? [ true, true, true ];
			} elseif ( ! $stack && in_array( $id, [ T_IS_EQUAL, T_IS_IDENTICAL, T_IS_NOT_EQUAL, T_IS_NOT_IDENTICAL, T_BOOLEAN_AND, T_BOOLEAN_OR, T_BOOL_CAST, T_INSTANCEOF, T_FN, T_FUNCTION, '!', '<', '>' ], true ) ) {
				return []; // True or false, or a piece of code of its own.
			} elseif ( T_VARIABLE === $id ) {
				$key  = '[' === $next ? $text . '[' . trim( $this->t[ $i + 2 ][1] ?? '', '\'"' ) . ']' : $text;
				$have = $this->flow[ $key ] ?? array_diff_key( $this->flow[ $text ] ?? [], '[' === $next ? [ 'all' => 1 ] : [] );
				if ( in_array( $text, [ '$_GET', '$_POST', '$_REQUEST', '$_COOKIE' ], true ) ) {
					$have['who'] = 1;
					if ( '[' !== $next && ( '$_POST' === $text || '$_REQUEST' === $text ) ) {
						$have['all'] = 1;
						if ( ! isset( $have['masked'] ) ) {
							$have['raw'] = 1;
						}
					}
				}
				unset( $have['masked'] );
				if ( '[' === $next && '$_COOKIE' !== $text && ( str_starts_with( $text, '$_' ) || isset( $this->flow[ $text ]['raw'] ) ) ) {
					$have += $this->field( $i ); // Also a field of a copy of the form.
					$this->whose( $have );
				}
				if ( in_array( $next, [ T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR ], true ) && '(' === ( $this->t[ $i + 3 ][0] ?? '' ) ) {
					$have = []; // The answer of a method, not the object.
					if ( '$wpdb' === $text ) {
						$have = $this->finds_admin( $i + 3 ) ? [ 'owner' => 1 ] : ( $this->finds_pair( $i + 3 ) ? [ 'found' => 1 ] : [] );
					}
				}
				$this->left -= count( $have );
				foreach ( $have as $tag => $x ) {
					$group = explode( ':', $tag )[0];
					if ( match ( $group ) { 'who', 'owner', 'one' => $who, 'all', 'each', 'raw' => $all, 'pass', 'card' => $keep, default => true } ) {
						$out[ $tag ] = 1;
					}
				}
			} elseif ( T_STRING === $id && '(' === $next ) {
				$fn = strtolower( $text );
				if ( isset( self::KEPT[ $fn ] ) ) {
					$out['kept'] = 1;
					if ( $this->finds_pair( $i + 1 ) ) {
						$out['found'] = 1;
					}
				} elseif ( $who && ( 'get_super_admins' === $fn || ( in_array( $fn, [ 'get_users', 'get_user_by' ], true ) && $this->finds_admin( $i + 1 ) ) || ( in_array( $fn, [ 'get_user_by', 'get_userdata', 'wp_user' ], true ) && $this->fixed( $i + 1 ) ) ) ) {
					$out['owner'] = 1;
				} elseif ( 'fopen' === $fn && 1 !== preg_match( '~^[\'"]php:~i', $this->t[ $i + 2 ][1] ?? '' ) ) {
					$out['file'] = 1;
				} elseif ( $keep && 'filter_input' === $fn ) {
					$out += self::about( $this->literals( $i + 2, $this->close( $i + 1 ) ) );
				} elseif ( $keep && 'compact' === $fn && $this->left >= 0 ) {
					foreach ( $this->args( $i + 1, $this->close( $i + 1 ) ) as [ $from, $x ] ) {
						$out += array_intersect_key( $this->flow[ '$' . trim( $this->t[ $from ][1], '\'"' ) ] ?? [], [ 'pass' => 1, 'card' => 1 ] );
					}
				}
			} elseif ( T_CONSTANT_ENCAPSED_STRING === $id || T_ENCAPSED_AND_WHITESPACE === $id ) {
				if ( str_contains( $text, '_notify-validate' ) ) {
					$out['ipn'] = 1;
				} elseif ( $all && 'php://input' === strtolower( trim( $text, '\'"' ) ) ) {
					$out['all'] = 1;
					$out['raw'] = 1;
				}
			}
		}
		return $out;
	}

	private function finds_admin( int $open ): bool {
		for ( $i = $open, $end = $this->close( $open ); $i < $end && $this->left >= 0; $i++ ) {
			--$this->left;
			if ( in_array( $this->t[ $i ][0], [ T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE ], true ) && 1 === preg_match( '~administrator|admin_email~i', $this->t[ $i ][1] ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * A search in stored data with two different values of the visitor, for example an account and its token. The table
	 * of accounts does not count: a name and an address are no proof.
	 */
	private function finds_pair( int $open ): bool {
		if ( '(' !== ( $this->t[ $open ][0] ?? '' ) ) {
			return false;
		}
		$seen = [];
		for ( $i = $open, $end = $this->close( $open ); $i < $end; $i++ ) {
			--$this->left;
			[ $id, $text ] = $this->t[ $i ];
			if ( T_VARIABLE === $id ) {
				$key = '[' === ( $this->t[ $i + 1 ][0] ?? '' ) ? $text . '[' . trim( $this->t[ $i + 2 ][1] ?? '', '\'"' ) . ']' : $text;
				if ( in_array( $text, [ '$_GET', '$_POST', '$_REQUEST', '$_COOKIE' ], true ) || isset( $this->vars[ $key ]['input'] ) || isset( $this->flow[ $key ]['who'] ) ) {
					$seen[ $key ] = 1;
				}
			} elseif ( in_array( $id, [ T_STRING, T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE ], true ) && 1 === preg_match( '~users\b~i', $text ) ) {
				return false;
			}
		}
		return count( $seen ) > 1;
	}

	/** Only fixed values stand between the brackets. */
	private function fixed( int $open ): bool {
		$end = $this->close( $open );
		for ( $i = $open + 1; $i < $end; $i++ ) {
			if ( ! in_array( $this->t[ $i ][0], [ T_CONSTANT_ENCAPSED_STRING, T_LNUMBER, ',' ], true ) ) {
				return false;
			}
		}
		return $end > $open + 1;
	}
}
