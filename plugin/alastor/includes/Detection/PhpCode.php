<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Detection;

defined( 'ABSPATH' ) || exit;

/**
 * Reads PHP source as tokens and follows values inside one function: does text
 * from the visitor, from another server or out of an encoded block end up in a
 * place that runs it? The code itself is never run.
 */
final class PhpCode {

	use Reach;

	/** Cheap test, so that most files need no token analysis. */
	private const STRONG = '~\b(?:eval|assert|create_function|gzinflate|gzuncompress|gzdecode|str_rot13|convert_uudecode|hex2bin|base64_decode|shell_exec|passthru|proc_open|popen|pcntl_exec|system|exec|move_uploaded_file|php_uname)\s*\(|\bgoto\s+\w+\s*;|(?:\\\\x[0-9a-f]{2}){4}|(?:chr\s*\([^)]*\)\s*\.\s*){3}|\$[Oo0_]{4,}|(?:[\'"]\w{1,8}[\'"]\s*\.\s*){2}[\'"]\w~i';
	/** Saves something that comes from another server, or loads a picture as PHP. */
	private const FETCH  = '~\bfile_put_contents\s*\(~i';
	private const FAR    = '~https?://|\bcurl_exec\b|\bwp_remote_~i';
	private const PICTURE = '~\.(?:ico|png|jpe?g|gif|bmp|webp)$~i';
	private const LOAD   = '~\b(?:include|require)(?:_once)?\b[^;]{0,300}\.(?:ico|png|jpe?g|gif|bmp|webp)[\'"]~i';
	/** A comment in a place where people do not write one: before a bracket, or between a bracket and a variable. */
	private const WEDGE  = '~[\w\]]\s*(?:/\*(?:[^*]|\*(?!/)){0,400}\*/\s*)+[(\[]|[(\[]\s*(?:/\*(?:[^*]|\*(?!/)){0,400}\*/\s*)+[$\'"]|\w\s*(?://|\#)[^\n]{0,200}\n\s*\(~';
	private const INPUT  = '~\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|php://input|HTTP_[A-Z_]+|getallheaders~';
	private const SINK   = '~\$\w+\s*\(|[\]}]\s*\(|`|\b(?:include|require)(?:_once)?\b|\b(?:call_user_func|array_map|array_filter|array_walk|usort|uasort|uksort|array_reduce|register_shutdown_function|preg_replace|file_put_contents|fwrite)~i';
	/** Mails, signs in or sends something away. See Reach. */
	private const SEND   = '~\b(?:(?:mb_send_|wp_)?mail|wp_set_auth_cookie|wp_generate_auth_cookie|wp_set_current_user|wp_(?:safe_)?remote_(?:post|get|request)|curl_(?:init|setopt|setopt_array)|file_get_contents)\s*\(~i';
	/** Pieces of a word put together. Whether they form a dangerous name is looked at in split(). */
	private const PIECES = '~[\'"][\w\\\\]{1,60}[\'"](?:(?:\s|/\*(?:[^*]|\*(?!/)){0,100}\*/)*+\.(?:\s|/\*(?:[^*]|\*(?!/)){0,100}\*/)*+[\'"][\w\\\\]{1,60}[\'"])++~';

	/** Steps for one file, and more for each token of it. Real packages need far less. */
	private const STEPS     = 1500000;
	private const PER_TOKEN = 10;

	private const RUN     = [ 'assert' => 1, 'create_function' => 1 ];
	private const COMMAND = [ 'system' => 1, 'exec' => 1, 'shell_exec' => 1, 'passthru' => 1, 'popen' => 1, 'proc_open' => 1, 'pcntl_exec' => 1 ];
	/** Text that the site keeps in its database. */
	private const STORED  = [ 'get_option' => 1, 'get_site_option' => 1, 'get_transient' => 1, 'get_site_transient' => 1, 'get_theme_mod' => 1 ];
	private const DECODE  = [ 'base64_decode' => 1, 'gzinflate' => 1, 'gzuncompress' => 1, 'gzdecode' => 1, 'str_rot13' => 1, 'convert_uudecode' => 1, 'hex2bin' => 1, 'strrev' => 1, 'openssl_decrypt' => 1 ];
	private const REMOTE  = [ 'curl_exec' => 1, 'wp_remote_retrieve_body' => 1, 'wp_remote_get' => 1, 'wp_remote_post' => 1, 'stream_get_contents' => 0 ];
	/** Functions that hand their text on more or less unchanged. Any other function around a value counts as a check. */
	private const PASS    = [ 'stripslashes' => 1, 'trim' => 1, 'ltrim' => 1, 'rtrim' => 1, 'urldecode' => 1, 'rawurldecode' => 1, 'json_decode' => 1, 'unserialize' => 1, 'wp_unslash' => 1, 'implode' => 1, 'join' => 1, 'str_replace' => 1, 'substr' => 1, 'strval' => 1, 'strtolower' => 1, 'array_shift' => 1, 'array_pop' => 1, 'reset' => 1, 'end' => 1, 'current' => 1, 'getenv' => 1, 'file_get_contents' => 1, 'explode' => 1, 'pack' => 1, 'preg_split' => 1, 'array_unique' => 1, 'array_values' => 1 ];
	/** Position of the callable among the arguments. */
	private const CALLERS = [ 'call_user_func' => 0, 'call_user_func_array' => 0, 'array_map' => 0, 'array_filter' => 1, 'array_walk' => 1, 'usort' => 1, 'uasort' => 1, 'uksort' => 1, 'array_reduce' => 1, 'register_shutdown_function' => 0, 'preg_replace_callback' => 1 ];
	private const HIDDEN  = '~^(?:eval|assert|create_function|base64_decode|gzinflate|gzuncompress|str_rot13|shell_exec|passthru|system|exec|popen|proc_open|file_put_contents|move_uploaded_file|call_user_func)$~i';
	/** Names that are put back when they are called through a list. */
	private const LISTED  = '~^(?:assert|create_function|base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|shell_exec|passthru|system|exec|popen|proc_open|file_put_contents|file_get_contents|curl_exec|move_uploaded_file|call_user_func)$~i';

	/** @var array<int,array{0:int|string,1:string,2:int}> */
	private array $t = [];
	private int $n   = 0;
	/** @var array<string,array<string,int>> Variable => kinds. */
	private array $vars = [];
	/** @var array<string,int> Checks seen so far in this function: nonce, right. */
	private array $guards = [];
	/** @var array<int,array{rule:string,line:int,what:string}> */
	private array $hits = [];
	/** @var array<string,array{line:int,count:int}> */
	private array $signs = [];
	/** Steps left for this file. A file can be built so that following every value would take minutes. */
	private int $left = self::STEPS;
	/** @var array<int,int>|null Each ( and [ with the place of its closing bracket, and the other way round. */
	private ?array $pairs = null;
	/** @var array<string,int> Functions of this file that only hand their text to base64_decode. */
	private array $decoders = [];

	public static function worth( string $code ): bool {
		return 1 === preg_match( self::STRONG, $code ) || self::watched( $code ) || ( 1 === preg_match( self::INPUT, $code ) && ( 1 === preg_match( self::SINK, $code ) || 1 === preg_match( self::SEND, $code ) ) )
			|| ( 1 === preg_match( self::FETCH, $code ) && 1 === preg_match( self::FAR, $code ) ) || 1 === preg_match( self::LOAD, $code ) || self::split( $code );
	}

	/** The name of a dangerous function in two or more pieces: 'base64' . '_decode'. */
	private static function split( string $code ): bool {
		if ( false === preg_match_all( self::PIECES, $code, $m ) ) {
			return true; // Too long for the quick test, so it is analysed.
		}
		foreach ( $m[0] as $pieces ) {
			$name = stripcslashes( (string) preg_replace( '~/\*.*?\*/|[\'"\s.]~s', '', $pieces ) );
			if ( preg_match( self::HIDDEN, $name ) || preg_match( self::LISTED, $name ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The same code with spaces in place of comments, so that every line and position stays the same.
	 * Null when no comment stands in an odd place, which is so for nearly every file.
	 */
	public static function bare( string $code ): ?string {
		if ( 1 !== preg_match( self::WEDGE, $code ) ) {
			return null;
		}
		$out = '';
		foreach ( @token_get_all( $code ) as $t ) { // phpcs:ignore -- broken code is normal here.
			$text = is_array( $t ) ? $t[1] : $t;
			$out .= is_array( $t ) && in_array( $t[0], [ T_COMMENT, T_DOC_COMMENT ], true ) ? (string) preg_replace( '/[^\r\n]/', ' ', $text ) : $text;
		}
		return strlen( $out ) === strlen( $code ) ? $out : null;
	}

	/** False for files that hold only comments, a guard or an exit, such as the usual empty index.php. */
	public static function has_code( string $code ): bool {
		$text = '';
		foreach ( @token_get_all( substr( $code, 0, 20000 ) ) as $t ) { // phpcs:ignore -- broken code is normal here.
			if ( is_array( $t ) && in_array( $t[0], [ T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_OPEN_TAG, T_CLOSE_TAG ], true ) ) {
				continue;
			}
			$text .= is_array( $t ) ? ( T_INLINE_HTML === $t[0] ? '' : $t[1] ) : $t;
			if ( strlen( $text ) > 600 ) {
				break;
			}
		}
		if ( preg_match( '~^(?:exit|die)(?:\([^)]*\))?;~i', $text ) ) {
			return false; // Nothing after it can run.
		}
		$guard = '(?:exit|die|return)(?:\([^)]*\))?;';
		return ! preg_match( '~^(?:\\\\?defined\([^)]*\)(?:\|\||or)(?:exit|die)(?:\([^)]*\))?;|if\(!\\\\?(?:defined|function_exists)\([^)]*\)\)\{?' . $guard . '\}?|' . $guard . '|header\([^)]*\);|http_response_code\(\d+\);)*$~i', $text );
	}

	/** True when the file is only "return" with constant data. */
	public static function is_data( string $code ): bool {
		foreach ( @token_get_all( $code ) as $t ) { // phpcs:ignore
			$id = is_array( $t ) ? $t[0] : $t;
			if ( ! in_array( $id, [ T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_OPEN_TAG, T_CLOSE_TAG, T_RETURN, T_ARRAY, T_CONSTANT_ENCAPSED_STRING, T_LNUMBER, T_DNUMBER, T_DOUBLE_ARROW, T_STRING, T_DECLARE, '[', ']', '(', ')', ',', ';', '-', '.', '=' ], true )
				|| ( T_STRING === $id && ! preg_match( '/^(?:true|false|null|strict_types)$/i', $t[1] ) ) ) {
				return false;
			}
		}
		return true;
	}

	/** @return array{hits:array,signs:array,stopped:bool} "stopped" means that the file took too many steps to read it all. */
	public static function analyse( string $code ): array {
		$me = new self();
		foreach ( @token_get_all( $code ) as $t ) { // phpcs:ignore
			if ( ! is_array( $t ) ) {
				$me->t[] = [ $t, $t, $me->n ? $me->t[ $me->n - 1 ][2] : 1 ];
			} elseif ( in_array( $t[0], [ T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ], true ) ) {
				continue;
			} elseif ( T_NAME_FULLY_QUALIFIED === $t[0] ) {
				$me->t[] = [ T_STRING, ltrim( $t[1], '\\' ), $t[2] ];
			} else {
				$me->t[] = $t;
			}
			++$me->n;
		}
		$me->left += self::PER_TOKEN * $me->n;
		$me->wrappers();
		$me->names();
		$me->prepare( $code );
		$me->walk();
		$me->join_calls();
		$me->style( $code );
		return [ 'hits' => array_values( $me->hits ), 'signs' => $me->signs, 'stopped' => $me->left < 0 ];
	}

	/**
	 * function d( $s ) { $f = 'base64' . '_decode'; return $f( $s ); } is a plain decoder whose name was cut only to get
	 * past a style check. It becomes "return base64_decode( $s )", and a call of d() counts as decoding from then on.
	 */
	private function wrappers(): void {
		$name = '';
		$out  = [];
		for ( $i = 0; $i < $this->n; $i++ ) {
			$t = $this->t[ $i ];
			if ( T_FUNCTION === $t[0] ) {
				$name = T_STRING === ( $this->t[ $i + 1 ][0] ?? 0 ) ? strtolower( $this->t[ $i + 1 ][1] ) : '';
			} elseif ( '' !== $name && T_VARIABLE === $t[0] && '=' === ( $this->t[ $i + 1 ][0] ?? '' ) && T_CONSTANT_ENCAPSED_STRING === ( $this->t[ $i + 2 ][0] ?? 0 ) ) {
				$text = '';
				for ( $j = $i + 2; $j < $this->n && in_array( $this->t[ $j ][0], [ T_CONSTANT_ENCAPSED_STRING, '.' ], true ); $j++ ) {
					$text .= '.' === $this->t[ $j ][0] ? '' : $this->plain( $this->t[ $j ][1] );
				}
				$next = array_column( array_slice( $this->t, $j, 7 ), 0 );
				$text = strtolower( $text );
				// Also base64_decode( strtr( $s, '-_', '+/' ) ), the usual form for text that came in an address.
				$url  = [ ';', T_RETURN, T_VARIABLE, '(', T_STRING, '(', T_VARIABLE ] === $next && 1 === preg_match( '~^strtr\(\$\w+,[\'"]-_[\'"],[\'"]\+/[\'"]\)\);$~i', $this->text( $j + 4, $j + 14 ) );
				if ( $j > $i + 3 && 'base64_decode' === $text && ( $url || [ ';', T_RETURN, T_VARIABLE, '(', T_VARIABLE, ')', ';' ] === $next ) && $t[1] === $this->t[ $j + 2 ][1] && '$_' !== substr( $this->t[ $j + ( $url ? 6 : 4 ) ][1], 0, 2 ) ) {
					$this->sign( 'split_decode', $t[2] );
					$this->decoders[ $name ] = 1;
					$out[] = $this->t[ $j + 1 ];
					$out[] = [ T_STRING, 'base64_decode', $this->t[ $j + 2 ][2] ];
					$i     = $j + 2;
					continue;
				}
			}
			$out[] = $t;
		}
		$this->t     = $out;
		$this->n     = count( $out );
		$this->pairs = null;
	}

	/** Puts the name back where a function is called as an entry of a list: $n = [ 'as' . 'sert' ]; $n[0]( ... ). */
	private function names(): void {
		$lists = [];
		$out   = [];
		for ( $i = 0; $i < $this->n; $i++ ) {
			$t = $this->t[ $i ];
			if ( T_VARIABLE === $t[0] ) {
				$next = $this->t[ $i + 1 ][0] ?? '';
				if ( '=' === $next ) {
					$open = T_ARRAY === ( $this->t[ $i + 2 ][0] ?? 0 ) ? $i + 3 : $i + 2;
					unset( $lists[ $t[1] ] );
					if ( '[' === ( $this->t[ $open ][0] ?? '' ) || ( $open === $i + 3 && '(' === ( $this->t[ $open ][0] ?? '' ) ) ) {
						$end = '[' === $this->t[ $open ][0] ? $this->skip( $open ) : $this->close( $open );
						foreach ( $end - $open < 2000 ? $this->args( $open, $end ) : [] as $k => [ $from, $to ] ) {
							if ( T_DOUBLE_ARROW === ( $this->t[ $from + 1 ][0] ?? 0 ) ) {
								$k     = trim( $this->t[ $from ][1], '\'"' );
								$from += 2;
							}
							$name = '';
							for ( $j = $from; $j < $to; $j++ ) {
								if ( T_CONSTANT_ENCAPSED_STRING === $this->t[ $j ][0] ) {
									$name .= $this->plain( $this->t[ $j ][1] );
								} elseif ( '.' !== $this->t[ $j ][0] ) {
									$name = '';
									break;
								}
							}
							if ( preg_match( self::LISTED, $name ) ) {
								$lists[ $t[1] ][ (string) $k ] = $name;
							}
						}
					}
				} elseif ( '[' === $next && ']' === ( $this->t[ $i + 3 ][0] ?? '' ) && '(' === ( $this->t[ $i + 4 ][0] ?? '' ) ) {
					$name = $lists[ $t[1] ][ trim( $this->t[ $i + 2 ][1], '\'"' ) ] ?? null;
					if ( null !== $name ) {
						$this->sign( 'hidden_call', $t[2] );
						$out[] = [ T_STRING, $name, $t[2] ];
						$i    += 3;
						continue;
					}
				}
			}
			$out[] = $t;
		}
		$this->t     = $out;
		$this->n     = count( $out );
		$this->pairs = null;
	}

	private function walk(): void {
		$scopes  = [];
		$pending = false;
		$head    = 0;
		$class   = null;
		$ns      = false;
		$look    = array_flip( [ T_NAMESPACE, T_CLASS, T_FUNCTION, '{', T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES, '}', ';', T_VARIABLE, T_EVAL, T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE, '`', T_GOTO, T_STRING, T_CONSTANT_ENCAPSED_STRING, ']', T_TRAIT, T_ENUM, T_FOREACH, T_IF, T_ELSEIF, T_SWITCH, T_MATCH, T_FN ] );
		for ( $i = 0; $i < $this->n && $this->left >= 0; $i++ ) {
			[ $id, $text, $line ] = $this->t[ $i ];
			if ( ! isset( $look[ $id ] ) ) {
				continue;
			}
			switch ( $id ) {
				case T_NAMESPACE:
				case T_CLASS:
				case T_TRAIT:
				case T_ENUM:
					$ns = true;
					if ( T_NAMESPACE !== $id && T_DOUBLE_COLON !== ( $this->t[ $i - 1 ][0] ?? 0 ) ) {
						$class = T_STRING === ( $this->t[ $i + 1 ][0] ?? 0 ) ? strtolower( $this->t[ $i + 1 ][1] ) : "class $i";
					}
					break;
				case T_FUNCTION:
					$pending = true;
					$head    = $i;
					break;
				case '{':
				case T_CURLY_OPEN:
				case T_DOLLAR_OPEN_CURLY_BRACES:
					$scopes[] = $pending && '{' === $id ? [ $this->vars, $this->guards, $this->flow, $this->fn ] : ( null !== $class && '{' === $id ? $this->class : null );
					if ( $pending && '{' === $id ) {
						$this->enter( $head );
						$pending = false;
					} elseif ( null !== $class && '{' === $id ) {
						$this->class = $class;
						$class       = null;
					}
					break;
				case '}':
					$old = array_pop( $scopes );
					if ( is_string( $old ) ) {
						$this->class = $old;
					} elseif ( null !== $old ) {
						[ $this->vars, $this->guards, $this->flow, $this->fn ] = $old;
					}
					break;
				case ';':
					$pending = false;
					break;
				case T_VARIABLE:
					$this->variable( $i );
					break;
				case T_EVAL:
					$this->sign( 'eval', $line );
					$this->run( 'eval', $i + 1, $line );
					break;
				case T_INCLUDE:
				case T_INCLUDE_ONCE:
				case T_REQUIRE:
				case T_REQUIRE_ONCE:
					$end = $this->until( $i + 1 );
					if ( $this->pure( $i + 1, $end ) && isset( $this->kinds( $i + 1, $end )['input'] ) ) {
						$this->hit( 'AL-PHP-106', $line, $text );
					} elseif ( $this->picture( $i + 1, $end ) ) {
						$this->hit( 'AL-PHP-115', $line, $text );
					} elseif ( $this->pure( $i + 1, $end ) ) {
						$this->place( 'AL-PHP-106', 'pure', [ $this->passed( $this->kinds( $i + 1, $end ), true ) ], $line, $text );
					}
					break;
				case '`':
					$end = $i + 1;
					while ( $end < $this->n && '`' !== $this->t[ $end ][0] ) {
						++$end;
					}
					$this->command( $i + 1, $end, $line, 'backticks' );
					$this->sign( 'command', $line );
					$i = $end;
					break;
				case T_FOREACH:
					$this->each( $i );
					break;
				case T_IF:
				case T_ELSEIF:
				case T_SWITCH:
					$this->ask( $i );
					break;
				case T_MATCH:
					$this->ask_match( $i );
					break;
				case T_FN:
					$this->arrow( $i );
					break;
				case T_GOTO:
					$this->sign( 'goto', $line );
					break;
				case T_STRING:
					$this->call( $i );
					break;
				case T_CONSTANT_ENCAPSED_STRING:
					$this->literal( $i );
					break;
				case ']':
					// $x['name']( ... )
					if ( '(' === ( $this->t[ $i + 1 ][0] ?? '' ) ) {
						$open = $this->back( $i );
						$base = $open - 1;
						while ( $base > 0 && ']' === $this->t[ $base ][0] ) {
							$base = $this->back( $base ) - 1;
						}
						if ( T_VARIABLE === ( $this->t[ $base ][0] ?? 0 ) && ! in_array( $this->t[ $base - 1 ][0] ?? 0, [ T_NEW, T_DOUBLE_COLON ], true ) ) {
							$this->called( $base, $i + 1, $line );
						}
					}
					break;
			}
		}
		if ( ! $ns ) {
			$this->sign( 'plain', 1 );
		}
	}

	private function variable( int $i ): void {
		$next = $this->t[ $i + 1 ][0] ?? '';
		$prev = $this->t[ $i - 1 ][0] ?? '';
		$name = $this->t[ $i ][1];
		if ( '(' === $next && ! in_array( $prev, [ T_NEW, T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION ], true ) ) {
			$this->called( $i, $i + 1, $this->t[ $i ][2] );
		}
		if ( $this->follow ) {
			$this->keep( $i );
		}
		// Assignments, also to one array entry with a fixed name.
		$key = $name;
		$at  = $i + 1;
		if ( '[' === $next && ']' === ( $this->t[ $i + 3 ][0] ?? '' ) && T_VARIABLE !== $this->t[ $i + 2 ][0] ) {
			$key .= '[' . trim( $this->t[ $i + 2 ][1], '\'"' ) . ']';
			$at   = $i + 4;
		}
		$op = $this->t[ $at ][0] ?? '';
		if ( '=' !== $op && T_CONCAT_EQUAL !== $op ) {
			return;
		}
		$end   = $this->until( $at + 1 );
		$kinds = $this->kinds( $at + 1, $end );
		$this->folded( $at + 1, $end );
		if ( T_CONCAT_EQUAL === $op ) {
			$kinds += $this->vars[ $key ] ?? [];
		}
		if ( isset( $kinds['input'] ) && ! $this->pure( $at + 1, $end ) ) {
			$kinds['part'] = 1; // Fixed text stands next to the visitor's text.
		} elseif ( $kinds && ! $this->pure( $at + 1, $end ) ) {
			$kinds['joined'] = 1; // The same for the text of a parameter.
		}
		if ( $kinds ) {
			$this->vars[ $key ] = $kinds;
		} else {
			unset( $this->vars[ $key ] );
		}
	}

	/** A function whose name is in a variable. */
	private function called( int $var, int $open, int $line ): void {
		$close = $this->close( $open );
		$name  = $this->kinds( $var, $open );
		$args  = $this->kinds( $open + 1, $close );
		if ( isset( $name['input'] ) ) {
			$this->hit( 'AL-PHP-105', $line, $this->t[ $var ][1] . '(...)' );
		} elseif ( isset( $name['decoded'] ) || isset( $name['built'] ) ) {
			$this->sign( 'hidden_call', $line );
			if ( isset( $args['input'] ) || isset( $args['decoded'] ) || isset( $args['remote'] ) ) {
				$this->hit( 'AL-PHP-111', $line, $this->t[ $var ][1] . '(...)' );
			}
		} else {
			$this->place( 'AL-PHP-105', 'pure', [ $this->passed( $name, true ) ], $line, $this->t[ $var ][1] . '(...)' );
		}
		if ( '$GLOBALS' === $this->t[ $var ][1] ) {
			$this->sign( 'globals_call', $line );
		}
	}

	private function call( int $i ): void {
		if ( '(' !== ( $this->t[ $i + 1 ][0] ?? '' ) ) {
			return;
		}
		$this->own( $i );
		$name = strtolower( $this->t[ $i ][1] );
		$line = $this->t[ $i ][2];
		if ( in_array( $this->t[ $i - 1 ][0] ?? '', [ T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION, T_NEW ], true ) ) {
			return;
		}
		$open  = $i + 1;
		$close = $this->close( $open );
		if ( preg_match( self::SEND, $name . '(' ) ) {
			$this->send( $name, $open, $close, $line );
		} elseif ( isset( self::WRITES[ $name ] ) ) {
			$this->write( $name, $open, $close, $line );
		}
		if ( isset( self::RUN[ $name ] ) ) {
			$this->run( $name, $open, $line );
		} elseif ( isset( self::COMMAND[ $name ] ) ) {
			$this->sign( 'command', $line );
			$this->sign( 'command_' . $name, $line );
			$this->command( $open + 1, $this->args( $open, $close )[0][1] ?? $close, $line, $name );
		} elseif ( isset( self::DECODE[ $name ] ) ) {
			$this->sign( 'decode', $line );
			if ( isset( self::DECODE[ strtolower( $this->t[ $open + 1 ][1] ?? '' ) ] ) ) {
				$this->sign( 'decode_nested', $line );
			}
		} elseif ( isset( self::CALLERS[ $name ] ) ) {
			$args = $this->args( $open, $close );
			$fn   = $args[ self::CALLERS[ $name ] ] ?? null;
			if ( $fn ) {
				$text  = 1 === $fn[1] - $fn[0] && T_CONSTANT_ENCAPSED_STRING === $this->t[ $fn[0] ][0] ? strtolower( trim( $this->t[ $fn[0] ][1], '\'"' ) ) : '';
				$kinds = $this->kinds( $fn[0], $fn[1] );
				$all   = $this->kinds( $open + 1, $close );
				if ( isset( $kinds['input'] ) && $this->pure( $fn[0], $fn[1] ) && ! $this->method( $fn[0], $fn[1] ) ) {
					$this->hit( 'AL-PHP-105', $line, $name );
				} elseif ( ( isset( self::RUN[ $text ] ) || isset( self::COMMAND[ $text ] ) ) && ( isset( $all['input'] ) || isset( $all['decoded'] ) || isset( $all['remote'] ) ) ) {
					$this->hit( 'AL-PHP-101', $line, $name . ' ' . $text );
				}
			}
		} elseif ( 'file_put_contents' === $name || 'fwrite' === $name || 'fputs' === $name ) {
			$args = $this->args( $open, $close );
			$data = isset( $args[1] ) ? $this->kinds( $args[1][0], $args[1][1] ) : [];
			$to   = isset( $args[0] ) ? $this->kinds( $args[0][0], $args[0][1] ) : [];
			if ( isset( $data['input'] ) ) {
				$this->sign( 'write_input', $line );
				if ( 'file_put_contents' === $name && ( isset( $to['input'] ) || isset( $data['decoded'] ) )
					&& ! ( isset( $this->guards['nonce'], $this->guards['right'] ) && ( isset( $to['part'] ) || ! $this->pure( $args[0][0], $args[0][1] ) ) ) ) {
					$this->hit( 'AL-PHP-107', $line, $name );
				}
			}
			$php = isset( $args[0] ) && preg_match( '~\.ph(?:p\d?|tml|ar)[\'"]$~i', $this->text( $args[0][0], $args[0][1] ) );
			if ( $php && isset( $data['remote'] ) ) {
				$this->hit( 'AL-PHP-113', $line, $name );
			}
		} elseif ( in_array( $name, [ 'opendir', 'scandir', 'glob', 'readfile', 'highlight_file', 'show_source', 'fopen', 'file_get_contents' ], true ) ) {
			if ( isset( $this->kinds( $open + 1, $close )['input'] ) ) {
				$this->sign( 'read_input', $line );
			}
		} elseif ( in_array( $name, [ 'unlink', 'rename', 'chmod', 'rmdir', 'mkdir', 'touch', 'copy' ], true ) ) {
			if ( isset( $this->kinds( $open + 1, $close )['input'] ) ) {
				$this->sign( 'change_input', $line );
			}
		} elseif ( 'move_uploaded_file' === $name ) {
			$this->sign( 'upload', $line );
		} elseif ( in_array( $name, [ 'php_uname', 'posix_getpwuid', 'posix_getgrgid', 'getmyuid', 'get_current_user', 'disk_free_space', 'disk_total_space' ], true ) ) {
			$this->sign( 'server_facts', $line );
		} elseif ( in_array( $name, [ 'add_action', 'add_filter', 'current_user_can', 'wp_verify_nonce', 'check_admin_referer', 'check_ajax_referer', 'defined' ], true ) ) {
			$this->sign( 'wordpress', $line );
			if ( 'current_user_can' === $name ) {
				$this->guards['right'] = 1;
			} elseif ( in_array( $name, [ 'wp_verify_nonce', 'check_admin_referer', 'check_ajax_referer' ], true ) ) {
				$this->guards['nonce'] = 1;
			}
		} elseif ( 'chr' === $name ) {
			$this->sign( 'chr', $line );
		} elseif ( 'error_reporting' === $name && '0' === ( $this->t[ $open + 1 ][1] ?? '' ) ) {
			$this->sign( 'quiet', $line );
		} elseif ( 'preg_replace' === $name && preg_match( '~^[\'"]([^\w\s\\\\]).*\1[a-z]*e[a-z]*[\'"]$~is', $this->t[ $open + 1 ][1] ?? '' ) && isset( $this->kinds( $open + 2, $close )['input'] ) ) {
			$this->hit( 'AL-PHP-101', $line, 'preg_replace /e' );
		}
	}

	private function run( string $name, int $open, int $line ): void {
		$end   = '(' === ( $this->t[ $open ][0] ?? '' ) ? $this->close( $open ) : $this->until( $open );
		// After the bracket: a function name in front of it would count as a check.
		$kinds = $this->kinds( '(' === ( $this->t[ $open ][0] ?? '' ) ? $open + 1 : $open, $end );
		if ( isset( $kinds['input'] ) ) {
			$this->hit( 'AL-PHP-101', $line, $name );
		} elseif ( isset( $kinds['remote'] ) ) {
			$this->hit( 'AL-PHP-103', $line, $name );
		} elseif ( isset( $kinds['decoded'] ) ) {
			$this->hit( 'AL-PHP-102', $line, $name );
		} elseif ( isset( $kinds['stored'] ) && 'assert' !== $name ) {
			$this->hit( 'AL-PHP-114', $line, $name );
		} else {
			$this->place( 'AL-PHP-101', 'input', [ $kinds ], $line, $name );
		}
	}

	/** A callable of the form [ $object, name ] whose first part is fixed: only methods of that object can be reached. */
	private function method( int $from, int $to ): bool {
		$open = T_ARRAY === ( $this->t[ $from ][0] ?? 0 ) ? $from + 1 : $from;
		if ( ! in_array( $this->t[ $open ][0] ?? '', [ '[', '(' ], true ) || ( $open === $from && '(' === $this->t[ $open ][0] ) ) {
			return false;
		}
		$args = $this->args( $open, $to - 1 );
		return 2 === count( $args ) && ! isset( $this->kinds( $args[0][0], $args[0][1] )['input'] );
	}

	/** The path of an included file is fixed text and ends like a picture. */
	private function picture( int $from, int $to ): bool {
		for ( $i = $to - 1; $i >= $from && ')' === $this->t[ $i ][0]; $i-- ); // phpcs:ignore -- skips closing brackets.
		return $i >= $from && T_CONSTANT_ENCAPSED_STRING === $this->t[ $i ][0] && 1 === preg_match( self::PICTURE, $this->plain( $this->t[ $i ][1] ) );
	}

	private function command( int $from, int $to, int $line, string $name ): void {
		$kinds = $this->kinds( $from, $to );
		if ( isset( $kinds['input'] ) ) {
			$this->hit( $this->pure( $from, $to ) ? 'AL-PHP-104' : 'AL-PHP-109', $line, $name );
		} elseif ( isset( $kinds['decoded'] ) && $this->pure( $from, $to ) ) {
			$this->hit( 'AL-PHP-108', $line, $name );
		} else {
			if ( $this->pure( $from, $to ) ) {
				$this->place( 'AL-PHP-104', 'pure', [ $this->passed( $kinds, true ) ], $line, $name );
			}
			$this->place( 'AL-PHP-109', 'input', [ $kinds ], $line, $name );
		}
	}

	/** Where the values between two tokens come from: input, decoded, remote, built. */
	private function kinds( int $from, int $to ): array {
		$start  = $this->after_test( $from, $to );
		$test   = $start > $from && ':' === ( $this->t[ $start ][0] ?? '' ) ? $this->short_test( $from, $start - 1 ) : []; // In "a ?: b" the test is the value too.
		$out    = $test;
		$stack  = [];
		$checks = 0; // Open brackets of functions that count as a check.
		$is     = static fn( $fn ) => '' !== $fn && ! isset( self::PASS[ $fn ] ) && ! isset( self::DECODE[ $fn ] ) && ! isset( self::REMOTE[ $fn ] );
		for ( $i = $start; $i < $to; $i++ ) {
			[ $id, $text ] = $this->t[ $i ];
			--$this->left;
			if ( '[' === $id && in_array( $this->t[ $i - 1 ][0] ?? '', [ T_VARIABLE, ']', T_STRING ], true ) ) {
				$i = $this->skip( $i ); // The key only picks an entry of a list.
				continue;
			}
			if ( '(' === $id ) {
				$before  = $this->t[ $i - 1 ] ?? [ 0, '' ];
				$stack[] = match ( true ) {
					// array_map( 'trim', ... ) hands the list on like trim() itself.
					T_STRING === $before[0] && 'array_map' === strtolower( $before[1] ) && isset( self::PASS[ strtolower( trim( $this->t[ $i + 1 ][1] ?? '', '\'"' ) ) ] ) => 'trim',
					T_STRING === $before[0]                                       => strtolower( $before[1] ),
					in_array( $before[0], [ T_ISSET, T_EMPTY, ']', T_VARIABLE ], true ) => 'other',
					default                                                       => '',
				};
				$checks += $is( end( $stack ) ) ? 1 : 0;
				continue;
			}
			if ( ')' === $id ) {
				$checks -= $stack && $is( array_pop( $stack ) ) ? 1 : 0;
				continue;
			}
			if ( in_array( $id, [ T_IS_EQUAL, T_IS_IDENTICAL, T_IS_NOT_EQUAL, T_IS_NOT_IDENTICAL, T_BOOLEAN_AND, T_BOOLEAN_OR, T_INT_CAST, T_BOOL_CAST, T_DOUBLE_CAST, T_INSTANCEOF, T_FN, T_FUNCTION, '!', '<', '>' ], true ) ) {
				if ( ! $stack || '' === end( $stack ) ) {
					return $test; // The value is a number, true or false, or a piece of code of its own.
				}
				continue;
			}
			if ( $checks ) {
				continue;
			}
			if ( T_VARIABLE === $id ) {
				if ( in_array( $text, [ '$_GET', '$_POST', '$_REQUEST', '$_COOKIE' ], true ) ) {
					$out['input'] = 1;
				} elseif ( '$_SERVER' === $text ) {
					if ( preg_match( '~^[\'"](?:HTTP_(?!HOST)|QUERY_STRING)~', $this->t[ $i + 2 ][1] ?? '' ) ) {
						$out['input'] = 1;
					}
				} else {
					$key  = '[' === ( $this->t[ $i + 1 ][0] ?? '' ) ? $text . '[' . trim( $this->t[ $i + 2 ][1] ?? '', '\'"' ) . ']' : $text;
					$have = $this->vars[ $key ] ?? $this->vars[ $text ] ?? [];
					$out += $have;
					$this->left -= count( $have );
				}
			} elseif ( T_STRING === $id && '(' === ( $this->t[ $i + 1 ][0] ?? '' ) ) {
				$fn = strtolower( $text );
				if ( isset( self::DECODE[ $fn ] ) || isset( $this->decoders[ $fn ] ) ) {
					$out['decoded'] = 1;
				} elseif ( ! empty( self::REMOTE[ $fn ] ) || ( 'file_get_contents' === $fn && preg_match( '~^[\'"]https?://~i', $this->t[ $i + 2 ][1] ?? '' ) ) ) {
					$out['remote'] = 1;
				} elseif ( isset( self::STORED[ $fn ] ) ) {
					$out['stored'] = 1;
				} elseif ( 'getallheaders' === $fn ) {
					$out['input'] = 1;
				} elseif ( 'chr' === $fn && '.' === ( $this->t[ $this->close( $i + 1 ) + 1 ][0] ?? '' ) ) {
					$out['built'] = 1;
				}
			} elseif ( T_CONSTANT_ENCAPSED_STRING === $id ) {
				if ( 'php://input' === trim( $text, '\'"' ) ) {
					$out['input'] = 1;
				} elseif ( preg_match( '/^"(?:\\\\x[0-9a-f]{2}|\\\\[0-7]{2,3}|\w){6,}"$/i', $text ) && str_contains( $text, '\\' ) ) {
					$out['built'] = 1;
				}
			}
		}
		if ( ! isset( $out['built'] ) && null !== $this->folded( $from, $to ) ) {
			$out['built'] = 1;
		}
		return $out;
	}

	/** "a ? b : c": the test before the question mark does not become the value. */
	private function after_test( int $from, int $to ): int {
		$depth = 0;
		$this->left -= $to - $from;
		if ( $this->is_closure( $from, $to ) ) {
			return $from; // A "?" inside it belongs to its own code.
		}
		for ( $i = $from; $i < $to; $i++ ) {
			$c = $this->t[ $i ][0];
			if ( '(' === $c || '[' === $c ) {
				++$depth;
			} elseif ( ')' === $c || ']' === $c ) {
				--$depth;
			} elseif ( '?' === $c && 0 === $depth ) {
				return $i + 1;
			}
		}
		return $from;
	}
	/** The test of "a ?: b". A comparison gives true or false, never the value of a visitor. */
	private function short_test( int $from, int $to ): array {
		for ( $i = $from; $i < $to; $i++ ) {
			if ( in_array( $this->t[ $i ][0], [ T_IS_SMALLER_OR_EQUAL, T_IS_GREATER_OR_EQUAL, T_SPACESHIP ], true ) ) {
				return [];
			}
		}
		return $this->kinds( $from, $to );
	}

	/** True when these tokens are one function without a name and nothing else. Such a value is code of this file, whatever it reads. */
	private function is_closure( int $from, int $to ): bool {
		$i = $from + ( T_STATIC === ( $this->t[ $from ][0] ?? 0 ) ? 1 : 0 );
		if ( $i >= $to || ! in_array( $this->t[ $i ][0], [ T_FN, T_FUNCTION ], true ) ) {
			return false;
		}
		if ( T_FN === $this->t[ $i ][0] ) {
			return true; // It reaches up to the end.
		}
		for ( $depth = 0; $i < $to; $i++ ) {
			$c = $this->t[ $i ][0];
			if ( '{' === $c || T_CURLY_OPEN === $c || T_DOLLAR_OPEN_CURLY_BRACES === $c ) {
				++$depth;
			} elseif ( '}' === $c && --$depth <= 0 ) {
				return $i === $to - 1;
			}
		}
		return false;
	}


	/** Name of a function that was cut into pieces ("ba" . "se64..."), or null. */
	private function folded( int $from, int $to ): ?string {
		$text  = '';
		$parts = 0;
		for ( $i = $from; $i < $to && $i < $from + 80; $i++ ) {
			if ( T_CONSTANT_ENCAPSED_STRING === $this->t[ $i ][0] ) {
				$text .= $this->plain( $this->t[ $i ][1] );
				++$parts;
			} elseif ( '.' !== $this->t[ $i ][0] ) {
				return null;
			}
		}
		if ( $parts > 1 && preg_match( self::HIDDEN, $text ) ) {
			$this->sign( 'split_name', $this->t[ $from ][2] );
			return $text;
		}
		return null;
	}

	private function literal( int $i ): void {
		$text = $this->t[ $i ][1];
		$line = $this->t[ $i ][2];
		$len  = strlen( $text );
		if ( $len > 800 && preg_match( '~^[\'"][A-Za-z0-9+/=\s]+[\'"]$~', $text ) && Text::entropy( substr( $text, 0, 4000 ) ) > 5.2 ) {
			$this->sign( 'packed_text', $line );
		}
		if ( '"' === $text[0] && preg_match_all( '/\\\\(?:x[0-9a-f]{2}|[0-7]{2,3})/i', $text ) >= 6 ) {
			$plain = $this->plain( $text );
			if ( preg_match( self::HIDDEN, trim( $plain ) ) ) {
				$this->sign( 'escaped_name', $line );
			} elseif ( mb_check_encoding( $plain, 'ASCII' ) && ctype_print( $plain ) && strlen( $plain ) >= 10 ) {
				$this->sign( 'escaped_text', $line );
			}
		}
	}

	private function plain( string $literal ): string {
		$inner = substr( $literal, 1, -1 );
		return '"' === $literal[0] ? stripcslashes( $inner ) : $inner;
	}

	/** Signs that come from the look of the whole file. */
	private function style( string $code ): void {
		$names = [];
		foreach ( $this->t as $t ) {
			if ( T_VARIABLE === $t[0] && ! isset( $names[ $t[1] ] ) ) {
				$names[ $t[1] ] = preg_match( '/^\$(?=.*[O0Il1])(?:[O0_]{4,}|[Il1_]{4,})$/', $t[1] ) ? $t[2] : 0;
			}
		}
		$odd = array_filter( $names );
		if ( count( $odd ) >= 3 ) {
			$this->sign( 'odd_names', min( $odd ), count( $odd ) );
		}
		if ( isset( $this->signs['decode'] ) || isset( $this->signs['eval'] ) ) {
			$at = 0;
			foreach ( explode( "\n", $code ) as $k => $l ) {
				if ( strlen( $l ) > 5000 ) {
					$at = $k + 1;
					break;
				}
			}
			if ( $at ) {
				$this->sign( 'long_line', $at );
			}
		}
	}

	private function text( int $from, int $to ): string {
		return implode( '', array_column( array_slice( $this->t, $from, min( 60, $to - $from ) ), 1 ) );
	}

	/** No fixed text is added to the value, so whoever controls it controls all of it. */
	private function pure( int $from, int $to ): bool {
		$this->left -= $to - $from;
		for ( $i = $from; $i < $to; $i++ ) {
			$t = $this->t[ $i ];
			if ( '.' === $t[0] || '"' === $t[0] || T_ENCAPSED_AND_WHITESPACE === $t[0] || ( T_STRING === $t[0] && '(' !== ( $this->t[ $i + 1 ][0] ?? '' ) ) ) {
				return false;
			}
		}
		return true;
	}

	/** Index of the token that ends the expression. */
	private function until( int $i ): int {
		$depth = 0;
		for ( ; $i < $this->n; $i++ ) {
			--$this->left;
			$c = $this->t[ $i ][0];
			if ( '(' === $c || '[' === $c || '{' === $c ) {
				++$depth;
			} elseif ( ')' === $c || ']' === $c || '}' === $c ) {
				if ( --$depth < 0 ) {
					return $i;
				}
			} elseif ( ( ';' === $c || ',' === $c || T_CLOSE_TAG === $c ) && 0 === $depth ) {
				return $i;
			}
		}
		return $this->n;
	}

	/** Finds the partner of every bracket once, so that nobody has to count from the start again. */
	private function pair( int $at ): ?int {
		if ( null === $this->pairs ) {
			$this->pairs = [];
			$open        = [ '(' => [], '[' => [] ];
			foreach ( $this->t as $i => [ $c ] ) {
				if ( '(' === $c || '[' === $c ) {
					$open[ $c ][]      = $i;
					$this->pairs[ $i ] = $this->n;
				} elseif ( ')' === $c || ']' === $c ) {
					$from = array_pop( $open[ ')' === $c ? '(' : '[' ] );
					if ( null !== $from ) {
						$this->pairs[ $from ] = $i;
						$this->pairs[ $i ]    = $from;
					}
				}
			}
		}
		return $this->pairs[ $at ] ?? null;
	}

	private function close( int $open ): int {
		if ( '(' === ( $this->t[ $open ][0] ?? '' ) ) {
			return $this->pair( $open ) ?? $this->n;
		}
		$depth = 0;
		for ( $i = $open; $i < $this->n; $i++ ) {
			--$this->left;
			$c = $this->t[ $i ][0];
			if ( '(' === $c ) {
				++$depth;
			} elseif ( ')' === $c && 0 === --$depth ) {
				return $i;
			}
		}
		return $this->n;
	}

	/** Index of the bracket that closes the one at $open. */
	private function skip( int $open ): int {
		return $this->pair( $open ) ?? $this->n;
	}

	private function back( int $close ): int {
		return $this->pair( $close ) ?? 0;
	}

	/** @return array<int,array{0:int,1:int}> Start and end of each argument. */
	private function args( int $open, int $close ): array {
		$this->left -= $close - $open;
		$out   = [];
		$depth = 0;
		$from  = $open + 1;
		for ( $i = $from; $i < $close; $i++ ) {
			$c = $this->t[ $i ][0];
			if ( '(' === $c || '[' === $c || '{' === $c ) {
				++$depth;
			} elseif ( ')' === $c || ']' === $c || '}' === $c ) {
				--$depth;
			} elseif ( ',' === $c && 0 === $depth ) {
				$out[] = [ $from, $i ];
				$from  = $i + 1;
			}
		}
		if ( $from < $close ) {
			$out[] = [ $from, $close ];
		}
		return $out;
	}

	private function sign( string $name, int $line, int $count = 1 ): void {
		if ( isset( $this->signs[ $name ] ) ) {
			$this->signs[ $name ]['count'] += $count;
		} else {
			$this->signs[ $name ] = [ 'line' => $line, 'count' => $count ];
		}
	}

	private function hit( string $rule, int $line, string $what ): void {
		$this->hits[ $rule . $line ] ??= [ 'rule' => $rule, 'line' => $line, 'what' => $what ];
	}
}
