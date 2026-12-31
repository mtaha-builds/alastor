<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\ExpertHelp;

use Alastor\Core\Plugin;
use Alastor\Core\Redact;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Takes names, addresses and secrets out of text before it goes into a case
 * file. Each account keeps one number, so the story can still be followed.
 */
final class Scrub {

	/** @var array<string,string> lower-case login or name => number text */
	private array $names = [];
	/** @var string[] */
	private array $secrets = [];
	private int $next = 1;

	public function __construct( private bool $people = false, private bool $addresses = false ) {
		foreach ( [ 'DB_PASSWORD', 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT', 'FTP_PASS' ] as $name ) {
			if ( defined( $name ) ) {
				$this->secrets[] = (string) constant( $name );
			}
		}
		foreach ( Plugin::modules() as $module ) {
			foreach ( $module->secrets() as $key ) {
				$this->secrets[] = (string) Settings::secret( $module->id() . '.' . $key );
			}
		}
		$this->secrets = array_values( array_unique( array_filter( $this->secrets, static fn( $s ) => strlen( $s ) >= 5 ) ) );
	}

	/** Remembers a person, so the login and the shown name get the same number. */
	public function know( string $login, string $name = '' ): void {
		$key = mb_strtolower( $login );
		if ( '' === $key || $this->people ) {
			return;
		}
		/* translators: %d: number that stands for one account. */
		$this->names[ $key ] ??= sprintf( __( 'account %d', 'alastor' ), $this->next++ );
		if ( mb_strlen( $name ) >= 3 ) {
			$this->names[ mb_strtolower( $name ) ] ??= $this->names[ $key ];
		}
	}

	public function account( string $login ): string {
		if ( '' === $login ) {
			return '';
		}
		if ( $this->people ) {
			return $this->secrets( $login );
		}
		$this->know( $login );
		return $this->names[ mb_strtolower( $login ) ];
	}

	/** Known passwords and keys of this site, wherever they appear. */
	public function secrets( string $text ): string {
		return str_replace( $this->secrets, Redact::MARK, $text );
	}

	/** Secrets and server folders. Everything else stays. */
	public function code( string $text ): string {
		return Redact::text( Redact::paths( $this->secrets( mb_scrub( str_replace( "\0", '', $text ), 'UTF-8' ) ) ) );
	}

	public function text( string $text ): string {
		$text = $this->code( $text );
		$text = (string) preg_replace( '~(\bhttps?://[^\s"\'<>?#]+)\?[^\s"\'<>]*~i', '$1?[' . __( 'not included', 'alastor' ) . ']', $text );
		if ( ! $this->people ) {
			$text = (string) preg_replace( '/[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}/i', '[' . __( 'email address', 'alastor' ) . ']', $text );
			if ( $this->names ) {
				$names = array_map( 'strval', array_keys( $this->names ) );
				usort( $names, static fn( $a, $b ) => mb_strlen( $b ) <=> mb_strlen( $a ) );
				// A name inside a path or a longer word is not a person.
				$text = (string) preg_replace_callback( '/(?<![\p{L}\p{N}_.\/\\\\-])(?:' . implode( '|', array_map( static fn( $n ) => preg_quote( $n, '/' ), $names ) ) . ')(?![\p{L}\p{N}_\/\\\\-]|\.\p{L})/iu', fn( $m ) => $this->names[ mb_strtolower( $m[0] ) ] ?? $m[0], $text );
			}
		}
		if ( ! $this->addresses ) {
			$text = (string) preg_replace_callback( '/(?<![0-9A-Za-z.:])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:\d{1,3}(?:\.\d{1,3}){3})?)(?![0-9A-Za-z:])/', static fn( $m ) => filter_var( $m[0], FILTER_VALIDATE_IP ) ? '[' . __( 'IP address', 'alastor' ) . ']' : $m[0], $text );
		}
		return $text;
	}

	/** What a finding or an event points at. */
	public function target( string $type, string $value ): string {
		if ( 'user' === $type ) {
			$ref  = (string) preg_replace( '/^user[:\/#]/i', '', $value );
			$user = ctype_digit( $ref ) ? get_userdata( (int) $ref ) : ( get_user_by( 'login', $ref ) ?: get_user_by( 'email', $ref ) );
			if ( $user ) {
				$this->know( $user->user_login, $user->display_name );
			}
			return $this->account( $user ? $user->user_login : $ref );
		}
		if ( in_array( $type, [ 'request', 'url' ], true ) && str_contains( $value, '?' ) ) {
			$value = strstr( $value, '?', true ) . '?[' . __( 'not included', 'alastor' ) . ']';
		}
		return $this->text( $value );
	}
}
