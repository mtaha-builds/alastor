<?php
/**
 * Runs code as if the site already had other security keys in wp-config.php.
 * Afterwards everything is turned back, as after a change that failed.
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\Crypto;

trait NewKeys {

	/** @param bool $convert False: the keys were changed by hand, so ALASTOR could not take anything along. */
	private function with_new_keys( callable $code, bool $convert = true ): mixed {
		$out    = null;
		$forget = static fn() => ( new ReflectionProperty( Crypto::class, 'keys' ) )->setValue( null, [] );
		$salt   = static fn( $value, $scheme ) => 'auth' === $scheme ? 'new keynew salt' : $value;
		$inside = static function () use ( $code, $forget, $salt, &$out ): bool {
			$forget();
			add_filter( 'salt', $salt, 10, 2 );
			add_filter( 'pre_option_alastor_rekey', '__return_empty_array' ); // The help for the time in between must not be needed.
			try {
				$out = $code();
			} finally {
				remove_filter( 'pre_option_alastor_rekey', '__return_empty_array' );
				remove_filter( 'salt', $salt, 10 );
				$forget();
			}
			return false;
		};
		$convert ? Crypto::rekey( 'new key', 'new salt', $inside ) : $inside();
		return $out;
	}
}
