<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SafeUpdate;

use Alastor\Core\Db;
use Alastor\Core\Jobs;
use Alastor\Core\Plugin;
use Alastor\Core\Redact;
use Alastor\Hardening\Probe;

defined( 'ABSPATH' ) || exit;

/**
 * Opens a few pages of this site like a visitor, before and after an update, and compares the answers. With
 * WooCommerce one product goes into the cart of a visitor who does not exist. No order is placed.
 */
final class Pages {

	/** Tells the asked page that this is such a check. It counts only together with the mark of Probe. */
	public const HEADER = 'X-Alastor-Look';

	private const MAX     = 4194304;
	private const TIMEOUT = 20;
	/** A page that asks for a password or says "later" cannot be compared. */
	private const CLOSED  = [ 401, 403, 407, 429, 503 ];

	/**
	 * Addresses for one check. The one after the update uses the same list, so no code of a part that has
	 * just been replaced is needed for it.
	 *
	 * @return array{urls:array<string,string>,add:string,api:string}
	 */
	public static function plan(): array {
		$urls = [ 'front' => home_url( '/' ), 'login' => wp_login_url(), 'admin' => admin_url() ];
		$post = get_posts( [ 'post_type' => 'post', 'numberposts' => 1, 'has_password' => false, 'suppress_filters' => false ] )[0]
			?? get_posts( [ 'post_type' => 'page', 'numberposts' => 1, 'has_password' => false, 'exclude' => array_filter( [ (int) get_option( 'page_on_front' ) ] ), 'suppress_filters' => false ] )[0] ?? null; // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- One id.
		if ( $post ) {
			$urls['post'] = (string) get_permalink( $post );
		}
		$out = [ 'urls' => $urls, 'add' => '', 'api' => '' ];
		return Shop::on() ? Plugin::guard( 'shop pages', static function () use ( $out ): array {
			$product = Shop::product();
			if ( $product ) {
				$out['urls']['product'] = (string) $product->get_permalink();
				$out['add']             = add_query_arg( 'add-to-cart', $product->get_id(), $out['urls']['product'] );
				$out['api']             = rest_url( 'wc/store/v1/cart' );
			}
			foreach ( [ 'shop', 'cart', 'checkout' ] as $k ) {
				if ( wc_get_page_id( $k ) > 0 && 'publish' === get_post_status( wc_get_page_id( $k ) ) ) {
					$out['urls'][ $k ] = (string) wc_get_page_permalink( $k );
				}
			}
			return $out;
		}, $out ) : $out;
	}

	/** @return array<string,string> */
	public static function names(): array {
		return [
			'front'    => __( 'Front page', 'alastor' ),
			'login'    => __( 'Login page', 'alastor' ),
			'admin'    => __( 'Admin area, up to the login', 'alastor' ), // WordPress asks for the login before the admin area itself starts.
			'post'     => __( 'A post or page', 'alastor' ),
			'product'  => __( 'A product', 'alastor' ),
			'shop'     => __( 'Shop', 'alastor' ),
			'cart'     => __( 'Cart', 'alastor' ),
			'checkout' => __( 'Checkout', 'alastor' ),
			'payment'  => __( 'Payment methods', 'alastor' ),
		];
	}

	/**
	 * @return array{at:int,pages:array<string,array>,methods:string[]|null,items:int|null,session:string}
	 *         methods and items are null when they could not be read.
	 */
	public static function look( array $plan ): array {
		$out  = [ 'at' => time(), 'pages' => [], 'methods' => null, 'items' => null, 'session' => '' ];
		$shop = array_intersect_key( $plan['urls'], [ 'cart' => 1, 'checkout' => 1 ] );
		foreach ( array_diff_key( $plan['urls'], $shop ) as $id => $url ) {
			$out['pages'][ $id ] = self::open( $id, $url );
		}
		$jar = [];
		if ( '' !== $plan['add'] && $shop ) {
			$a = self::ask( $plan['add'], [] );
			// The name and the value of each cookie. The rest of the header is not needed.
			preg_match_all( '/(?:^|[,;]\s*)((?:wp_woocommerce_session_|woocommerce_)[\w-]*)=([^;,\s]*)/', $a['headers']['set-cookie'] ?? '', $m, PREG_SET_ORDER );
			foreach ( $m as $c ) {
				$jar[ $c[1] ] = $c[2];
				if ( str_starts_with( $c[1], 'wp_woocommerce_session_' ) ) {
					$out['session'] = (string) strtok( rawurldecode( $c[2] ), '|' );
				}
			}
		}
		$cookie = $jar ? [ 'Cookie' => implode( '; ', array_map( static fn( $k, $v ) => "$k=$v", array_keys( $jar ), $jar ) ) ] : [];
		$seen   = null;
		foreach ( $shop as $id => $url ) {
			$out['pages'][ $id ] = self::open( $id, $url, $cookie, $seen );
		}
		$out['shown'] = null === $seen ? null : array_values( array_unique( array_map( 'sanitize_key', $seen ) ) ); // In the page itself. The interface can know more than the page offers.
		if ( $jar && '' !== $plan['api'] ) {
			$a    = self::ask( $plan['api'], $cookie );
			$data = 200 === $a['status'] ? json_decode( $a['body'], true ) : null;
			if ( is_array( $data ) && is_array( $data['payment_methods'] ?? null ) ) {
				$seen         = array_map( 'strval', $data['payment_methods'] );
				$out['items'] = count( (array) ( $data['items'] ?? [] ) );
			}
		}
		$out['product'] = '' !== $plan['add'];
		$out['added']   = $jar && 0 !== $out['items'];
		if ( null !== $seen ) {
			sort( $seen );
			$out['methods'] = array_values( array_unique( array_map( 'sanitize_key', $seen ) ) );
		}
		return $out;
	}

	/** One page, with at most two redirects inside this site. */
	private static function open( string $id, string $url, array $headers = [], ?array &$methods = null ): array {
		$to = '';
		$a  = self::ask( $url, $headers );
		for ( $i = 0; 'admin' !== $id && $i < 2 && $a['status'] >= 300 && $a['status'] < 400 && '' !== ( $a['headers']['location'] ?? '' ); $i++ ) {
			$next = \WP_Http::make_absolute_url( $a['headers']['location'], $url );
			if ( ! Probe::own( $next ) ) {
				break;
			}
			$to  = (string) wp_parse_url( $next, PHP_URL_PATH );
			$url = $next;
			$a   = self::ask( remove_query_arg( 'alastor_check', $next ), $headers );
		}
		$body = $a['body'];
		$out  = [ 's' => $a['status'], 'f' => self::fatal( $body ), 'e' => $a['status'] > 0 && $a['status'] < 300 && strlen( trim( $body ) ) < 60, 'z' => (bool) preg_match( '~</html>\s*(?:<!--.*-->\s*)*$~is', substr( $body, -4000 ) ), 'to' => $to, 'x' => Db::text( Redact::text( $a['error'] ), 200 ), 'c' => self::stored( $a['headers'] ) ];
		if ( 'checkout' === $id ) {
			$out['form'] = (bool) preg_match( '~<form[^>]+(?:name=["\']checkout["\']|class=["\'][^"\']*\bwoocommerce-checkout\b)|data-block-name=["\']woocommerce/checkout["\']|class=["\'][^"\']*\bwp-block-woocommerce-checkout\b~i', $body );
			if ( preg_match_all( '~<input[^>]+name=["\']payment_method["\'][^>]*>~i', $body, $m ) ) {
				$methods = array_map( static fn( $t ) => preg_match( '~value=["\']([^"\']+)~', $t, $v ) ? $v[1] : '', $m[0] );
			} elseif ( str_contains( $body, 'id="payment"' ) ) {
				$methods = []; // The usual form, and it offers nothing.
			}
		}
		return $out;
	}

	private static function ask( string $url, array $headers ): array {
		Jobs::beat();
		return Probe::get( add_query_arg( 'alastor_check', wp_rand(), $url ), [ 'timeout' => self::TIMEOUT, 'max' => self::MAX, 'headers' => $headers + [ self::HEADER => '1' ] ] );
	}

	/** True when a page cache says that it answered. Then WordPress did not run, and the page says nothing about the update. */
	private static function stored( array $headers ): bool {
		foreach ( $headers as $name => $value ) {
			if ( ( 'age' === $name && (int) $value > 0 ) || ( str_contains( $name, 'cache' ) && 'cache-control' !== $name && preg_match( '/\bhit\b/i', $value ) ) ) {
				return true;
			}
		}
		return false;
	}

	/** Text of an error that PHP or WordPress wrote into a page, or ''. */
	public static function fatal( string $body ): string {
		if ( preg_match( '~(?:PHP )?(?:Fatal|Parse) error(?:</b>)?:\s*(.{1,400})~is', $body, $m ) ) {
			return Db::text( Redact::text( Redact::paths( trim( (string) preg_replace( '/\s+/', ' ', wp_strip_all_tags( $m[1] ) ) ) ) ), 300 );
		}
		foreach ( [ 'There has been a critical error on this website', rtrim( __( 'There has been a critical error on this website.' ), '.' ) ] as $text ) { // phpcs:ignore WordPress.WP.I18n.MissingArgDomain -- A text of WordPress itself.
			if ( '' !== $text && str_contains( $body, $text ) ) {
				return 'There has been a critical error on this website.';
			}
		}
		return '';
	}

	/**
	 * What worked before and does not now. A page that had an error before is no news, and a page that could
	 * not be opened before says nothing.
	 *
	 * @return array{state:string,checked:string[],already:string[],open:string[],problems:array<int,array{page:string,code:string,detail:string}>} state: same, broken or unknown
	 */
	public static function compare( array $before, array $after ): array {
		$blind = ! ( $before['added'] ?? true ) || ! ( $after['product'] ?? true ); // Without a product WooCommerce shows the cart in place of the checkout.
		$out = [ 'state' => 'unknown', 'checked' => [], 'already' => [], 'open' => [], 'problems' => [] ];
		foreach ( $before['pages'] as $id => $b ) {
			$a = $after['pages'][ $id ] ?? null;
			if ( ! $a || ! $b['s'] || in_array( $b['s'], self::CLOSED, true ) || ( ( ( 'checkout' === $id && $blind ) || ! empty( $b['c'] ) || ! empty( $a['c'] ) ) && $a['s'] && ! self::is_bad( $a ) ) ) { // An error after the update counts in any case.
				$out['open'][] = $id;
				continue;
			}
			if ( self::is_bad( $b ) ) {
				$out['already'][] = $id;
				continue;
			}
			$out['checked'][] = $id;
			$code             = match ( true ) {
				! $a['s']                                    => 'silent',
				'' !== $a['f']                               => 'fatal',
				$a['s'] >= 500                               => 'error',
				$a['s'] >= 400                               => 'gone',
				$a['e']                                      => 'empty',
				$b['z'] && ! $a['z'] && $a['s'] < 300        => 'cut',
				$a['to'] !== $b['to']                        => 'moved',
				! empty( $b['form'] ) && empty( $a['form'] ) => 'form',
				default                                      => '',
			};
			if ( '' !== $code ) {
				$out['problems'][] = [ 'page' => $id, 'code' => $code, 'detail' => match ( $code ) {
					'fatal'         => $a['f'],
					'error', 'gone' => (string) $a['s'],
					'moved'         => $a['to'],
					'silent'        => $a['x'],
					default         => '',
				} ];
			}
		}
		$broken = array_column( $out['problems'], 'page' );
		if ( isset( $before['pages']['checkout'] ) && ! in_array( 'checkout', $broken, true ) ) {
			if ( ! $blind && $before['methods'] && null === $after['methods'] ) {
				$out['checked'][]  = 'payment';
				$out['problems'][] = [ 'page' => 'payment', 'code' => 'unread', 'detail' => implode( ', ', $before['methods'] ) ];
			} elseif ( $blind || null === $before['methods'] || null === $after['methods'] ) {
				$out['open'][] = 'payment';
			} elseif ( $before['methods'] ) {
				$out['checked'][] = 'payment';
				$gone             = array_values( array_unique( [ ...array_diff( $before['methods'], $after['methods'] ), ...array_diff( $before['shown'] ?? [], $after['shown'] ?? [] ) ] ) );
				if ( $before['items'] && 0 === $after['items'] ) {
					$out['problems'][] = [ 'page' => 'cart', 'code' => 'cart', 'detail' => '' ];
				} elseif ( $gone ) {
					$out['problems'][] = [ 'page' => 'payment', 'code' => $after['methods'] && ( empty( $before['shown'] ) || ! empty( $after['shown'] ) ) ? 'methods' : 'no_methods', 'detail' => implode( ', ', $gone ) ];
				}
			} else {
				$out['already'][] = 'payment';
			}
		}
		$out['state'] = $out['problems'] ? 'broken' : ( $out['checked'] && ! $out['open'] ? 'same' : 'unknown' ); // One page that could not be checked is enough: it may be the broken one.
		return $out;
	}

	private static function is_bad( array $p ): bool {
		return $p['s'] >= 400 || '' !== $p['f'] || $p['e'];
	}

	/** Names of the pages that could not be checked, when others could. Otherwise ''. */
	public static function unseen( ?array $compared ): string {
		return $compared && $compared['checked'] ? implode( ', ', array_map( static fn( $id ) => self::names()[ $id ] ?? $id, $compared['open'] ) ) : '';
	}

	/** True when the owner may not be able to press a button any more. */
	public static function locks_out( array $compared ): bool {
		return (bool) array_filter( $compared['problems'], static fn( $p ) => in_array( $p['page'], [ 'login', 'admin' ], true ) && in_array( $p['code'], [ 'fatal', 'error', 'empty', 'silent' ], true ) );
	}

	/** One sentence for each problem. */
	public static function text( array $p ): string {
		$name = self::names()[ $p['page'] ] ?? $p['page'];
		return match ( $p['code'] ) {
			/* translators: 1: name of a page, 2: error text. */
			'fatal'      => sprintf( __( '%1$s: stops with an error. %2$s', 'alastor' ), $name, $p['detail'] ),
			/* translators: 1: name of a page, 2: number of the HTTP status, for example 500. */
			'error', 'gone' => sprintf( __( '%1$s: no longer opens (answer %2$s).', 'alastor' ), $name, $p['detail'] ),
			/* translators: %s: name of a page. */
			'silent'     => sprintf( __( '%s: answered before the update and did not answer after it.', 'alastor' ), $name ),
			/* translators: %s: name of a page. */
			'empty'      => sprintf( __( '%s: is empty now.', 'alastor' ), $name ),
			/* translators: %s: name of a page. */
			'cut'        => sprintf( __( '%s: ends in the middle now.', 'alastor' ), $name ),
			/* translators: 1: name of a page, 2: address. */
			'moved'      => '' === $p['detail'] ? sprintf( /* translators: %s: name of a page. */ __( '%s: no longer leads to the same address as before.', 'alastor' ), $name ) : sprintf( __( '%1$s: now leads to %2$s.', 'alastor' ), $name, $p['detail'] ),
			'form'       => __( 'Checkout: the form is missing now.', 'alastor' ),
			'cart'       => __( 'Cart: a product no longer stays in the cart.', 'alastor' ),
			/* translators: %s: names of payment methods. */
			'no_methods' => sprintf( __( 'Checkout: offers no payment method any more. Before: %s.', 'alastor' ), $p['detail'] ),
			/* translators: %s: names of payment methods. */
			'unread'     => sprintf( __( 'Checkout: its payment methods can no longer be read, so customers may not be able to pay. Before: %s.', 'alastor' ), $p['detail'] ),
			/* translators: %s: names of payment methods. */
			'methods'    => sprintf( __( 'Checkout: these payment methods are missing now: %s.', 'alastor' ), $p['detail'] ),
			default      => $name,
		};
	}

	/**
	 * Inside a page that such a check has opened: data goes out to nobody. Some payment plugins start a
	 * session at their service as soon as the checkout is shown. Reading (GET) stays possible, because a refused
	 * answer could be remembered and hide a payment method from real customers.
	 */
	public static function hold_back(): void {
		if ( empty( $_SERVER['HTTP_X_ALASTOR_LOOK'] ) || ! Probe::is_own_request() ) {
			return;
		}
		add_filter( 'pre_http_request', static function ( $reply, $args, $url ) {
			$method = strtoupper( (string) ( $args['method'] ?? 'GET' ) );
			return false !== $reply || in_array( $method, [ 'GET', 'HEAD' ], true ) || Probe::own( (string) $url ) ? $reply : new \WP_Error( 'alastor_check_only', 'Nothing is sent during a check of the pages.' );
		}, PHP_INT_MAX, 3 );
	}
}
