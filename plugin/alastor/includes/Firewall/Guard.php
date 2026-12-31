<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Firewall;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\ErrorLog;
use Alastor\Core\Host;
use Alastor\Core\Ip;
use Alastor\Core\Jetpack;
use Alastor\Core\Plugin;
use Alastor\Core\Recovery;

defined( 'ABSPATH' ) || exit;

/**
 * Checks the current request and answers it when it has to be refused. An error
 * in here never stops the site: the request then goes on unchecked.
 */
final class Guard {

	private static bool $done        = false;
	private static ?Request $request = null;
	private static ?string $trust    = null;
	private static int $user         = 0;

	/** @var string[] Patches that are in the log already, from the early check. */
	private static array $noted = [];

	/** From the must-use loader. Requests with a sign-in wait until WordPress can check it. */
	public static function early(): void {
		if ( self::waits() ) {
			self::first();
			return;
		}
		self::run();
	}

	private static function waits(): bool {
		if ( ! empty( $_SERVER['HTTP_AUTHORIZATION'] ) || ! empty( $_SERVER['PHP_AUTH_USER'] ) || ! empty( $_SERVER['HTTP_X_ALASTOR_CHECK'] ) || isset( $_GET['alastor_recovery'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
			return true;
		}
		if ( in_array( 'jetpack', [ $_GET['for'] ?? '', $_GET['_for'] ?? '' ], true ) && isset( $_GET['signature'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- run() checks it, once Jetpack is loaded.
			return true;
		}
		foreach ( array_keys( $_COOKIE ) as $name ) {
			if ( str_starts_with( (string) $name, 'wordpress_' ) || in_array( $name, [ 'alastor_recovery', 'alastor_helper' ], true ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Some holes are open before WordPress can check a sign-in, so waiting would leave them open to anyone who sends
	 * any cookie. The few patches for them are compared now. Everything else is checked later, in run().
	 */
	private static function first(): void {
		if ( 'cli' === PHP_SAPI || wp_installing() || 'off' === Config::mode() ) {
			return;
		}
		try {
			$early = Patches::early();
			if ( ! $early ) {
				return;
			}
			$r       = Request::current();
			$matches = array_values( array_filter( Patches::match( $r, '', $early ), static fn( $h ) => ! Exceptions::covers( $r, $h ) ) );
			if ( ! $matches || 'allow' === Lists::find( $r->ip ) || Recovery::bypass() || self::admin_session() ) {
				return;
			}
			self::$noted = array_column( $matches, 'id' );
			self::act( $r, Engine::decide( $matches, Config::mode() ), false );
		} catch ( \Throwable $e ) {
			ErrorLog::add( 'firewall', $e );
		}
	}

	/** True when a cookie holds the secret of an open session of an administrator. Works before WordPress loads its own check. */
	private static function admin_session(): bool {
		foreach ( $_COOKIE as $name => $value ) {
			$ours = str_starts_with( (string) $name, 'wordpress_logged_in_' ) || ( defined( 'LOGGED_IN_COOKIE' ) && LOGGED_IN_COOKIE === $name );
			$part = $ours && is_string( $value ) ? explode( '|', $value ) : [];
			$data = 4 === count( $part ) ? \WP_User::get_data_by( 'login', $part[0] ) : false;
			if ( $data && \WP_Session_Tokens::get_instance( (int) $data->ID )->verify( $part[2] ) ) {
				$user = new \WP_User( (int) $data->ID );
				if ( $user->has_cap( Plugin::CAP ) || $user->has_cap( 'manage_options' ) ) {
					return true;
				}
			}
		}
		return false;
	}

	public static function run(): void {
		if ( self::$done || 'cli' === PHP_SAPI || wp_installing() ) {
			return;
		}
		self::$done = true;
		try {
			self::check();
		} catch ( \Throwable $e ) {
			ErrorLog::add( 'firewall', $e );
		}
	}

	private static function check(): void {
		$mode = Config::mode();
		if ( 'off' === $mode ) {
			return;
		}
		$r             = Request::current();
		self::$request = $r;
		$list          = Lists::find( $r->ip );
		$signed        = Jetpack::signed();
		if ( 'blog' === ( $signed['type'] ?? '' ) ) {
			self::$trust = 'admin'; // WordPress.com itself. A person who works through it has the trust of the own account.
		}
		if ( 'allow' === $list || Recovery::bypass() ) {
			self::$trust = 'admin';
			return;
		}
		if ( 'block' === $list && ! $signed && 'admin' !== self::trust() && ! self::is_ours() ) {
			self::refuse( $r, self::own( 'LIST', __( 'Address on your block list', 'alastor' ), 'address', $r->ip ) );
		}
		$ban = Bans::find( $r->ip );
		if ( $ban && ! $signed && 'admin' !== self::trust() && ! Recovery::protects_ip( $r->ip ) && ! self::is_ours() ) {
			self::refuse( $r, self::own( 'BAN', __( 'Banned address', 'alastor' ), 'address', $ban['reason'] ), 403, $ban['until'] - time() );
		}
		if ( $r->is_xmlrpc() && ! $signed ) {
			Controls::xmlrpc( $r );
		}

		$crawler = Bots::claimed( $r->agent() );
		$bot     = '';
		$r->free = self::free_text();
		$matches = Engine::inspect( $r );
		if ( $matches && '' !== self::trust() ) {
			$matches = Engine::inspect( $r, self::trust() );
		}
		if ( self::$noted ) {
			$matches = array_values( array_filter( $matches, static fn( $m ) => ! in_array( $m['id'], self::$noted, true ) ) );
		}
		if ( $crawler && 'off' !== Config::get( 'crawlers' ) ) {
			$bot = Bots::known( $r->ip, $crawler['name'] );
			if ( '' === $bot ) {
				add_action( 'shutdown', static function () use ( $r, $crawler ): void {
					if ( function_exists( 'fastcgi_finish_request' ) ) {
						fastcgi_finish_request();
					}
					Bots::verify( $r->ip, $crawler );
				}, 999 );
			} elseif ( 'fake' === $bot && 'admin' !== self::trust() ) {
				/* translators: %s: name of a search engine crawler. */
				$matches[] = [ 'mode' => 'block' === $mode ? (string) Config::get( 'crawlers' ) : 'monitor' ] + self::own( 'CRAWLER', sprintf( __( 'Pretends to be %s', 'alastor' ), $crawler['name'] ), 'bot', $r->agent() );
			}
		}
		// A search engine that could not be checked is never banned.
		$ban_ok = ! $signed && ( ! $crawler || 'fake' === $bot );

		$verdict = Engine::decide( $matches, $mode );
		if ( in_array( $verdict['action'], [ 'allowed', 'noted' ], true ) ) {
			$limit = (int) Config::get( 'rate_per_minute' );
			if ( $limit > 0 && ! $signed && 'verified' !== $bot && ! self::own_request( $r ) && ! self::is_ours() && ! self::user_id() && Ip::is_public( $r->ip ) && ! Proxy::unclear() ) {
				$n = Bans::hit( 'rate', $r->ip, MINUTE_IN_SECONDS );
				if ( $n > $limit ) {
					/* translators: %d: number of requests. */
					$hit = self::own( 'RATE', __( 'Too many requests', 'alastor' ), 'rate', sprintf( __( 'more than %d in a minute', 'alastor' ), $limit ) );
					self::act( $r, Engine::decide( [ $hit ], $mode ), $ban_ok && $n > 3 * $limit, 429 );
				}
			}
		}
		self::act( $r, $verdict, $ban_ok );
	}

	/** Stores what was found and refuses the request when the verdict says so. */
	private static function act( Request $r, array $verdict, bool $ban_ok, int $status = 403 ): void {
		if ( 'allowed' === $verdict['action'] ) {
			return;
		}
		if ( 'blocked' === $verdict['action'] && ( Recovery::protects_ip( $r->ip ) || self::is_ours() ) ) {
			$verdict['action'] = 'monitored'; // An administrator works from this address, or ALASTOR tests itself.
		}
		if ( 'blocked' === $verdict['action'] && self::is_shop_api( $r ) ) {
			// WooCommerce checks its own keys later. Visitors without a valid key are refused then.
			add_filter( 'rest_pre_dispatch', static function ( $result ) use ( $r, $verdict ) {
				if ( ! is_user_logged_in() ) {
					self::finish( $r, $verdict, true, 403 );
				}
				return $result;
			}, -9999 );
			return;
		}
		self::finish( $r, $verdict, $ban_ok, $status );
	}

	private static function finish( Request $r, array $verdict, bool $ban_ok, int $status ): void {
		$ref = Log::add( $r, $verdict, self::user_id() );
		if ( 'blocked' !== $verdict['action'] ) {
			return;
		}
		// One rule or the patches can block while the firewall only records. Bans always need the blocking mode.
		if ( $ban_ok && 'block' === Config::mode() && Config::get( 'bans' ) && Ip::is_public( $r->ip ) && Bans::hit( 'strike', $r->ip, 10 * MINUTE_IN_SECONDS ) >= (int) Config::get( 'ban_after' ) ) {
			Bans::add( $r->ip, $verdict['matches'][0]['title'], (int) Config::get( 'ban_minutes' ) * MINUTE_IN_SECONDS, $verdict['matches'][0]['id'] );
		}
		self::page( $r, $ref, $status, 429 === $status ? 60 : 0 );
	}

	/** Refuses at once, for lists, bans and controls. */
	public static function refuse( Request $r, array $hit, int $status = 403, int $retry = 0 ): never {
		$ref = Log::add( $r, [ 'action' => 'blocked', 'score' => $hit['score'], 'matches' => [ [ 'mode' => 'block' ] + $hit ] ], self::user_id() );
		self::page( $r, $ref, $status, $retry );
	}

	/** At template_redirect: decoy addresses and searches for files that do not exist. */
	public static function not_found(): void {
		$r = self::$request;
		if ( ! $r || ! is_404() || 'admin' === self::$trust || self::user_id() || 'off' === Config::mode() ) {
			return;
		}
		if ( self::is_ours() && 'alastor-selftest' !== $r->agent() ) {
			return; // The check for open files asks for the same addresses.
		}
		$path  = rtrim( strtolower( $r->path ), '/' );
		$decoy = Config::get( 'decoys' ) && in_array( $path, array_map( 'strtolower', (array) ( \Alastor\Core\Rules::data( 'firewall/lists' )['decoys'] ?? [] ) ), true )
			|| ( Config::get( 'decoy_robots' ) && rtrim( Config::robots_decoy(), '/' ) === $path );
		if ( $decoy ) {
			$verdict = Engine::decide( [ self::own( 'DECOY', __( 'Decoy address', 'alastor' ), 'decoy', '' ) ], Config::mode() );
			if ( 'blocked' === $verdict['action'] && ! Recovery::protects_ip( $r->ip ) && ! self::is_ours() && ! Bots::claimed( $r->agent() ) && ! self::sent_by_other_site( $r ) && Config::get( 'bans' ) ) {
				Bans::add( $r->ip, __( 'Opened a decoy address', 'alastor' ), (int) Config::get( 'ban_minutes' ) * MINUTE_IN_SECONDS, 'AL-FW-DECOY' );
			}
			self::act( $r, $verdict, false );
			return;
		}
		$limit = (int) Config::get( 'probe_limit' );
		// Missing pictures and styles are usually a mistake of the site, not an attack.
		if ( $limit < 1 || preg_match( '~\.(?:css|js|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|eot|mp4|webm|pdf|xml|txt|webmanifest)$~', $path ) || Bots::claimed( $r->agent() ) || ! Ip::is_public( $r->ip ) || Proxy::unclear() ) {
			return;
		}
		if ( 1 !== Bans::hit( 'probe-path', $r->ip . '|' . $path, 10 * MINUTE_IN_SECONDS ) ) {
			return;
		}
		$n = Bans::hit( 'probe', $r->ip, 10 * MINUTE_IN_SECONDS );
		if ( $n >= $limit ) {
			/* translators: %d: number of addresses. */
			$hit     = self::own( 'PROBE', __( 'Search for weak spots', 'alastor' ), 'probe', sprintf( __( '%d different missing addresses within 10 minutes', 'alastor' ), $n ) );
			$verdict = Engine::decide( [ $hit ], Config::mode() );
			if ( 'blocked' === $verdict['action'] && Config::get( 'bans' ) ) {
				Bans::add( $r->ip, $hit['title'], (int) Config::get( 'ban_minutes' ) * MINUTE_IN_SECONDS, $hit['id'] );
			}
			self::act( $r, $verdict, false );
		}
	}

	/**
	 * True when a browser says that a page asked for this address, for example as a picture, or that another site
	 * led here. The visitor then did not choose it, and another site could get people banned.
	 */
	public static function sent_by_other_site( Request $r ): bool {
		$dest = strtolower( $r->header( 'sec-fetch-dest' ) );
		return ( '' !== $dest && 'document' !== $dest ) || 'cross-site' === strtolower( $r->header( 'sec-fetch-site' ) );
	}

	/** A match that comes from code instead of the rule files. */
	public static function own( string $id, string $title, string $category, string $value ): array {
		return Engine::hit( [ 'id' => 'AL-FW-' . $id, 'title' => $title, 'category' => $category, 'severity' => 'medium', 'score' => Engine::LIMIT ], 'request', '', \Alastor\Core\Redact::text( substr( $value, 0, 200 ) ) );
	}

	/** Who sends the request. Asks WordPress only when it matters. */
	public static function trust(): string {
		if ( null === self::$trust ) {
			$id          = self::user_id();
			self::$trust = match ( true ) {
				! $id                                                                => '',
				user_can( $id, Plugin::CAP ) || user_can( $id, 'manage_options' )   => 'admin',
				user_can( $id, 'edit_posts' )                                        => 'editor',
				default                                                              => '',
			};
		}
		return self::$trust;
	}

	/** Reads the login cookie or application password without changing the current user. */
	private static function user_id(): int {
		static $asked = false;
		if ( ! $asked && function_exists( 'wp_validate_auth_cookie' ) && defined( 'LOGGED_IN_COOKIE' ) ) {
			$asked = true;
			self::$user = (int) ( Jetpack::signed()['user_id'] ?? 0 );
			if ( ! self::$user && ! empty( $_COOKIE[ LOGGED_IN_COOKIE ] ) ) {
				self::$user = (int) wp_validate_auth_cookie( '', 'logged_in' );
			}
			if ( ! self::$user && ! empty( $_SERVER['PHP_AUTH_USER'] ) && ! empty( $_SERVER['PHP_AUTH_PW'] ) && self::$request && '' !== self::$request->rest_route() ) {
				add_filter( 'application_password_is_api_request', '__return_true' );
				$user = wp_authenticate_application_password( null, wp_unslash( $_SERVER['PHP_AUTH_USER'] ), wp_unslash( $_SERVER['PHP_AUTH_PW'] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
				remove_filter( 'application_password_is_api_request', '__return_true' );
				self::$user = $user instanceof \WP_User ? $user->ID : 0;
			}
		}
		return self::$user;
	}

	/** A request with a WooCommerce key that exists. Its secret is checked by WooCommerce. */
	private static function is_shop_api( Request $r ): bool {
		global $wpdb;
		$key = (string) ( $_SERVER['PHP_AUTH_USER'] ?? ( is_string( $r->query['consumer_key'] ?? null ) ? $r->query['consumer_key'] : '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		if ( ! str_starts_with( $key, 'ck_' ) || ! class_exists( 'WooCommerce' ) || ! preg_match( '~^/wc/v\d+/~', $r->rest_route() ) ) {
			return false;
		}
		return (bool) $wpdb->get_var( $wpdb->prepare( "SELECT key_id FROM {$wpdb->prefix}woocommerce_api_keys WHERE consumer_key = %s", hash_hmac( 'sha256', $key, 'wc-api' ) ) ); // phpcs:ignore
	}

	/** A signed request of another ALASTOR module on this server. */
	private static function is_ours(): bool {
		return ! empty( $_SERVER['HTTP_X_ALASTOR_CHECK'] ) && class_exists( \Alastor\Hardening\Probe::class ) && \Alastor\Hardening\Probe::is_own_request();
	}

	/**
	 * Fields that hold the answer of an invited helper. Advice can contain code samples, which are no attack. The
	 * page checks the session and the form first. Lists, bans and all other fields stay as they are.
	 *
	 * @return string[]
	 */
	private static function free_text(): array {
		$page = \Alastor\IncidentDesk\HelperPage::class;
		return isset( $_GET['alastor_helper'] ) && Plugin::module( 'desk' ) && class_exists( $page ) && $page::answers() ? [ 'text' ] : []; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
	}

	private static function own_request( Request $r ): bool {
		return 'wp-cron.php' === $r->script || str_starts_with( $r->rest_route(), '/alastor/' );
	}

	/** The answer to a refused request. */
	private static function page( Request $r, string $ref, int $status, int $retry = 0 ): never {
		Host::no_cache();
		if ( class_exists( \Alastor\Live\Recorder::class ) ) {
			\Alastor\Live\Recorder::start( true );
		}
		$title = 429 === $status ? __( 'Too many requests', 'alastor' ) : __( 'This request was blocked', 'alastor' );
		$text  = 429 === $status
			? __( 'Wait a minute and try again.', 'alastor' )
			: __( 'The security rules of this site refused it. If you did nothing unusual, tell the owner of the site this reference number.', 'alastor' );
		if ( ! headers_sent() ) {
			status_header( $status );
			nocache_headers();
			header( 'X-Robots-Tag: noindex' );
			if ( $retry > 0 ) {
				header( 'Retry-After: ' . $retry );
			}
		}
		$json = '' !== $r->rest_route() || 'admin-ajax.php' === $r->script || isset( $r->query['wc-ajax'] ) || str_contains( $r->header( 'accept' ), 'application/json' );
		if ( $r->is_xmlrpc() ) {
			headers_sent() || header( 'Content-Type: text/xml; charset=utf-8' );
			echo '<?xml version="1.0"?><methodResponse><fault><value><struct><member><name>faultCode</name><value><int>' . (int) $status . '</int></value></member><member><name>faultString</name><value><string>' . esc_html( "$title ($ref)" ) . '</string></value></member></struct></value></fault></methodResponse>';
			exit;
		}
		if ( $json ) {
			headers_sent() || header( 'Content-Type: application/json; charset=utf-8' );
			echo wp_json_encode( [ 'code' => 429 === $status ? 'alastor_rate' : 'alastor_blocked', 'message' => "$title. $text", 'data' => [ 'status' => $status, 'reference' => $ref ] ] );
			exit;
		}
		if ( ! headers_sent() ) {
			header( 'Content-Type: text/html; charset=utf-8' );
			header( 'Referrer-Policy: no-referrer' );
			header( "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'" );
		}
		echo self::html( $title, $text, $ref ); // phpcs:ignore -- escaped there.
		exit;
	}

	/** The block page. The early start keeps a copy with {ref} in place of the number. */
	public static function html( string $title, string $text, string $ref ): string {
		return '<!doctype html><html lang="' . esc_attr( str_replace( '_', '-', get_locale() ) ) . '"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>' . esc_html( $title ) . '</title><style>'
			. ':root{color-scheme:light dark}body{margin:0;min-height:100vh;display:grid;place-items:center;background:light-dark(#f3f2f0,#0b0b0c);color:light-dark(#17171a,#ece9e4);font:16px/1.55 system-ui,sans-serif}main{width:min(440px,100% - 40px);padding:32px 0}h1{font-size:24px;line-height:1.25;margin:0 0 12px;font-weight:600}p{color:light-dark(#63605b,#a19d96);margin:0 0 20px}b{color:light-dark(#17171a,#ece9e4);font:600 16px ui-monospace,Consolas,monospace}a{color:inherit}:focus-visible{outline:2px solid;outline-offset:3px}'
			. '</style><main><h1>' . esc_html( $title ) . '</h1><p>' . esc_html( $text ) . '</p><p>' . esc_html__( 'Reference', 'alastor' ) . ' <b>' . esc_html( $ref ) . '</b></p><p><a rel="nofollow" href="' . esc_url( Recovery::url() ) . '">' . esc_html__( 'I manage this site and am locked out', 'alastor' ) . '</a></p></main></html>';
	}
}
