<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SafeUpdate;

use Alastor\Core\Plugin;

defined( 'ABSPATH' ) || exit;

/** What this site says about its WooCommerce shop: which plugins it is made of, and which product a check can use. */
final class Shop {

	public const MAIN = 'woocommerce/woocommerce.php';

	private static ?array $brings = null;

	public static function on(): bool {
		return class_exists( 'WooCommerce', false ) && function_exists( 'WC' ) && did_action( 'woocommerce_init' );
	}

	public static function version(): string {
		return self::on() ? (string) WC()->version : '';
	}

	/** Header of the installed file: up to which WooCommerce its author has tested it. */
	public static function tested( string $file ): string {
		return self::headers( $file )['tested'];
	}

	/** True for a plugin that says in its own header that it belongs to WooCommerce. */
	public static function extends_it( string $file ): bool {
		$h = self::headers( $file );
		return '' !== $h['tested'] || '' !== $h['needs'] || in_array( 'woocommerce', array_map( 'trim', explode( ',', strtolower( $h['parents'] ) ) ), true );
	}

	/** @return array{tested:string,needs:string,parents:string} */
	private static function headers( string $file ): array {
		$path = WP_PLUGIN_DIR . '/' . $file;
		return 0 === validate_file( $file ) && is_file( $path )
			? array_map( 'trim', array_intersect_key( get_file_data( $path, [ 'tested' => 'WC tested up to', 'needs' => 'WC requires at least', 'parents' => 'Requires Plugins' ] ), [ 'tested' => 1, 'needs' => 1, 'parents' => 1 ] ) )
			: [ 'tested' => '', 'needs' => '', 'parents' => '' ];
	}

	/**
	 * Names of the payment and shipping methods that are switched on, by the folder of the plugin they come from.
	 *
	 * @return array<string,array{payment?:string[],shipping?:string[]}>
	 */
	public static function brings(): array {
		return self::$brings ??= self::on() ? Plugin::guard( 'shop methods', static function (): array {
			$out  = [];
			$root = trailingslashit( wp_normalize_path( (string) realpath( WP_PLUGIN_DIR ) ) );
			$note = static function ( string $kind, object $method, string $name ) use ( &$out, $root ): void {
				$file = wp_normalize_path( (string) ( new \ReflectionClass( $method ) )->getFileName() );
				if ( str_starts_with( strtolower( $file ), strtolower( $root ) ) ) {
					$out[ explode( '/', substr( $file, strlen( $root ) ) )[0] ][ $kind ][] = wp_strip_all_tags( $name );
				}
			};
			foreach ( WC()->payment_gateways()->payment_gateways() as $g ) {
				'yes' === $g->enabled && $note( 'payment', $g, (string) ( $g->get_method_title() ?: $g->id ) );
			}
			foreach ( WC()->shipping()->get_shipping_methods() as $m ) {
				$note( 'shipping', $m, (string) ( $m->get_method_title() ?: $m->id ) );
			}
			return $out;
		}, [] ) : [];
	}

	/** A product that a visitor could put into the cart now: simple, in stock and with a price, so that a payment is needed. */
	public static function product(): ?\WC_Product {
		foreach ( wc_get_products( [ 'type' => 'simple', 'status' => 'publish', 'stock_status' => 'instock', 'limit' => 30, 'orderby' => 'date', 'order' => 'DESC' ] ) as $p ) {
			if ( $p->is_purchasable() && $p->is_in_stock() && (float) $p->get_price() > 0 && '' === (string) get_post( $p->get_id() )?->post_password ) {
				return $p;
			}
		}
		return null;
	}

	/** Takes a visitor cart of a check away again, and a draft that WooCommerce may have made for it. Never an order. */
	public static function tidy( string $session ): void {
		if ( ! self::on() || ! preg_match( '/^(?!\d+$)[a-z0-9_]{8,64}$/D', $session ) || ! class_exists( 'WC_Session_Handler' ) ) {
			return;
		}
		$handler = new \WC_Session_Handler();
		$data    = (array) $handler->get_session( $session, [] );
		$draft   = absint( maybe_unserialize( $data['store_api_draft_order'] ?? 0 ) );
		$order   = $draft ? wc_get_order( $draft ) : null;
		if ( $order && 'checkout-draft' === $order->get_status() ) {
			$order->delete( true );
		}
		$handler->delete_session( $session );
	}

	/** @internal For tests. */
	public static function forget(): void {
		self::$brings = null;
	}
}
