<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SafeUpdate;

use Alastor\Core\Plugin;

defined( 'ABSPATH' ) || exit;

/** One line on the pages of WordPress where updates are installed, and a message there when an update broke something. */
final class Screens {

	private static ?array $waiting = null;

	public static function hooks(): void {
		add_action( 'load-plugins.php', [ self::class, 'plugins' ] );
		add_action( 'load-update-core.php', [ self::class, 'updates' ] );
		add_action( 'admin_notices', [ self::class, 'notice' ] );
		add_action( 'network_admin_notices', [ self::class, 'notice' ] );
	}

	private static function waiting(): array {
		return self::$waiting ??= Plugin::guard( 'signs of updates', [ Signs::class, 'waiting' ], [] );
	}

	private static function link( string $place = '' ): string {
		return is_multisite() ? network_admin_url( 'admin.php?page=alastor' ) . "#/vulnerabilities/updates$place" : admin_url( 'admin.php?page=alastor' ) . "#/vulnerabilities/updates$place";
	}

	/** Inside the message that WordPress prints below a plugin with an update. */
	public static function plugins(): void {
		if ( ! current_user_can( 'update_plugins' ) ) {
			return;
		}
		foreach ( self::waiting() as $u ) {
			if ( 'plugin' === $u['kind'] ) {
				add_action( 'in_plugin_update_message-' . $u['file'], static function () use ( $u ): void {
					echo '<br><span class="alastor-update-line">' . wp_kses( self::line( $u ), [ 'a' => [ 'href' => true ], 'strong' => [] ] ) . '</span>';
				} );
			}
		}
	}

	private static function line( array $u ): string {
		$line = esc_html( Signs::line( $u ) );
		if ( current_user_can( Plugin::CAP ) ) {
			$line .= ' <a href="' . esc_url( self::link() ) . '">' . esc_html( $u['stopped'] || $u['own'] ? __( 'Read more in ALASTOR', 'alastor' ) : __( 'Update with a copy', 'alastor' ) ) . '</a>';
		}
		return 'ALASTOR: ' . $line;
	}

	/** The Updates page has no place inside its rows, so the lines stand together below the lists. */
	public static function updates(): void {
		add_action( 'core_upgrade_preamble', static function (): void {
			$may = array_filter( self::waiting(), static fn( $u ) => Updater::may( $u['kind'] ) );
			if ( ! $may ) {
				return;
			}
			echo '<h2>' . esc_html__( 'What ALASTOR knows about these updates', 'alastor' ) . '</h2><ul>';
			foreach ( $may as $u ) {
				echo '<li><strong>' . esc_html( $u['name'] . ' ' . $u['update'] ) . '</strong>: ' . esc_html( Signs::line( $u ) ) . '</li>';
			}
			echo '</ul>';
			if ( current_user_can( Plugin::CAP ) ) {
				echo '<p><a href="' . esc_url( self::link() ) . '">' . esc_html__( 'Read the reasons, or update with a copy', 'alastor' ) . '</a></p>';
			}
		}, 20 );
	}

	/** Stays until the pages work again or the owner went back. */
	public static function notice(): void {
		if ( ! current_user_can( Plugin::CAP ) || ( is_multisite() && ! is_network_admin() && ! is_main_site() ) ) {
			return;
		}
		$page = get_current_screen();
		if ( $page && str_contains( (string) $page->id, 'alastor' ) ) {
			return; // The screens of ALASTOR say it themselves.
		}
		foreach ( Plugin::guard( 'update notice', [ Records::class, 'open' ], [] ) as $e ) {
			/* translators: 1: name of a plugin, theme or WordPress, 2: version. */
			$title = sprintf( __( 'ALASTOR: after the update of %1$s to %2$s', 'alastor' ), $e['name'], $e['to'] );
			$texts = array_map( [ Pages::class, 'text' ], $e['compared']['problems'] ?? [] ) ?: [ Records::text( $e ) ];
			echo '<div class="notice notice-error"><p><strong>' . esc_html( $title ) . '</strong><br>' . esc_html( implode( ' ', array_slice( $texts, 0, 4 ) ) ) . '</p><p><a class="button button-primary" href="' . esc_url( self::link( '/' . $e['key'] ) ) . '">' . esc_html( '' === Records::no_way_back( $e ) ? __( 'Look at it and go back', 'alastor' ) : __( 'Look at it', 'alastor' ) ) . '</a></p></div>';
		}
	}
}
