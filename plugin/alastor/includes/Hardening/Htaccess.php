<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Hardening;

defined( 'ABSPATH' ) || exit;

/**
 * The ALASTOR block in an .htaccess file. Text outside of the block stays.
 */
final class Htaccess {

	private const BEGIN = '# BEGIN ALASTOR';
	private const END   = '# END ALASTOR';
	private const DENY  = "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>";

	public static function supported(): bool {
		$s = (string) ( $_SERVER['SERVER_SOFTWARE'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		// On the command line only the last test of the site knows the server.
		$s = strtolower( $s ?: (string) ( get_option( Checks::PROBES, [] )['data']['headers']['server'] ?? '' ) );
		return str_contains( $s, 'apache' ) || str_contains( $s, 'litespeed' );
	}

	public static function root(): string {
		return \Alastor\Core\Paths::root() . '.htaccess';
	}

	public static function uploads(): string {
		return str_replace( '\\', '/', (string) wp_upload_dir( null, false )['basedir'] ) . '/.htaccess';
	}

	/** Rules by check. "where": root or uploads. */
	public static function rules(): array {
		return [
			'listing'     => [ 'where' => 'root', 'text' => "<IfModule mod_autoindex.c>\nOptions -Indexes\n</IfModule>" ],
			'files'       => [ 'where' => 'root', 'text' => '<FilesMatch "(?i)(^\.(env|git|svn|hg|user\.ini|vscode|DS_Store).*|\.(log|sql|sql\.gz|bak|old|orig|save|swp|swo)|~|^(readme\.html|license\.txt|wp-config-sample\.php|phpinfo\.php|error_log|composer\.(json|lock)|installer-log\.txt)|^wp-config\.php\..+)$">' . "\n" . self::DENY . "\n</FilesMatch>\n<IfModule mod_alias.c>\nRedirectMatch 403 \"/\\.(git|svn|hg)(/|$)\"\n</IfModule>" ],
			'uploads_php' => [ 'where' => 'uploads', 'text' => '<FilesMatch "(?i)\.(php[0-9]*|phtml|phar|phps|pht|cgi|pl|py|sh)(\..*)?$">' . "\n" . self::DENY . "\n</FilesMatch>" ],
		];
	}

	/** The same rules for nginx, to copy by hand. */
	public static function nginx( string $rule ): string {
		$uploads = (string) wp_parse_url( (string) wp_upload_dir( null, false )['baseurl'], PHP_URL_PATH );
		return [
			'listing'     => 'autoindex off;',
			'files'       => "location ~* (/\\.(env|git|svn|hg|user\\.ini)|\\.(log|sql|bak|old|orig|save|swp)$|~$|/readme\\.html$|/error_log$) {\n    deny all;\n}",
			'uploads_php' => "location ~* ^$uploads/.*\\.(php[0-9]*|phtml|phar|pht)(/|$) {\n    deny all;\n}",
		][ $rule ] ?? '';
	}

	/** @param string[] $rules Ids that belong into this file. Empty removes the block. */
	public static function with( string $text, array $rules ): string {
		$text = (string) preg_replace( '~^' . preg_quote( self::BEGIN, '~' ) . '\R.*?^' . preg_quote( self::END, '~' ) . '[ \t]*(\R|$)~ms', '', $text );
		$all  = self::rules();
		$body = [];
		foreach ( $rules as $id ) {
			if ( isset( $all[ $id ] ) ) {
				$body[] = $all[ $id ]['text'];
			}
		}
		if ( ! $body ) {
			return $text;
		}
		$block = self::BEGIN . "\n" . implode( "\n", $body ) . "\n" . self::END . "\n";
		return ( str_contains( $text, "\r\n" ) ? str_replace( "\n", "\r\n", $block ) : $block ) . $text;
	}
}
