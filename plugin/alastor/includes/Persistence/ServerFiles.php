<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Persistence;

use Alastor\Core\Budget;
use Alastor\Core\Paths;

defined( 'ABSPATH' ) || exit;

/**
 * .htaccess, .user.ini and php.ini, and the auto_prepend setting that PHP really uses.
 */
final class ServerFiles extends Surface {

	public function id(): string {
		return 'server_files';
	}

	public function label(): string {
		return __( 'Server settings in the site folder', 'alastor' );
	}

	public function group(): string {
		return 'files';
	}

	public function effect(): string {
		return 'request';
	}

	public function about(): array {
		return [
			'checks' => __( '.htaccess, .user.ini and php.ini in the main WordPress folders: files that PHP loads before every request (auto_prepend_file), images treated as PHP, and redirects for visitors from search engines. Also the auto_prepend and auto_append values PHP uses now.', 'alastor' ),
			'needs'  => __( 'Read access to these files.', 'alastor' ),
			'limits' => __( 'The main configuration of Apache, nginx or PHP-FPM lies outside the site and cannot be read.', 'alastor' ),
			'doubt'  => __( 'Security and cache plugins write to these files. A site move or a new permalink setting changes them too.', 'alastor' ),
			'fix'    => __( 'Quarantine for a whole file. To change single lines, edit the file by hand.', 'alastor' ),
		];
	}

	public function scan( array $state, Budget $budget ): array {
		$root    = rtrim( str_replace( '\\', '/', ABSPATH ), '/' );
		$content = rtrim( str_replace( '\\', '/', WP_CONTENT_DIR ), '/' );
		$items   = [];
		$problem = '';
		$found   = false;
		$unread  = self::asked_above( dirname( $content ), $root );
		foreach ( array_unique( [ $root, "$root/wp-admin", "$root/wp-includes", $content, str_replace( '\\', '/', WP_PLUGIN_DIR ), str_replace( '\\', '/', get_theme_root() ), str_replace( '\\', '/', WPMU_PLUGIN_DIR ) ] ) as $dir ) {
			foreach ( [ '.htaccess', '.user.ini', 'php.ini' ] as $name ) {
				$path = "$dir/$name";
				if ( ! is_file( $path ) ) {
					continue;
				}
				$file = Surfaces::file( $path );
				if ( ! $file ) {
					/* translators: %s: file. */
					$problem = sprintf( __( '%s cannot be read.', 'alastor' ), Paths::rel( $path ) );
					$unread  = true;
					continue;
				}
				$signals = self::read( class_exists( \Alastor\Firewall\Early::class ) ? \Alastor\Firewall\Early::hide( $file['text'] ) : $file['text'], $path, false );
				$found   = $found || in_array( 'prepend', array_column( $signals, 'rule' ), true );
				$sends   = implode( ', ', array_unique( array_filter( array_map( static fn( $s ) => 'redirect' === $s['rule'] && preg_match( '~https?://([^/\s"\']+)~i', $s['text'], $m ) ? strtolower( $m[1] ) : '', $signals ) ) ) );
				$news    = Surfaces::signal( 'sends', __( 'A new redirect sends visitors to another site', 'alastor' ), 'high', 'medium', $sends ); // It was not in the snapshot, so somebody added it since.
				$items[] = Surfaces::hosted( [
					'key'            => Paths::rel( $path ),
					'label'          => Paths::rel( $path ),
					'hash'           => $file['sha256'],
					'object_type'    => 'file',
					'object'         => Paths::rel( $path ),
					'data'           => [ 'sha256' => $file['sha256'], 'size' => $file['size'], 'modified' => gmdate( 'Y-m-d H:i:s', $file['mtime'] ) . ' UTC', 'sends_to' => $sends ],
					'signals'        => $signals,
					'new'            => '' !== $sends ? $news : Surfaces::signal( 'new', __( 'New server settings file', 'alastor' ), '.htaccess' === $name ? 'low' : 'medium', 'low', __( 'It was not there when the snapshot was taken.', 'alastor' ) ),
					'changed'        => static fn( array $known ) => isset( $known['sends_to'] ) && array_diff( explode( ', ', $sends ), explode( ', ', $known['sends_to'] ), [ '' ] ) ? $news : Surfaces::signal( 'changed', __( 'Changed server settings file', 'alastor' ), 'low', 'low', __( 'The content differs from the snapshot. WordPress and cache plugins change this file too.', 'alastor' ) ),
					'recommendation' => __( 'Compare the file with the part WordPress writes (between "# BEGIN WordPress" and "# END WordPress") and with the plugins you use. Remove lines nobody can explain, after making a copy.', 'alastor' ),
					'limitation'     => __( 'ALASTOR reads the text. It does not know which lines your server obeys.', 'alastor' ),
				], $path );
			}
		}
		foreach ( [ 'auto_prepend_file', 'auto_append_file' ] as $key ) {
			$value = trim( (string) ini_get( $key ) );
			if ( '' === $value || 'none' === strtolower( $value ) ) {
				continue;
			}
			if ( 'auto_prepend_file' === $key && class_exists( \Alastor\Firewall\Early::class ) && \Alastor\Firewall\Early::is_ours( $value ) ) {
				$items[] = [ 'key' => 'php:' . $key, 'own' => true, 'label' => "$key (ALASTOR)", 'hash' => $value, 'object_type' => 'setting', 'object' => $key, 'data' => [ 'own' => true, 'note' => __( 'The start of the ALASTOR firewall before WordPress, identical to the file in the plugin. Switch it off under Firewall, Settings.', 'alastor' ), 'value' => $value ] ];
				continue;
			}
			$item = [
				'key'            => 'php:' . $key,
				'label'          => $key,
				'hash'           => $value,
				'object_type'    => 'setting',
				'object'         => $key,
				'data'           => [ 'value' => $value ],
				// Named by a file above: then that finding tells the story, and this row only lists it.
				'signals'        => $found ? [] : [ self::prepend( $key, $value, $root ) ],
				'new'            => Surfaces::signal( 'new', __( 'PHP now loads an extra file on every request', 'alastor' ), 'high', 'medium', $value ),
				'changed'        => Surfaces::signal( 'changed', __( 'PHP loads a different extra file on every request', 'alastor' ), 'high', 'medium', $value ),
				'recommendation' => __( 'Open the named file and find out who made it. Your host can say where this setting comes from.', 'alastor' ),
				'limitation'     => __( 'The setting may come from a server file that ALASTOR cannot read.', 'alastor' ),
			];
			// Only a full path to a file of the host, and only when no file of the site asks for it or could, unread.
			$items[] = ! $found && ! $unread && str_starts_with( $value, '/' ) ? Surfaces::hosted( $item, $value, true ) : $item;
		}
		return self::all( $items, $problem );
	}

	/**
	 * Does a settings file in the folder of the site or above it name an extra PHP file, or can it not be read? PHP
	 * obeys those too, and on a host with a shared WordPress they lie outside the folders in the list.
	 */
	private static function asked_above( string $dir, string $root ): bool {
		$names = array_unique( [ '.htaccess', '.user.ini', (string) ini_get( 'user_ini.filename' ) ?: '.user.ini' ] );
		for ( $i = 0; $i < 12; $i++ ) {
			foreach ( $dir === $root ? [] : $names as $name ) {
				$path = rtrim( $dir, '/' ) . '/' . $name;
				if ( ! @is_file( $path ) ) { // phpcs:ignore -- open_basedir.
					continue;
				}
				$text = @file_get_contents( $path ); // phpcs:ignore
				if ( false === $text || preg_match( '/auto_(?:prepend|append)_file/i', $text ) ) {
					return true;
				}
			}
			if ( dirname( $dir ) === $dir ) {
				break;
			}
			$dir = dirname( $dir );
		}
		return false;
	}

	/**
	 * Signals in the text of a server settings file.
	 *
	 * @param bool $writable The file lies in a folder WordPress writes to, such as uploads.
	 */
	public static function read( string $text, string $path, bool $writable ): array {
		$out  = [];
		$dir  = dirname( $path );
		$own  = strtolower( (string) preg_replace( '/^www\./', '', (string) wp_parse_url( home_url(), PHP_URL_HOST ) ) );
		$seek = false;
		foreach ( preg_split( '/\R/', substr( $text, 0, 500000 ) ) as $i => $line ) {
			$line = trim( $line );
			if ( '' === $line || '#' === $line[0] || ';' === $line[0] ) {
				continue;
			}
			/* translators: 1: line number, 2: text of the line. */
			$where = sprintf( __( 'Line %1$d: %2$s', 'alastor' ), $i + 1, Surfaces::piece( $line, 0, 200 ) );
			if ( preg_match( '/\b(auto_(?:prepend|append)_file)\b["\']?\s*(?:=|\s)\s*["\']?([^"\'\s;]+)/i', $line, $m ) && 'none' !== strtolower( $m[2] ) ) {
				$out[] = self::prepend( strtolower( $m[1] ), $m[2], $dir, $where );
			} elseif ( preg_match( '/^(?:AddHandler|AddType)\s+\S*php\S*\s.*\.?(?:jpe?g|png|gif|ico|webp|svg|txt|css|js|pdf)\b/i', $line ) ) {
				$out[] = Surfaces::signal( 'handler', __( 'The server is told to run images or text files as PHP', 'alastor' ), 'high', 'high', $where );
			} elseif ( $writable && preg_match( '/^(?:AddHandler|AddType|SetHandler|ForceType)\s+\S*php|^php_flag\s+engine\s+on|^Options\s+.*\+?ExecCGI/i', $line ) ) {
				$out[] = Surfaces::signal( 'handler', __( 'A writable folder is allowed to run code', 'alastor' ), 'high', 'medium', $where );
			}
			if ( preg_match( '/^RewriteCond\s+%\{HTTP_(?:USER_AGENT|REFERER)\}.*(?:google|bing|yahoo|yandex|duckduck|facebook)/i', $line ) ) {
				$seek = true;
			} elseif ( preg_match( '/^(?:RewriteRule\s+\S+|Redirect(?:Match|Permanent|Temp)?(?:\s+\d{3})?\s+\S+|ErrorDocument\s+\d{3})\s+["\']?https?:\/\/([^\/\s"\':%$]+)/i', $line, $m ) ) {
				$host = strtolower( (string) preg_replace( '/^www\./', '', $m[1] ) );
				if ( $host !== $own && ! str_ends_with( $host, '.' . $own ) ) {
					$out[] = $seek
						? Surfaces::signal( 'redirect', __( 'Visitors from search engines are sent to another site', 'alastor' ), 'high', 'high', $where )
						: Surfaces::signal( 'redirect', __( 'Redirect to another site', 'alastor' ), 'low', 'medium', $where );
				}
				$seek = false;
			} elseif ( ! str_starts_with( strtolower( $line ), 'rewritecond' ) ) {
				$seek = false;
			}
		}
		return $out;
	}

	private static function prepend( string $key, string $value, string $dir, string $where = '' ): array {
		$value  = str_replace( '\\', '/', $value );
		$target = preg_match( '~^(?:/|[a-z]:)~i', $value ) ? $value : "$dir/$value";
		$up     = rtrim( str_replace( '\\', '/', (string) wp_get_upload_dir()['basedir'] ), '/' ) . '/';
		$bad    = '';
		if ( 0 === strncasecmp( $target, $up, strlen( $up ) ) ) {
			$bad = __( 'The file lies in the uploads folder.', 'alastor' );
		} elseif ( preg_match( '~^/(?:tmp|var/tmp|dev/shm)/|/\.[^/]+$~', $target ) ) {
			$bad = __( 'The file is hidden or lies in a folder for temporary files.', 'alastor' );
		} elseif ( ! preg_match( '/\.(?:php|inc)$/i', $target ) ) {
			$bad = __( 'The file name does not end in .php.', 'alastor' );
		} elseif ( ! @is_file( $target ) ) { // phpcs:ignore -- open_basedir may forbid the look.
			$bad = __( 'ALASTOR cannot find or read the file.', 'alastor' );
		}
		/* translators: 1: setting name, 2: file. */
		$text = $where ?: sprintf( __( '%1$s is set to %2$s.', 'alastor' ), $key, $value );
		return Surfaces::signal( 'prepend', __( 'PHP loads an extra file on every request', 'alastor' ), $bad ? 'high' : 'medium', $bad ? 'high' : 'low', trim( $text . ' ' . ( $bad ?: __( 'Firewall plugins use this setting too.', 'alastor' ) ) ) );
	}
}
