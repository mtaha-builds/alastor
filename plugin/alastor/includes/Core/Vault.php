<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

defined( 'ABSPATH' ) || exit;

/**
 * Encrypted store for quarantined files and recovery copies. A stored file
 * can neither run nor be opened from the web. Its key is separate from the
 * WordPress salts, so changing the salts never makes a file unrecoverable.
 */
final class Vault {

	private const MAGIC  = "ALVAULT1";
	private const CHUNK  = 1048576;
	private const OPTION = 'alastor_vault_dir';
	public const KEY     = 'alastor_vault_key';
	private const NAME   = 'alastor-vault-';
	private const OWNER  = 'owner.txt';

	/** @var array<string,string> Folders that were found and belong to this site. */
	private static array $dirs = [];

	/**
	 * Stores a copy and checks it. The source stays where it is.
	 *
	 * @param array $meta reason, kind ("copy" by default), finding_id, and anything else worth keeping.
	 * @return int|\WP_Error Vault id.
	 */
	public static function put( string $source_path, array $meta = [] ): int|\WP_Error {
		global $wpdb;
		$path = Paths::safe( $source_path );
		if ( null === $path || ! is_file( $path ) || is_link( $source_path ) ) {
			return new \WP_Error( 'alastor_vault_source', __( 'The file does not exist or is outside this site.', 'alastor' ), [ 'status' => 400 ] );
		}
		$dir = self::dir();
		if ( null === $dir ) {
			return new \WP_Error( 'alastor_vault_dir', __( 'The vault folder cannot be created. Check the permissions of wp-content.', 'alastor' ), [ 'status' => 500 ] );
		}
		$free = function_exists( 'disk_free_space' ) ? @disk_free_space( $dir ) : false; // phpcs:ignore -- a host can disable the function, then it does not exist.
		if ( false !== $free && $free < filesize( $path ) + 10 * MB_IN_BYTES ) {
			return new \WP_Error( 'alastor_vault_space', __( 'There is not enough free disk space for a safe copy, so nothing was changed.', 'alastor' ), [ 'status' => 507 ] );
		}
		$name   = bin2hex( random_bytes( 20 ) ) . '.alvault';
		$target = $dir . '/' . $name;
		try {
			$sha = self::write( $path, $target );
			if ( self::pass( $target, null ) !== $sha ) {
				throw new \RuntimeException( 'The stored copy does not match the original.' );
			}
		} catch ( \Throwable $e ) {
			if ( is_file( $target ) ) {
				unlink( $target );
			}
			ErrorLog::add( 'vault', $e );
			return new \WP_Error( 'alastor_vault_write', __( 'The safe copy could not be written, so nothing was changed.', 'alastor' ), [ 'status' => 500 ] );
		}
		$kind  = Db::text( (string) ( $meta['kind'] ?? 'copy' ), 20 );
		$extra = array_diff_key( $meta, array_flip( [ 'kind', 'reason', 'finding_id' ] ) );
		$ok    = $wpdb->insert( Db::table( 'vault' ), [
			'file'       => $name,
			'state'      => 'stored',
			'kind'       => $kind,
			'path'       => Paths::rel( $path ),
			'sha256'     => $sha,
			'size'       => (int) filesize( $path ),
			'perms'      => sprintf( '%04o', fileperms( $path ) & 0777 ),
			'mtime'      => (int) filemtime( $path ),
			'finding_id' => (int) ( $meta['finding_id'] ?? 0 ),
			'reason'     => Db::text( (string) ( $meta['reason'] ?? '' ), 1000 ),
			'meta'       => Db::encode( Redact::data( $extra ) ),
			'created_by' => get_current_user_id(),
			'created_at' => time(),
			'changed_at' => time(),
		] );
		if ( ! $ok ) {
			unlink( $target );
			return new \WP_Error( 'alastor_vault_store', __( 'The vault entry could not be saved, so nothing was changed.', 'alastor' ), [ 'status' => 500 ] );
		}
		$id = (int) $wpdb->insert_id;
		Audit::log( 'vault.stored', Paths::rel( $path ), 'success', [ 'vault_id' => $id, 'kind' => $kind, 'sha256' => $sha ] );
		return $id;
	}

	/** Stores a copy, checks it and then removes the original. */
	public static function quarantine( string $source_path, array $meta = [] ): int|\WP_Error {
		$id = self::put( $source_path, [ 'kind' => 'quarantine' ] + $meta );
		if ( is_wp_error( $id ) ) {
			return $id;
		}
		$path = Paths::safe( $source_path );
		$item = self::get( $id );
		if ( null === $path || hash_file( 'sha256', $path ) !== $item['sha256'] ) {
			self::delete( $id );
			return new \WP_Error( 'alastor_vault_changed', __( 'The file changed while it was being copied. Nothing was removed; try again.', 'alastor' ), [ 'status' => 409 ] );
		}
		if ( ! is_writable( dirname( $path ) ) || ! @unlink( $path ) ) { // phpcs:ignore
			self::delete( $id );
			return new \WP_Error( 'alastor_vault_remove', __( 'The server does not let ALASTOR remove this file. Remove it over SFTP or change its permissions, then try again.', 'alastor' ), [ 'status' => 500 ] );
		}
		self::forget( $path );
		Audit::log( 'file.quarantined', $item['path'], 'success', [ 'vault_id' => $id, 'sha256' => $item['sha256'], 'reason' => $item['reason'] ], 'notice' );
		return $id;
	}

	/**
	 * Puts a file back where it was, with its permissions and time.
	 *
	 * @param array $opts overwrite: replace a different file that is there now (a copy of that one is stored first).
	 */
	public static function restore( int $id, array $opts = [] ): bool|\WP_Error {
		$item = self::get( $id );
		if ( ! $item || 'deleted' === $item['state'] ) {
			return new \WP_Error( 'alastor_not_found', __( 'This vault entry no longer exists.', 'alastor' ), [ 'status' => 404 ] );
		}
		$path = Paths::safe_new( Paths::abs( $item['path'] ) );
		if ( null === $path || is_dir( $path ) || is_link( $path ) ) {
			return new \WP_Error( 'alastor_vault_target', __( 'The original place is not available or no longer inside this site.', 'alastor' ), [ 'status' => 409 ] );
		}
		if ( is_file( $path ) && hash_file( 'sha256', $path ) !== $item['sha256'] ) {
			if ( empty( $opts['overwrite'] ) ) {
				return new \WP_Error( 'alastor_vault_exists', __( 'A different file is there now. Restore with "replace" to store that one and put this one back.', 'alastor' ), [ 'status' => 409 ] );
			}
			$kept = self::put( $path, [ 'kind' => 'copy', 'reason' => sprintf( 'Replaced by restoring vault entry %d', $id ) ] );
			if ( is_wp_error( $kept ) ) {
				return $kept;
			}
		}
		$temp = '';
		try {
			if ( ! is_dir( dirname( $path ) ) && ! wp_mkdir_p( dirname( $path ) ) ) {
				throw new \RuntimeException( 'The folder could not be created.' );
			}
			// Next to the target, so the rename is atomic.
			$temp = Paths::temp( $path );
			$out  = fopen( $temp, 'xb' );
			if ( ! $out ) {
				throw new \RuntimeException( 'The folder is not writable.' );
			}
			try {
				$sha = self::pass( self::file( $item ), static function ( string $part ) use ( $out ): void {
					if ( strlen( $part ) !== fwrite( $out, $part ) ) {
						throw new \RuntimeException( 'The disk is full or not writable.' );
					}
				} );
			} finally {
				fclose( $out );
			}
			if ( $sha !== $item['sha256'] || hash_file( 'sha256', $temp ) !== $item['sha256'] ) {
				throw new \RuntimeException( 'The restored file does not match its recorded hash.' );
			}
			if ( function_exists( 'chmod' ) ) {
				@chmod( $temp, octdec( $item['perms'] ) ); // phpcs:ignore
			}
			if ( ! rename( $temp, $path ) ) {
				throw new \RuntimeException( 'The file could not be moved into place.' );
			}
			if ( function_exists( 'touch' ) ) {
				@touch( $path, $item['mtime'] ); // phpcs:ignore
			}
			self::forget( $path );
		} catch ( \Throwable $e ) {
			if ( '' !== $temp && is_file( $temp ) ) {
				unlink( $temp );
			}
			ErrorLog::add( 'vault', $e );
			Audit::log( 'file.restored', $item['path'], 'failed', [ 'vault_id' => $id, 'error' => $e->getMessage() ], 'warning' );
			return new \WP_Error( 'alastor_vault_restore', __( 'The file was not restored. The vault copy is unchanged. See Diagnostics for the cause.', 'alastor' ), [ 'status' => 500 ] );
		}
		self::mark( $id, 'restored' );
		Audit::log( 'file.restored', $item['path'], 'success', [ 'vault_id' => $id, 'sha256' => $item['sha256'] ], 'notice' );
		return true;
	}

	/** Removes the stored bytes for good. The entry stays as a record. */
	public static function delete( int $id ): bool|\WP_Error {
		$item = self::get( $id );
		if ( ! $item ) {
			return new \WP_Error( 'alastor_not_found', __( 'This vault entry no longer exists.', 'alastor' ), [ 'status' => 404 ] );
		}
		$file = self::file( $item );
		if ( is_file( $file ) && ! unlink( $file ) ) {
			return new \WP_Error( 'alastor_vault_delete', __( 'The stored file could not be deleted.', 'alastor' ), [ 'status' => 500 ] );
		}
		self::mark( $id, 'deleted' );
		Audit::log( 'vault.deleted', $item['path'], 'success', [ 'vault_id' => $id ], 'notice' );
		return true;
	}

	public static function get( int $id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'vault' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::shape( $row ) : null;
	}

	/**
	 * Newest first. Filters: state (stored|restored|deleted), kind, finding_id, search, limit, offset.
	 *
	 * @return array[] id, state, kind, path, sha256, size, perms, mtime, finding_id, reason, meta, created_by, created_at, changed_at
	 */
	public static function list( array $args = [] ): array {
		global $wpdb;
		$where = [ '1=1' ];
		$vals  = [];
		foreach ( [ 'state', 'kind', 'finding_id' ] as $key ) {
			if ( ! empty( $args[ $key ] ) ) {
				$where[] = "$key = %s";
				$vals[]  = (string) $args[ $key ];
			}
		}
		if ( ! empty( $args['search'] ) ) {
			$where[] = 'path LIKE %s';
			$vals[]  = '%' . $wpdb->esc_like( (string) $args['search'] ) . '%';
		}
		array_push( $vals, max( 1, min( 1000, (int) ( $args['limit'] ?? 200 ) ) ), max( 0, (int) ( $args['offset'] ?? 0 ) ) );
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'vault' ) . ' WHERE ' . implode( ' AND ', $where ) . ' ORDER BY id DESC LIMIT %d OFFSET %d', $vals ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		return array_map( [ self::class, 'shape' ], (array) $rows );
	}

	/** Original bytes, for comparing. Never write them to a file that can run. */
	public static function read( int $id, int $max = 2097152 ): string|\WP_Error {
		$item = self::get( $id );
		if ( ! $item || 'deleted' === $item['state'] ) {
			return new \WP_Error( 'alastor_not_found', __( 'This vault entry no longer exists.', 'alastor' ), [ 'status' => 404 ] );
		}
		if ( $item['size'] > $max ) {
			return new \WP_Error( 'alastor_vault_big', __( 'The file is too large to show.', 'alastor' ), [ 'status' => 413 ] );
		}
		$text = '';
		try {
			self::pass( self::file( $item ), static function ( string $part ) use ( &$text ): void {
				$text .= $part;
			} );
		} catch ( \Throwable $e ) {
			ErrorLog::add( 'vault', $e );
			return new \WP_Error( 'alastor_vault_read', __( 'The stored copy is missing or damaged.', 'alastor' ), [ 'status' => 500 ] );
		}
		return $text;
	}

	/** Checks a stored copy against its recorded hash. */
	public static function verify( int $id ): bool {
		$item = self::get( $id );
		try {
			return $item && 'deleted' !== $item['state'] && self::pass( self::file( $item ), null ) === $item['sha256'];
		} catch ( \Throwable ) {
			return false;
		}
	}

	/**
	 * Vault folder without a slash at the end, or null when there is none. ALASTOR_VAULT_DIR in wp-config.php
	 * sets another place; each site gets its own folder in it. A folder that belongs to another site, for
	 * example the live site of a staging copy, is never used.
	 */
	public static function dir( bool $create = true ): ?string {
		$saved = (string) get_option( self::OPTION, '' );
		$base  = defined( 'ALASTOR_VAULT_DIR' ) ? self::slashes( (string) ALASTOR_VAULT_DIR ) : '';
		$key   = get_current_blog_id() . '|' . $saved . '|' . $base;
		if ( isset( self::$dirs[ $key ] ) && @is_dir( self::$dirs[ $key ] ) ) { // phpcs:ignore
			return self::$dirs[ $key ];
		}
		$found = self::locate( $saved, $base );
		if ( null !== $found ) {
			self::$dirs[ $key ] = $found;
			return $found;
		}
		if ( ! $create ) {
			return null;
		}
		$name    = self::NAME . bin2hex( random_bytes( 8 ) );
		$options = [];
		if ( '' !== $base ) {
			$options[] = $base . '/' . $name;
		} else {
			$out = self::outside();
			if ( null !== $out ) {
				$options[] = $out . '/' . $name;
			}
			$options[] = self::slashes( WP_CONTENT_DIR ) . '/' . $name;
		}
		foreach ( $options as $option ) {
			if ( ( @is_dir( $option ) || @mkdir( $option, 0700, true ) ) && self::protect( $option ) && self::owned( $option ) ) { // phpcs:ignore
				self::remember( $option );
				return $option;
			}
		}
		return null;
	}

	/** Finds the folder this site used before. */
	private static function locate( string $saved, string $base ): ?string {
		if ( '' === $saved ) {
			return null;
		}
		$content = self::slashes( WP_CONTENT_DIR );
		$full    = (bool) preg_match( '~^([A-Za-z]:)?[/\\\\]~', $saved );
		$dir     = $full ? self::slashes( $saved ) : $content . '/' . self::slashes( $saved );
		if ( '' !== $base && $dir !== $base && ! str_starts_with( $dir, $base . '/' ) ) {
			return null; // ALASTOR_VAULT_DIR was set later.
		}
		$own = static fn( $d ) => str_starts_with( $d, $content . '/' ) && str_starts_with( basename( $d ), self::NAME );
		if ( ! @is_dir( $dir ) ) { // phpcs:ignore
			// After a move to another server the folder is still in wp-content, but the old address is wrong.
			$dir = $content . '/' . basename( $dir );
			if ( ! $own( $dir ) || ! @is_dir( $dir ) ) { // phpcs:ignore
				return null;
			}
		}
		if ( $own( $dir ) ) {
			if ( $full ) {
				self::remember( $dir );
			}
			return $dir;
		}
		return self::owned( $dir ) ? $dir : null;
	}

	/** A folder in wp-content is saved without the way to it, so it is found again after a move and a copy of the site uses its own. */
	private static function remember( string $dir ): void {
		$content = self::slashes( WP_CONTENT_DIR ) . '/';
		update_option( self::OPTION, str_starts_with( $dir, $content ) ? substr( $dir, strlen( $content ) ) : $dir, false );
	}

	/**
	 * Does this folder belong to this site? Its owner file names the installation and the address of the
	 * site; one of them has to fit, because either can change. $strict asks for the installation.
	 */
	private static function owned( string $dir, bool $strict = false ): bool {
		global $wpdb;
		$here = hash( 'sha256', 'install|' . Paths::root() . '|' . DB_NAME . '|' . $wpdb->prefix );
		$site = hash( 'sha256', 'site|' . get_option( 'siteurl' ) . '|' . $wpdb->prefix );
		$file = $dir . '/' . self::OWNER;
		if ( ! is_file( $file ) ) {
			return false !== @file_put_contents( $file, $here . "\n" . $site . "\n" ); // phpcs:ignore
		}
		$text = preg_split( '/\s+/', trim( (string) @file_get_contents( $file ) ) ); // phpcs:ignore
		if ( ( $text[0] ?? '' ) === $here ) {
			if ( ( $text[1] ?? '' ) !== $site ) {
				@file_put_contents( $file, $here . "\n" . $site . "\n" ); // phpcs:ignore -- the site has a new address.
			}
			return true;
		}
		return ! $strict && ( $text[1] ?? '' ) === $site;
	}

	private static function slashes( string $path ): string {
		return rtrim( '\\' === DIRECTORY_SEPARATOR ? str_replace( '\\', '/', $path ) : $path, '/' );
	}

	/** True when the folder is outside this site's web folder and, as far as ALASTOR can tell, outside any other one. */
	public static function is_outside_web_root(): bool {
		$dir  = self::dir( false );
		$root = self::web_root();
		return null !== $dir && null !== $root && ! str_starts_with( strtolower( $dir . '/' ), strtolower( $root . '/' ) ) && ! str_starts_with( strtolower( $dir . '/' ), strtolower( Paths::root() ) ) && ! self::looks_public( dirname( $dir ) );
	}

	/** Deletes the files of this site and, when nothing else is in it, the folder. For uninstall. */
	public static function destroy(): void {
		global $wpdb;
		$dir = self::dir( false );
		if ( null !== $dir && ( str_starts_with( $dir, self::slashes( WP_CONTENT_DIR ) . '/' ) || self::owned( $dir, true ) ) ) {
			foreach ( (array) $wpdb->get_col( 'SELECT file FROM ' . Db::table( 'vault' ) ) as $name ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
				if ( preg_match( '/^[a-f0-9]{40}\.alvault$/', (string) $name ) && is_file( "$dir/$name" ) ) {
					unlink( "$dir/$name" );
				}
			}
			$ours = [ '.htaccess', 'web.config', 'index.php', self::OWNER ];
			if ( ! array_diff( (array) @scandir( $dir ), [ '.', '..' ], $ours ) ) { // phpcs:ignore
				foreach ( $ours as $name ) {
					if ( is_file( "$dir/$name" ) ) {
						unlink( "$dir/$name" );
					}
				}
				@rmdir( $dir ); // phpcs:ignore
			}
		}
		self::$dirs = [];
		delete_option( self::OPTION );
		delete_option( self::KEY );
	}

	private static function web_root(): ?string {
		$root = realpath( (string) ( $_SERVER['DOCUMENT_ROOT'] ?? '' ) ?: '|' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		$root = $root ? rtrim( str_replace( '\\', '/', $root ), '/' ) : '';
		return '' !== $root && str_starts_with( strtolower( Paths::root() ), strtolower( $root . '/' ) ) ? $root : null;
	}

	private static function outside(): ?string {
		$root = self::web_root();
		$up   = null === $root ? '' : dirname( $root );
		// Not the root of a disk, and only where PHP may write.
		return '' !== $up && substr_count( $up, '/' ) >= 1 && ! preg_match( '~^([A-Za-z]:)?/?$~', $up ) && ! self::looks_public( $up ) && @is_writable( $up ) ? $up : null; // phpcs:ignore
	}

	/** Some hosts keep the folder of a second domain inside the web folder of the first. */
	private static function looks_public( string $dir ): bool {
		if ( in_array( strtolower( basename( $dir ) ), [ 'public_html', 'public', 'www', 'htdocs', 'httpdocs', 'html', 'web', 'webroot', 'wwwroot' ], true ) ) {
			return true;
		}
		foreach ( [ 'index.php', 'index.html', 'index.htm', '.htaccess' ] as $name ) {
			if ( @is_file( "$dir/$name" ) ) { // phpcs:ignore
				return true;
			}
		}
		return false;
	}

	private static function protect( string $dir ): bool {
		$files = [
			'.htaccess'  => "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder deny,allow\nDeny from all\n</IfModule>\n",
			'web.config' => '<?xml version="1.0" encoding="UTF-8"?><configuration><system.webServer><authorization><remove users="*" roles="" verbs="" /><add accessType="Deny" users="*" /></authorization></system.webServer></configuration>',
			'index.php'  => "<?php\n// Nothing here.\n",
		];
		foreach ( $files as $name => $text ) {
			if ( ! is_file( "$dir/$name" ) && false === @file_put_contents( "$dir/$name", $text ) ) { // phpcs:ignore
				return false;
			}
		}
		return true;
	}

	private static function file( array $item ): string {
		$row = (string) $item['file'];
		if ( ! preg_match( '/^[a-f0-9]{40}\.alvault$/', $row ) ) {
			throw new \RuntimeException( 'Bad vault file name.' );
		}
		return self::dir( false ) . '/' . $row;
	}

	/** Encrypts $from into $to and returns the SHA-256 of the original bytes. */
	private static function write( string $from, string $to ): string {
		$in  = fopen( $from, 'rb' );
		$out = $in ? fopen( $to, 'xb' ) : false;
		if ( ! $in || ! $out ) {
			throw new \RuntimeException( 'A file could not be opened.' );
		}
		try {
			$hash              = hash_init( 'sha256' );
			[ $state, $head ] = sodium_crypto_secretstream_xchacha20poly1305_init_push( Crypto::stored_key( self::KEY ) );
			$ok                = fwrite( $out, self::MAGIC . $head );
			do {
				$part = (string) fread( $in, self::CHUNK );
				$last = feof( $in );
				hash_update( $hash, $part );
				$box = sodium_crypto_secretstream_xchacha20poly1305_push( $state, $part, '', $last ? SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL : SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE );
				$ok  = $ok && fwrite( $out, pack( 'N', strlen( $box ) ) . $box ) === strlen( $box ) + 4;
				Jobs::beat();
			} while ( $ok && ! $last );
			if ( ! $ok || ! fflush( $out ) ) {
				throw new \RuntimeException( 'The disk is full or not writable.' );
			}
			return hash_final( $hash );
		} finally {
			fclose( $in );
			fclose( $out );
		}
	}

	/** Decrypts a vault file piece by piece and returns the SHA-256 of the original bytes. */
	private static function pass( string $file, ?callable $each ): string {
		$in = is_file( $file ) ? fopen( $file, 'rb' ) : false;
		if ( ! $in ) {
			throw new \RuntimeException( 'The stored file is missing.' );
		}
		try {
			$head = SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_HEADERBYTES;
			if ( fread( $in, strlen( self::MAGIC ) ) !== self::MAGIC ) {
				throw new \RuntimeException( 'Not an ALASTOR vault file.' );
			}
			$state = sodium_crypto_secretstream_xchacha20poly1305_init_pull( (string) fread( $in, $head ), Crypto::stored_key( self::KEY ) );
			$hash  = hash_init( 'sha256' );
			$end   = false;
			while ( ! $end ) {
				$size = unpack( 'N', (string) fread( $in, 4 ) . "\0\0\0\0" )[1];
				$box  = $size > 0 && $size <= self::CHUNK + 64 ? stream_get_contents( $in, $size ) : '';
				$part = strlen( (string) $box ) === $size ? sodium_crypto_secretstream_xchacha20poly1305_pull( $state, $box ) : false;
				if ( ! is_array( $part ) ) {
					throw new \RuntimeException( 'The stored file is damaged.' );
				}
				hash_update( $hash, $part[0] );
				Jobs::beat();
				if ( $each ) {
					$each( $part[0] );
				}
				$end = SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL === $part[1];
			}
			return hash_final( $hash );
		} finally {
			fclose( $in );
		}
	}

	private static function shape( array $row ): array {
		foreach ( [ 'id', 'size', 'mtime', 'finding_id', 'created_by', 'created_at', 'changed_at' ] as $k ) {
			$row[ $k ] = (int) $row[ $k ];
		}
		$row['meta'] = Db::decode( $row['meta'] ) ?? [];
		return $row;
	}

	private static function mark( int $id, string $state ): void {
		global $wpdb;
		$wpdb->update( Db::table( 'vault' ), [ 'state' => $state, 'changed_at' => time() ], [ 'id' => $id ] );
	}

	private static function forget( string $path ): void {
		clearstatcache( true, $path );
		if ( function_exists( 'opcache_invalidate' ) && str_ends_with( strtolower( $path ), '.php' ) ) {
			@opcache_invalidate( $path, true ); // phpcs:ignore
		}
	}
}
