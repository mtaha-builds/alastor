<?php
/**
 * ALASTOR outside scan. Checks the files of a WordPress site without loading
 * WordPress, plugins, themes or the database. It only reads: it never changes,
 * moves or deletes anything.
 *
 *   php alastor-scan.php --path=/var/www/site --online
 *
 * "php alastor-scan.php --help" lists the options.
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace {

	if ( 'cli' !== PHP_SAPI || isset( $_SERVER['REQUEST_METHOD'] ) ) {
		if ( ! headers_sent() ) {
			http_response_code( 403 );
			header( 'Content-Type: text/plain; charset=utf-8' );
		}
		echo 'This file runs only from the command line.';
		exit( 2 );
	}
	if ( defined( 'ABSPATH' ) ) {
		fwrite( STDERR, "Run this file by itself, not from inside WordPress.\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- This command-line file runs without WordPress.
		exit( 2 );
	}

	define( 'ABSPATH', str_replace( '\\', '/', __DIR__ ) . '/' ); // Only so that the shared classes load. Nothing of WordPress does.
	define( 'ALASTOR_DIR', str_replace( '\\', '/', dirname( __DIR__ ) ) . '/' );
	defined( 'ABSPATH' ) || exit;
}

// The scanner classes expect a few parts of WordPress and of the ALASTOR core. These stand in for them.
namespace Alastor\Core {

	final class Settings {
		public static function get( string $key, mixed $fallback = null ): mixed {
			return $fallback; // Nothing in the database can switch a rule off here.
		}
	}

	final class Plugin {
		public static function folders(): array {
			return [ 'Scanner' ];
		}
	}

	final class Findings {
		public const SEVERITIES  = [ 'critical' => 5, 'high' => 4, 'medium' => 3, 'low' => 2, 'info' => 1 ];
		public const CONFIDENCES = [ 'confirmed', 'high', 'medium', 'low' ];
	}

	final class ErrorLog {
		public static function add( string $where, \Throwable|string $error ): void {} // Rules::errors() has them too.
	}
}

namespace {

	function apply_filters( string $hook, mixed $value, mixed ...$more ): mixed { // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedFunctionFound -- Stands in for the function of WordPress; this file never runs inside it.
		return $value;
	}

	function wp_json_encode( mixed $value, int $flags = 0 ): string|false { // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedFunctionFound -- Stands in for the function of WordPress; this file never runs inside it.
		return json_encode( $value, $flags );
	}

	function wp_convert_hr_to_bytes( string $v ): int { // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedFunctionFound -- Stands in for the function of WordPress; this file never runs inside it.
		$n = (int) $v;
		return match ( strtolower( substr( trim( $v ), -1 ) ) ) {
			'g'     => $n * 1073741824,
			'm'     => $n * 1048576,
			'k'     => $n * 1024,
			default => $n,
		};
	}

	/** Exit codes: 0 everything was checked and nothing found, 1 something found, 2 not everything was checked (also when the owner left something out), or an error. */
	final class Alastor_Outside_Scan {

		private const VERSION  = '1.0.1';
		private const LIST     = 'tools/alastor-scan.manifest.json';
		private const CHUNK    = 4194304;
		private const OVERLAP  = 65536;
		private const DEPTH    = 60;
		private const DROP_INS = [ 'advanced-cache.php', 'db.php', 'db-error.php', 'install.php', 'maintenance.php', 'object-cache.php', 'php-error.php', 'fatal-error-handler.php', 'sunrise.php', 'blog-deleted.php', 'blog-inactive.php', 'blog-suspended.php' ];
		/** Files the scan itself is made of. */
		private const PARTS    = '~^(?:tools/alastor-scan\.php|includes/(?:Detection/[^/]+\.php|Core/(?:Rules|Redact)\.php|OutsideScan/Kinds\.php|Scanner/rules/[^/]+\.json))$~';
		/** Core files that differ between language editions. */
		private const EDITION  = [ 'wp-includes/version.php', 'wp-config-sample.php', 'readme.html', 'license.txt' ];
		private const HELP     = ''
			. 'ALASTOR outside scan. Reads the files of a WordPress site without loading WordPress.' . "\n"
			. 'It never changes, moves or deletes anything.' . "\n"
			. '' . "\n"
			. '  php alastor-scan.php [--path=FOLDER] [options]' . "\n"
			. '' . "\n"
			. '  --path=FOLDER        WordPress folder. Without it: the site this copy of ALASTOR is installed in.' . "\n"
			. '  --online             Get the official checksums of WordPress from api.wordpress.org.' . "\n"
			. '                       Sends the WordPress version and language, nothing else.' . "\n"
			. '  --checksums=FILE     Use a checksum file you downloaded yourself. Needs no network.' . "\n"
			. '  --no-core            Do not compare WordPress files with checksums.' . "\n"
			. '  --exclude=PATTERN    Skip files or folders, relative to the WordPress folder. * and ** work.' . "\n"
			. '                       Repeat it or separate with commas.' . "\n"
			. '  --since=7d           List program files changed since then: 24h, 7d or 2026-12-01. Default 7d.' . "\n"
			. '  --max-size=MB        Largest program file to read. Default 5. Other files are read in parts.' . "\n"
			. '  --time=SECONDS       Stop after this time. Default 1800, 0 for no limit.' . "\n"
			. '  --memory=MB          Memory limit. Default 256.' . "\n"
			. '  --manifest=FILE      File list to check ALASTOR itself with, for example from a fresh download.' . "\n"
			. '  --json               Write the result as JSON, to import it in ALASTOR.' . "\n"
			. '  --quiet              No progress on the screen.' . "\n"
			. '  --print-manifest     Print the file list of this copy of ALASTOR and stop. For making a release.' . "\n"
			. '  --help               This text.' . "\n"
			. '' . "\n"
			. 'Exit codes: 0 everything was checked and nothing was found, 1 something was found,' . "\n"
			. '2 nothing was found but not everything was checked, or an error. Files left out' . "\n"
			. 'with --exclude and WordPress files not compared count as not checked.';

		private array $o = [ 'path' => '', 'online' => false, 'checksums' => '', 'no-core' => false, 'exclude' => [], 'since' => '7d', 'max-size' => '5', 'time' => '1800', 'memory' => '256', 'manifest' => '', 'json' => false, 'quiet' => false, 'print-manifest' => false, 'help' => false ]; // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
		private string $root = '';
		private float $begin;
		private float $until;
		private int $since;
		private array $own = [];
		private array $official = [];
		private array $seen_core = [];
		private int $compared = 0;
		private array $counts = [ 'listed' => 0, 'read' => 0, 'bytes' => 0, 'verified' => 0, 'own' => 0, 'excluded' => 0, 'links' => 0 ];
		private array $unread = [ 'total' => 0, 'reasons' => [], 'examples' => [] ];
		private array $findings = [];
		private int $found = 0;
		private array $lists = [ 'must_use' => [], 'drop_ins' => [], 'uploads_php' => [], 'recent' => [] ];
		private array $list_totals = [ 'must_use' => 0, 'drop_ins' => 0, 'uploads_php' => 0, 'recent' => 0 ];
		private array $warnings = [];
		private ?\Alastor\Detection\Engine $engine = null;
		private bool $count_only = false;
		/** Folders inside the site that are links to another place inside the site. */
		private array $linked = [];

		public function run( array $argv ): int {
			$this->begin = microtime( true );
			$this->options( array_slice( $argv, 1 ) );
			if ( $this->o['help'] ) {
				echo self::HELP, "\n"; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Text for a terminal, not a web page.
				return 0;
			}
			foreach ( [ 'tokenizer', 'mbstring', 'json', 'hash' ] as $ext ) {
				extension_loaded( $ext ) || throw new \RuntimeException( "The PHP extension \"$ext\" is missing on the command line." ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Text for a terminal, not a web page.
			}
			PHP_VERSION_ID >= 80200 || throw new \RuntimeException( 'PHP 8.2 or newer is needed. This is ' . PHP_VERSION . '.' );
			if ( $this->o['print-manifest'] ) {
				echo json_encode( [ 'schema' => 1, 'version' => self::VERSION, 'files' => $this->hash_own() ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ), "\n";
				return 0;
			}
			ini_set( 'memory_limit', $this->number( 'memory', 64, 8192 ) . 'M' ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- This command-line file runs without WordPress.
			$time        = $this->number( 'time', 0, 604800 );
			$this->until = $time ? $this->begin + $time : INF;
			$this->since = $this->since( $this->o['since'] );
			$this->root  = $this->root();
			foreach ( [ 'auto_prepend_file', 'auto_append_file' ] as $ini ) {
				if ( '' !== (string) ini_get( $ini ) ) {
					$this->warnings[] = "PHP is set to run another file with every script ($ini = " . ini_get( $ini ) . "). If you did not set this, treat it as a way back in, and run the scan again with: php -d $ini= alastor-scan.php";
				}
			}
			$own = $this->check_own();
			foreach ( [ 'Core/Redact', 'Core/Rules', 'Detection/Text', 'Detection/Reach', 'Detection/PhpCode', 'Detection/Engine', 'OutsideScan/Kinds' ] as $file ) {
				require ALASTOR_DIR . "includes/$file.php";
			}
			$this->engine = new \Alastor\Detection\Engine( [] );
			$this->engine->rules() || throw new \RuntimeException( 'No detection rules were found next to this file.' );
			foreach ( \Alastor\Core\Rules::errors() as $e ) {
				$this->warnings[] = 'A rule could not be used: ' . $e;
			}
			[ $version, $locale ] = $this->wordpress();
			$core = $this->load_core( $version, $locale );
			$this->site_copy( $own );

			$total = 0;
			if ( ! $this->o['quiet'] && ! $this->o['json'] ) {
				$this->count_only = true;
				foreach ( $this->walk() as $x ) {
					++$total;
					if ( microtime( true ) > $this->until ) {
						break;
					}
				}
				$this->count_only = false;
			}
			$tick = 0.0;
			foreach ( $this->walk() as [ $path, $rel ] ) {
				++$this->counts['listed'];
				if ( microtime( true ) > $this->until ) {
					$this->miss( $rel, 'time' );
					continue; // Keep counting, so the report says how much is left.
				}
				try {
					$this->file( $path, $rel );
				} catch ( \Throwable $e ) {
					$this->miss( $rel, 'error' );
				}
				if ( $total && microtime( true ) - $tick > 1 ) {
					$tick = microtime( true );
					fwrite( STDERR, "\r" . $this->counts['listed'] . ' of ' . $total . ' files ' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- This command-line file runs without WordPress.
				}
			}
			$total && fwrite( STDERR, "\r" . str_repeat( ' ', 40 ) . "\r" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- This command-line file runs without WordPress.
			$this->elsewhere();
			if ( 'compared' === $core['state'] ) {
				foreach ( $this->official as $rel => $md5 ) {
					if ( isset( $this->seen_core[ $rel ] ) || in_array( $rel, [ 'readme.html', 'license.txt', 'wp-config-sample.php' ], true ) || file_exists( $this->root . '/' . $rel ) ) {
						continue;
					}
					if ( $this->excluded( $rel ) ) {
						++$this->counts['excluded']; // Missing, but the owner left it out.
					} else {
						$this->own_finding( 'OS-CORE-MISSING', $rel, [] );
					}
				}
				foreach ( $this->linked as $dir ) {
					foreach ( $this->official as $rel => $md5 ) {
						if ( str_starts_with( $rel, $dir . '/' ) ) {
							$this->miss( $dir, 'link' ); // WordPress loads its files through this link, and they were compared at no place.
							break;
						}
					}
				}
				$core['checked'] = $this->compared;
			}
			return $this->report( $own, $core, $version );
		}

		private function options( array $args ): void {
			$flags = [ 'online', 'no-core', 'json', 'quiet', 'print-manifest', 'help' ];
			while ( $args ) {
				$a = (string) array_shift( $args );
				if ( '-h' === $a ) {
					$a = '--help';
				}
				if ( ! preg_match( '/^--([a-z-]+)(?:=(.*))?$/s', $a, $m ) || ! array_key_exists( $m[1], $this->o ) ) {
					throw new \RuntimeException( "Unknown option: $a. See --help." ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Text for a terminal, not a web page.
				}
				if ( in_array( $m[1], $flags, true ) ) {
					isset( $m[2] ) && throw new \RuntimeException( "--$m[1] takes no value." ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Text for a terminal, not a web page.
					$this->o[ $m[1] ] = true;
					continue;
				}
				$v = $m[2] ?? array_shift( $args );
				if ( null === $v || '' === $v ) {
					throw new \RuntimeException( "--$m[1] needs a value." ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Text for a terminal, not a web page.
				}
				if ( 'exclude' === $m[1] ) {
					$this->o['exclude'] = array_merge( $this->o['exclude'], array_values( array_filter( array_map( static fn( $x ) => trim( str_replace( '\\', '/', $x ), " \t/" ), explode( ',', $v ) ) ) ) ); // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
				} else {
					$this->o[ $m[1] ] = $v;
				}
			}
			if ( ( $this->o['online'] ? 1 : 0 ) + ( '' !== $this->o['checksums'] ? 1 : 0 ) + ( $this->o['no-core'] ? 1 : 0 ) > 1 ) {
				throw new \RuntimeException( 'Use only one of --online, --checksums and --no-core.' );
			}
		}

		private function number( string $name, int $min, int $max ): int {
			$v = $this->o[ $name ];
			if ( ! preg_match( '/^\d{1,7}$/', $v ) || (int) $v < $min || (int) $v > $max ) {
				throw new \RuntimeException( "--$name must be a number from $min to $max." ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Text for a terminal, not a web page.
			}
			return (int) $v;
		}

		private function since( string $v ): int {
			if ( preg_match( '/^(\d{1,4})([hd])$/', $v, $m ) ) {
				return time() - (int) $m[1] * ( 'h' === $m[2] ? 3600 : 86400 );
			}
			$t = preg_match( '/^\d{4}-\d\d-\d\d$/', $v ) ? strtotime( $v . ' 00:00:00 UTC' ) : false;
			return false !== $t ? $t : throw new \RuntimeException( '--since must look like 24h, 7d or 2026-12-01.' );
		}

		private function root(): string {
			$paths = '' !== $this->o['path'] ? [ $this->o['path'] ] : [ dirname( __DIR__, 4 ), (string) getcwd() ];
			foreach ( $paths as $p ) {
				$real = realpath( $p );
				if ( $real && is_file( $real . '/wp-includes/version.php' ) ) {
					return rtrim( str_replace( '\\', '/', $real ), '/' );
				}
			}
			throw new \RuntimeException( '' !== $this->o['path'] ? "There is no WordPress in {$this->o['path']}." : 'No WordPress found. Give its folder with --path=FOLDER.' ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Text for a terminal, not a web page.
		}

		/** Hashes of the files of this copy of ALASTOR that belong in the plugin. */
		private function hash_own(): array {
			$out  = [];
			$todo = [ '' ];
			while ( null !== ( $dir = array_pop( $todo ) ) ) {
				foreach ( scandir( ALASTOR_DIR . $dir ) ?: [] as $name ) {
					$rel = $dir . $name;
					if ( str_starts_with( $name, '.' ) || preg_match( '~^(?:node_modules|vendor|tests|admin/src)$~', $rel ) || self::LIST === $rel ) {
						continue;
					}
					if ( is_dir( ALASTOR_DIR . $rel ) ) {
						$todo[] = $rel . '/';
					} elseif ( preg_match( '~\.(?:php|json|js|css|dat|txt|md|svg|htaccess)$|/LICENSE$~', $rel ) && ! preg_match( '~^(?:composer|package|package-lock)\.json$|^webpack\.config\.js$~', $rel ) ) {
						$out[ $rel ] = hash_file( 'sha256', ALASTOR_DIR . $rel );
					}
				}
			}
			ksort( $out );
			return $out;
		}

		/** Compares the parts of this scan with the file list, before any of them is loaded. */
		private function check_own(): array {
			$file = '' !== $this->o['manifest'] ? $this->o['manifest'] : ALASTOR_DIR . self::LIST;
			$text = is_file( $file ) && filesize( $file ) < 5242880 ? (string) file_get_contents( $file ) : '';
			$json = json_decode( $text, true, 8 );
			if ( ! is_array( $json ) || 1 !== ( $json['schema'] ?? 0 ) || ! is_array( $json['files'] ?? null ) || ! $json['files'] ) {
				if ( '' !== $this->o['manifest'] ) {
					throw new \RuntimeException( 'The file given with --manifest is not an ALASTOR file list.' );
				}
				$this->warnings[] = 'The file list of ALASTOR is missing or damaged, so the scan could not check its own files. Use a fresh download.';
				return [ 'state' => 'unchecked', 'files' => [], 'list_sha256' => '', 'version' => '' ];
			}
			$this->own = array_filter( $json['files'], static fn( $h, $p ) => is_string( $h ) && is_string( $p ) && preg_match( '/^[a-f0-9]{64}$/', $h ) && ! str_contains( $p, '..' ), ARRAY_FILTER_USE_BOTH );
			$bad       = [];
			$here      = array_merge( array_map( static fn( $p ) => substr( str_replace( '\\', '/', $p ), strlen( ALASTOR_DIR ) ), array_merge( glob( ALASTOR_DIR . 'includes/Scanner/rules/*.json' ) ?: [], glob( ALASTOR_DIR . 'includes/Detection/*.php' ) ?: [] ) ), array_filter( array_keys( $this->own ), static fn( $p ) => (bool) preg_match( self::PARTS, $p ) ), [ 'tools/alastor-scan.php', 'includes/Core/Rules.php', 'includes/Core/Redact.php', 'includes/OutsideScan/Kinds.php' ] );
			foreach ( array_unique( $here ) as $p ) {
				if ( ! is_file( ALASTOR_DIR . $p ) || ( $this->own[ $p ] ?? '' ) !== hash_file( 'sha256', ALASTOR_DIR . $p ) ) {
					$bad[] = $p;
				}
			}
			if ( $bad ) {
				$this->warnings[] = 'These parts of the scan differ from the file list, so do not trust this result: ' . implode( ', ', $bad ) . '. Run the scan from a fresh download.';
			}
			return [ 'state' => $bad ? 'changed' : 'ok', 'files' => $bad, 'list_sha256' => hash( 'sha256', $text ), 'version' => (string) ( is_string( $json['version'] ?? null ) ? $json['version'] : '' ) ];
		}

		/** Compares the ALASTOR inside the site with the file list, if it is the same version. */
		private function site_copy( array &$own ): void {
			$dir         = $this->root . '/wp-content/plugins/alastor';
			$own['site'] = 'none';
			if ( ! $this->own || ! is_file( $dir . '/alastor.php' ) ) {
				return;
			}
			$head = (string) file_get_contents( $dir . '/alastor.php', false, null, 0, 4096 );
			if ( ! preg_match( '/^\s*\*\s*Version:\s*(\S+)/m', $head, $m ) || $m[1] !== $own['version'] ) {
				$own['site']      = 'other_version';
				$this->warnings[] = 'The ALASTOR inside the site is another version than this scan, so its files were not compared with the file list.';
				return;
			}
			$own['site'] = 'compared';
			foreach ( $this->own as $p => $hash ) {
				if ( ! is_file( "$dir/$p" ) || hash_file( 'sha256', "$dir/$p" ) !== $hash ) {
					$this->own_finding( 'OS-ALASTOR-CHANGED', 'wp-content/plugins/alastor/' . $p, [ 'now' => is_file( "$dir/$p" ) ? 'different' : 'missing' ] );
				}
			}
		}

		/** Version and language, read as text. The file is not run. @return string[] */
		private function wordpress(): array {
			$text = (string) file_get_contents( $this->root . '/wp-includes/version.php', false, null, 0, 65536 );
			$v    = preg_match( '/^\s*\$wp_version\s*=\s*[\x27"]([0-9][0-9A-Za-z.+-]{0,30})[\x27"]\s*;/m', $text, $m ) ? $m[1] : '';
			$l    = preg_match( '/^\s*\$wp_local_package\s*=\s*[\x27"]([a-z]{2,3}(?:_[A-Za-z0-9]+)*)[\x27"]\s*;/m', $text, $m ) ? $m[1] : 'en_US';
			return [ $v, $l ];
		}

		/** Parts of the site that WordPress loads from another place than this folder. They were not read, so they count as not checked. */
		private function elsewhere(): void {
			$config = $this->root . '/wp-config.php';
			if ( ! is_file( $config ) ) {
				$this->miss( 'wp-config.php', 'outside' );
				$this->warnings[] = 'There is no wp-config.php in the WordPress folder. WordPress also uses one from the folder above, which this scan does not read. Look at that file yourself.';
				return;
			}
			$text  = (string) @php_strip_whitespace( $config ); // Reads it without comments and does not run it.
			$start = '(?:(?<base>__DIR__|dirname\s*\(\s*__FILE__\s*\)|ABSPATH)\s*\.\s*)?';
			preg_match_all( '~define\s*\(\s*([\x27"])(?<name>WP_CONTENT_DIR|WP_PLUGIN_DIR|WPMU_PLUGIN_DIR)\1\s*,\s*(?:' . $start . '([\x27"])(?<dir>[^\x27"$\\\\]*)\4\s*\)|)~i', $text, $all, PREG_SET_ORDER );
			foreach ( $all as $m ) {
				$dir  = $m['dir'] ?? '';
				$real = '' === $dir ? false : @realpath( '' !== ( $m['base'] ?? '' ) ? $this->root . '/' . ltrim( $dir, '/' ) : $dir );
				if ( ! $real || ! \Alastor\OutsideScan\Kinds::inside( str_replace( '\\', '/', $real ), $this->root, '\\' === DIRECTORY_SEPARATOR ) ) {
					$this->miss( 'wp-config.php', 'outside' );
					$this->warnings[] = "wp-config.php sets {$m['name']}. That folder is outside the WordPress folder or its place could not be read, so it was not checked.";
				}
			}
			if ( ! $all && ! is_dir( $this->root . '/wp-content' ) ) {
				$this->miss( 'wp-content', 'outside' );
			}
		}

		private function load_core( string $version, string $locale ): array {
			$no = static fn( string $why ) => [ 'state' => 'not_compared', 'source' => '', 'why' => $why, 'checked' => 0 ];
			if ( $this->o['no-core'] ) {
				return [ 'state' => 'skipped' ] + $no( 'You used --no-core.' );
			}
			if ( '' !== $this->o['checksums'] ) {
				$file = $this->o['checksums'];
				if ( ! is_file( $file ) || filesize( $file ) > 5242880 ) {
					throw new \RuntimeException( 'The file given with --checksums cannot be read.' );
				}
				$sums = $this->sums( (string) file_get_contents( $file ), $version );
				$sums || throw new \RuntimeException( 'The file given with --checksums is not a checksum file from api.wordpress.org.' );
				$source = 'file';
			} elseif ( $this->o['online'] ) {
				if ( '' === $version ) {
					return $no( 'The WordPress version could not be read.' );
				}
				$sums   = [];
				$source = 'api.wordpress.org';
				foreach ( array_unique( [ $locale, 'en_US' ] ) as $l ) {
					$answer = $this->fetch( 'https://api.wordpress.org/core/checksums/1.0/?' . http_build_query( [ 'version' => $version, 'locale' => $l ] ) );
					if ( null === $answer ) {
						return $no( 'api.wordpress.org could not be reached over a checked connection.' );
					}
					$sums = $this->sums( $answer, $version );
					if ( $sums ) {
						$sums = $l === $locale ? $sums : array_fill_keys( self::EDITION, '' ) + $sums; // Empty: known, but not comparable.
						break;
					}
				}
				if ( ! $sums ) {
					return $no( "WordPress.org has no checksums for version $version." );
				}
			} else {
				return $no( 'Add --online, or --checksums=FILE.' );
			}
			$this->official = $sums;
			return [ 'state' => 'compared', 'source' => $source, 'why' => '', 'checked' => 0 ];
		}

		private function sums( string $text, string $version ): array {
			$json = json_decode( $text, true, 8 );
			$sums = is_array( $json ) ? ( $json['checksums'] ?? null ) : null;
			$sums = is_array( $sums ) && is_array( $sums[ $version ] ?? null ) ? $sums[ $version ] : $sums;
			$out  = [];
			foreach ( is_array( $sums ) ? $sums : [] as $p => $h ) {
				if ( is_string( $h ) && preg_match( '/^[a-f0-9]{32}$/', $h ) && ! preg_match( '~(?:^|/)\.\.(?:/|$)|^/|\\\\|^wp-content/~', (string) $p ) ) {
					$out[ $p ] = $h;
				}
			}
			return isset( $out['wp-includes/version.php'] ) ? $out : [];
		}

		private function fetch( string $url ): ?string {
			if ( function_exists( 'curl_init' ) ) {
				$c   = curl_init( $url ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_init -- This command-line file runs without WordPress.
				$opt = [ CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 30, CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2, CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_USERAGENT => 'ALASTOR outside scan', CURLOPT_NOPROGRESS => false, CURLOPT_XFERINFOFUNCTION => static fn( $h, $size, $now ) => $now > 5242880 ? 1 : 0 ];
				if ( '\\' === DIRECTORY_SEPARATOR && defined( 'CURLSSLOPT_NATIVE_CA' ) ) {
					$opt[ CURLOPT_SSL_OPTIONS ] = CURLSSLOPT_NATIVE_CA;
				}
				curl_setopt_array( $c, $opt ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt_array -- This command-line file runs without WordPress.
				$text = curl_exec( $c ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_exec -- This command-line file runs without WordPress.
				$ok   = is_string( $text ) && 200 === curl_getinfo( $c, CURLINFO_RESPONSE_CODE ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_getinfo -- This command-line file runs without WordPress.
				curl_close( $c ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_close -- This command-line file runs without WordPress.
				return $ok ? $text : null;
			}
			if ( ! extension_loaded( 'openssl' ) || ! ini_get( 'allow_url_fopen' ) ) {
				return null;
			}
			$text = @file_get_contents( $url, false, stream_context_create( [ 'http' => [ 'timeout' => 30, 'user_agent' => 'ALASTOR outside scan', 'follow_location' => 0 ], 'ssl' => [ 'verify_peer' => true, 'verify_peer_name' => true ] ] ), 0, 5242880 );
			return is_string( $text ) ? $text : null;
		}

		private function excluded( string $rel ): bool {
			foreach ( $this->o['exclude'] as $p ) {
				$re = strtr( preg_quote( $p, '~' ), [ '\*\*' => '.*', '\*' => '[^/]*', '\?' => '[^/]' ] );
				if ( preg_match( '~^' . $re . '(?:/|$)~s', $rel ) ) {
					return true;
				}
			}
			return false;
		}

		/** Every file below the site folder. Links are not followed. @return \Generator<array{0:string,1:string}> */
		private function walk(): \Generator {
			$todo = [ [ '', 0 ] ];
			while ( $todo ) {
				[ $dir, $depth ] = array_pop( $todo );
				$h = @opendir( $this->root . '/' . $dir );
				if ( ! $h ) {
					$this->miss( '' === $dir ? '.' : rtrim( $dir, '/' ), 'unreadable' );
					continue;
				}
				while ( false !== ( $name = readdir( $h ) ) ) {
					if ( '.' === $name || '..' === $name ) {
						continue;
					}
					$rel  = $dir . $name;
					$path = $this->root . '/' . $rel;
					if ( $this->excluded( $rel ) ) {
						$this->count_only || ++$this->counts['excluded'];
						continue;
					}
					$is_dir = is_dir( $path );
					$real   = ( is_link( $path ) || ( $is_dir && '\\' === DIRECTORY_SEPARATOR ) ) ? realpath( $path ) : null;
					$real   = is_string( $real ) ? str_replace( '\\', '/', $real ) : $real;
					if ( is_link( $path ) || false === $real || ( is_string( $real ) && 0 !== strcasecmp( $real, $path ) ) ) {
						if ( ! $this->count_only ) {
							++$this->counts['links'];
							if ( ! is_string( $real ) || ! \Alastor\OutsideScan\Kinds::inside( $real, $this->root, '\\' === DIRECTORY_SEPARATOR ) ) {
								$this->miss( $rel, 'link' ); // Leads out of the site. A folder inside the site is read at its own place.
								continue;
							}
							$is_dir && $this->linked[] = $rel;
						}
						if ( ! $is_dir && is_string( $real ) && is_file( $path ) && \Alastor\OutsideScan\Kinds::inside( $real, $this->root, '\\' === DIRECTORY_SEPARATOR ) ) {
							yield [ $path, $rel ]; // Under this name it can be another kind of file, or stand in for a WordPress file.
						}
						continue;
					}
					if ( $is_dir ) {
						if ( $depth >= self::DEPTH ) {
							$this->miss( $rel, 'too_deep' );
						} else {
							$todo[] = [ $rel . '/', $depth + 1 ];
						}
					} elseif ( is_file( $path ) ) {
						yield [ $path, $rel ];
					} else {
						$this->miss( $rel, file_exists( $path ) ? 'special' : 'unreadable' );
					}
				}
				closedir( $h );
			}
		}

		private function file( string $path, string $rel ): void {
			clearstatcache( true, $path );
			$stat = @stat( $path );
			if ( ! $stat ) {
				$this->miss( $rel, 'gone' );
				return;
			}
			$kind = \Alastor\Detection\Engine::kind( $rel );
			$code = in_array( $kind, [ 'php', 'js', 'htaccess', 'ini' ], true );
			$time = max( $stat['mtime'], $stat['ctime'] );
			$info = [ 'path' => $rel, 'size' => $stat['size'], 'changed' => $time ];
			if ( $code && $time >= $this->since ) {
				$this->list( 'recent', $info );
			}
			if ( preg_match( '~^wp-content/([^/]+)$~', $rel, $m ) && in_array( strtolower( $m[1] ), self::DROP_INS, true ) ) {
				$this->list( 'drop_ins', $info );
			} elseif ( 'php' === $kind && str_starts_with( $rel, 'wp-content/mu-plugins/' ) ) {
				$this->list( 'must_use', $info );
			}
			$core = $this->official[ $rel ] ?? null;
			if ( null !== $core ) {
				$this->seen_core[ $rel ] = true;
			} elseif ( $this->official && preg_match( '~^(?:wp-admin|wp-includes)/|^[^/]+\.php$~', $rel ) && 'wp-config.php' !== $rel ) {
				$this->own_finding( 'OS-CORE-UNKNOWN', $rel, [ 'modified' => gmdate( 'Y-m-d H:i:s', $stat['mtime'] ) . ' UTC', 'size' => $stat['size'] ] );
			}
			$whole = $code || 'text' === $kind || 'html' === $kind || 'svg' === $kind;
			$max   = $this->number( 'max-size', 1, 64 ) * 1048576;
			if ( $stat['size'] > $max && null !== $core && '' !== $core && @md5_file( $path ) === $core ) {
				++$this->compared;
				++$this->counts['read'];
				++$this->counts['verified'];
				$this->counts['bytes'] += $stat['size'];
				return;
			}
			if ( $stat['size'] > $max ) {
				$code ? $this->miss( $rel, 'too_large' ) : $this->parts( $path, $rel, $stat, $kind );
				return;
			}
			$text = is_readable( $path ) ? @file_get_contents( $path ) : false;
			if ( false === $text || ( $whole && strlen( $text ) < $stat['size'] ) ) {
				$this->miss( $rel, 'unreadable' );
				return;
			}
			++$this->counts['read'];
			$this->counts['bytes'] += strlen( $text );
			if ( null !== $core && '' !== $core ) {
				++$this->compared;
				if ( md5( $text ) === $core ) {
					++$this->counts['verified'];
					return;
				}
				$this->own_finding( 'OS-CORE-CHANGED', $rel, [ 'sha256' => hash( 'sha256', $text ), 'modified' => gmdate( 'Y-m-d H:i:s', $stat['mtime'] ) . ' UTC' ] );
			}
			$sha = hash( 'sha256', $text );
			if ( str_starts_with( $rel, 'wp-content/plugins/' ) && in_array( $sha, $this->own, true ) ) {
				++$this->counts['own']; // Known by its content, never by its name.
				return;
			}
			if ( 'php' === $kind && preg_match( '~(?:^|/)uploads/~', $rel ) && \Alastor\Detection\PhpCode::has_code( $text ) ) {
				$this->list( 'uploads_php', $info );
			}
			$this->hits( $this->engine->file( $rel, $text ), $rel, [ 'sha256' => $sha, 'size' => $stat['size'], 'modified' => gmdate( 'Y-m-d H:i:s', $stat['mtime'] ) . ' UTC' ] );
			if ( $this->engine->partial || $this->engine->gave_up ) {
				$this->miss( $rel, 'partial' );
			}
		}

		/** Reads a large picture, video, archive or text in overlapping parts. */
		private function parts( string $path, string $rel, array $stat, string $kind ): void {
			$h = is_readable( $path ) ? @fopen( $path, 'rb' ) : false; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- This command-line file runs without WordPress.
			if ( ! $h ) {
				$this->miss( $rel, 'unreadable' );
				return;
			}
			$keep = '';
			$hits = [];
			$part = false;
			$hash = hash_init( 'sha256' );
			for ( $first = true; ! feof( $h ); $first = false ) {
				$new = fread( $h, self::CHUNK ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- This command-line file runs without WordPress.
				if ( false === $new || microtime( true ) > $this->until ) {
					$this->miss( $rel, false === $new ? 'unreadable' : 'time' );
					fclose( $h ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- This command-line file runs without WordPress.
					$this->hits( array_values( $hits ), $rel, [ 'size' => $stat['size'] ] );
					return;
				}
				hash_update( $hash, $new );
				$this->counts['bytes'] += strlen( $new );
				foreach ( $first ? $this->engine->file( $rel, $new ) : $this->engine->text( $keep . $new, $kind, $rel ) as $hit ) {
					unset( $hit['evidence']['line'] ); // Counted within one part only.
					$hits[ $hit['rule_id'] ] ??= $hit;
				}
				$part = $part || $this->engine->partial || $this->engine->gave_up;
				$keep = substr( $new, - self::OVERLAP );
			}
			fclose( $h ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- This command-line file runs without WordPress.
			++$this->counts['read'];
			$this->hits( array_values( $hits ), $rel, [ 'sha256' => hash_final( $hash ), 'size' => $stat['size'] ] );
			$part && $this->miss( $rel, 'partial' );
		}

		private function hits( array $hits, string $rel, array $facts ): void {
			foreach ( $hits as $h ) {
				unset( $h['evidence']['also'] ); // Nothing shows it, and it could make the result too large to import.
				$this->add( array_intersect_key( $h, array_flip( [ 'rule_id', 'rule_version', 'title', 'severity', 'confidence', 'reason' ] ) ) + [ 'object' => $rel, 'evidence' => $h['evidence'] + $facts ] );
			}
		}

		private function own_finding( string $id, string $rel, array $evidence ): void {
			$k = \Alastor\OutsideScan\Kinds::all()[ $id ];
			$this->add( [ 'rule_id' => $id, 'rule_version' => '1', 'title' => $k['title'], 'severity' => $k['severity'], 'confidence' => $k['confidence'], 'reason' => $k['reason'], 'object' => $rel, 'evidence' => $evidence ] );
		}

		private function add( array $f ): void {
			++$this->found;
			$f['object']      = \Alastor\OutsideScan\Kinds::name( $f['object'] );
			$this->findings[] = $f;
			if ( count( $this->findings ) >= 2 * \Alastor\OutsideScan\Kinds::MAX ) {
				$this->gravest();
			}
		}

		/** Keeps the most serious findings, so that a flood of small ones cannot push a grave one out. */
		private function gravest(): void {
			$rank = \Alastor\Core\Findings::SEVERITIES;
			usort( $this->findings, static fn( $a, $b ) => $rank[ $b['severity'] ] <=> $rank[ $a['severity'] ] ?: strcmp( $a['object'], $b['object'] ) );
			$this->findings = array_slice( $this->findings, 0, \Alastor\OutsideScan\Kinds::MAX );
		}

		private function list( string $list, array $info ): void {
			++$this->list_totals[ $list ];
			$this->lists[ $list ][] = [ 'path' => \Alastor\OutsideScan\Kinds::name( $info['path'] ) ] + $info;
			if ( count( $this->lists[ $list ] ) > 2 * \Alastor\OutsideScan\Kinds::LISTED ) {
				$this->trim( $list );
			}
		}

		/** Keeps the newest entries of a list. */
		private function trim( string $list ): void {
			usort( $this->lists[ $list ], static fn( $a, $b ) => $b['changed'] <=> $a['changed'] );
			$this->lists[ $list ] = array_slice( $this->lists[ $list ], 0, \Alastor\OutsideScan\Kinds::LISTED );
		}

		private function miss( string $rel, string $why ): void {
			if ( $this->count_only ) {
				return;
			}
			++$this->unread['total'];
			$this->unread['reasons'][ $why ] = 1 + ( $this->unread['reasons'][ $why ] ?? 0 );
			if ( count( $this->unread['examples'] ) < 100 ) {
				$this->unread['examples'][] = [ 'path' => \Alastor\OutsideScan\Kinds::name( $rel ), 'reason' => $why ];
			}
		}

		/** Same form as in ALASTOR: bytes that are not UTF-8 as %80 to %FF. */
		private static function name( string $n ): string {
			$n = (string) preg_replace( '/%(?=25|[89A-F][0-9A-F])/', '%25', $n );
			if ( mb_check_encoding( $n, 'UTF-8' ) ) {
				return $n;
			}
			return (string) preg_replace_callback( '/[\x80-\xFF]/', static fn( $m ) => sprintf( '%%%02X', ord( $m[0] ) ), $n );
		}

		/** Text for the screen: a file name must not be able to steer the terminal. */
		private static function show( string $s ): string {
			return (string) preg_replace( '/[\x00-\x1F\x7F]|\xC2[\x80-\x9F]/', '?', $s );
		}

		private function report( array $own, array $core, string $version ): int {
			$this->gravest();
			foreach ( array_keys( $this->lists ) as $l ) {
				$this->trim( $l );
			}
			ksort( $this->unread['reasons'] );
			// What the owner left out was not checked either.
			$complete = 0 === $this->unread['total'] && 0 === $this->counts['excluded'] && 'ok' === $own['state'] && 'compared' === $core['state'] && $this->found <= count( $this->findings );
			$exit     = $this->found ? 1 : ( $complete ? 0 : 2 );
			if ( $this->o['json'] ) {
				echo json_encode( [
					'format'         => \Alastor\OutsideScan\Kinds::FORMAT,
					'schema'         => \Alastor\OutsideScan\Kinds::SCHEMA,
					'tool'           => self::VERSION,
					'started'        => (int) $this->begin,
					'finished'       => time(),
					'path'           => self::name( $this->root ),
					'wordpress'      => $version,
					'complete'       => $complete,
					'exit'           => $exit,
					'own'            => $own,
					'core'           => $core,
					'rules'          => \Alastor\Core\Rules::versions( 'scanner' ),
					'exclude'        => array_map( [ self::class, 'name' ], $this->o['exclude'] ), // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
					'since'          => $this->since,
					'counts'         => $this->counts,
					'unread'         => $this->unread,
					'warnings'       => $this->warnings,
					'findings_total' => $this->found,
					'findings'       => $this->findings,
					'lists'          => $this->lists,
					'list_totals'    => $this->list_totals,
				], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR ), "\n";
				return $exit;
			}
			$n   = static fn( int $x ) => number_format( $x );
			$out = [ 'ALASTOR outside scan ' . self::VERSION, 'Site: ' . $this->root . ( '' !== $version ? "  (WordPress $version)" : '' ), '' ];
			foreach ( $this->warnings as $w ) {
				$out[] = 'WARNING: ' . $w;
			}
			$this->warnings && $out[] = '';
			$out[] = 'ALASTOR itself: ' . [ 'ok' => 'the parts of this scan match the file list', 'changed' => 'CHANGED, see the warning', 'unchecked' => 'not checked' ][ $own['state'] ] . ( '' !== $own['list_sha256'] ? "\n  SHA-256 of the file list: {$own['list_sha256']}" : '' );
			$out[] = 'WordPress files: ' . ( 'compared' === $core['state'] ? $n( $core['checked'] ) . ' compared with the official checksums (' . $core['source'] . ')' : 'NOT COMPARED. ' . $core['why'] );
			$out[] = 'Files: ' . $n( $this->counts['listed'] ) . ' listed, ' . $n( $this->counts['read'] ) . ' read, ' . $n( $this->unread['total'] ) . ' not completely checked' . ( $this->counts['excluded'] ? ', ' . $n( $this->counts['excluded'] ) . ' left out by you' : '' );
			$out[] = '';
			$out[] = $this->found ? $n( $this->found ) . ( 1 === $this->found ? ' FINDING' : ' FINDINGS' ) : 'NO FINDINGS in what was checked';
			foreach ( $this->findings as $f ) {
				$line  = $f['evidence']['line'] ?? 0;
				$out[] = '';
				$out[] = '[' . strtoupper( $f['severity'] ) . '] ' . $f['title'] . '  (' . $f['rule_id'] . ')';
				$out[] = '  ' . $f['object'] . ( $line ? ':' . $line : '' );
				$out[] = '  ' . $f['reason'];
				if ( ! empty( $f['evidence']['code'] ) ) {
					$out[] = '  > ' . mb_substr( self::show( (string) $f['evidence']['code'] ), 0, 160 );
				}
			}
			if ( $this->found > count( $this->findings ) ) {
				$out[] = '  Only the ' . $n( count( $this->findings ) ) . ' most serious are shown.';
			}
			foreach ( [ 'must_use' => 'Must-use plugins (always run, cannot be switched off in WordPress)', 'drop_ins' => 'Drop-ins (replace parts of WordPress)', 'uploads_php' => 'PHP files with code in uploads', 'recent' => 'Program files changed since ' . gmdate( 'Y-m-d H:i', $this->since ) . ' UTC' ] as $l => $title ) {
				$out[] = '';
				$out[] = $title . ': ' . ( $this->list_totals[ $l ] ? $n( $this->list_totals[ $l ] ) : 'none' );
				foreach ( array_slice( $this->lists[ $l ], 0, 30 ) as $f ) {
					$out[] = '  ' . gmdate( 'Y-m-d H:i', $f['changed'] ) . '  ' . $f['path'];
				}
				$this->list_totals[ $l ] > 30 && $out[] = '  ... and ' . $n( $this->list_totals[ $l ] - 30 ) . ' more';
			}
			if ( $this->unread['total'] ) {
				$words = [ 'unreadable' => 'could not be opened', 'too_large' => 'program file larger than --max-size', 'partial' => 'only partly analysed', 'link' => 'reached only through a link', 'gone' => 'disappeared during the scan', 'time' => 'time limit reached', 'special' => 'not a normal file', 'too_deep' => 'folder too deep', 'error' => 'error while checking', 'outside' => 'lies outside the WordPress folder' ];
				$out[] = '';
				$out[] = 'NOT COMPLETELY CHECKED: ' . $n( $this->unread['total'] );
				foreach ( $this->unread['reasons'] as $why => $x ) {
					$out[] = '  ' . $n( $x ) . '  ' . $words[ $why ];
				}
				foreach ( array_slice( $this->unread['examples'], 0, 20 ) as $x ) {
					$out[] = '    ' . $x['path'] . '  (' . $words[ $x['reason'] ] . ')';
				}
			}
			$gaps  = array_keys( array_filter( [
				'files were left out with --exclude'               => $this->counts['excluded'] > 0,
				'WordPress files were not compared with checksums' => 'compared' !== $core['state'],
				'some files could not be checked completely'       => $this->unread['total'] > 0,
				'the scan could not confirm its own files'         => 'ok' !== $own['state'],
			] ) );
			$out[] = '';
			$out[] = [ 'Result: everything was checked and nothing was found. This does not prove that the site is clean: the database was not read, and new malware can be unknown.', 'Result: something was found. Look at each entry. A finding is a reason to look, not proof.', 'Result: nothing was found, but not everything was checked: ' . implode( ', ', $gaps ) . '. This is not an all-clear.' ][ $exit ];
			echo implode( "\n", array_map( static fn( $l ) => implode( "\n", array_map( [ self::class, 'show' ], explode( "\n", $l ) ) ), $out ) ), "\n"; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Text for a terminal, not a web page.
			return $exit;
		}
	}

	ini_set( 'display_errors', 'stderr' ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged, PluginCheck.CodeAnalysis.PHPErrorReporting.IniDirectiveDisplay_errors -- This command-line file runs without WordPress.
	error_reporting( E_ALL & ~E_DEPRECATED ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.prevent_path_disclosure_error_reporting, PluginCheck.CodeAnalysis.PHPErrorReporting.DirectErrorReportingCall -- This command-line file runs without WordPress.
	register_shutdown_function( static function () {
		$e = error_get_last();
		if ( $e && in_array( $e['type'], [ E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_RECOVERABLE_ERROR ], true ) ) {
			fwrite( STDERR, "The scan stopped early and has no result. If memory ran out, use --memory=512.\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- This command-line file runs without WordPress.
			exit( 2 );
		}
	} );
	try {
		$alastor_exit = ( new Alastor_Outside_Scan() )->run( $_SERVER['argv'] ?? [] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
	} catch ( \Throwable $e ) {
		fwrite( STDERR, 'Error: ' . preg_replace( '/[\x00-\x1F\x7F]/', '?', $e->getMessage() ) . "\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- This command-line file runs without WordPress.
		$alastor_exit = 2;
	}
	exit( $alastor_exit ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Text for a terminal, not a web page.
}
