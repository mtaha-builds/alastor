<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Finds the modules, starts them and keeps the site running when one is broken.
 */
final class Plugin {

	public const CAP     = 'alastor_manage';
	private const FAULTS = 'alastor_module_faults';
	private const RETRY  = 10 * MINUTE_IN_SECONDS;

	/** @var array<string,Module> */
	private static array $modules = [];
	/** @var array<string,Module> The same by folder. */
	private static array $files = [];
	/** @var array<string,true> Folders of modules that wait for the first use of one of their hooks. */
	private static array $later = [];
	private static ?array $faults = null;
	private static bool $quiet = false;
	/** @var array<string,array{module:string,phase:string,text:string}> */
	private static array $errors = [];
	/** @var string[]|null */
	private static ?array $folders = null;
	private static bool $loaded    = false;
	private static bool $booted    = false;
	private static string $current = '';

	/** Called once from alastor.php. */
	public static function start(): void {
		register_activation_hook( ALASTOR_FILE, [ Lifecycle::class, 'activate' ] );
		register_deactivation_hook( ALASTOR_FILE, [ Lifecycle::class, 'deactivate' ] );
		add_action( 'plugins_loaded', [ self::class, 'boot' ], 0 );
		OnDemand::options();
		// Before the other plugins are loaded, so that an error in one of them is noted too.
		get_option( 'alastor_safe_update_watch' ) && is_file( ALASTOR_DIR . 'includes/SafeUpdate/Errors.php' ) && \Alastor\SafeUpdate\Errors::start();
	}

	/** True on a page for a visitor who is not logged in. Modules that such a page does not need start when they are used, see OnDemand. */
	public static function quiet(): bool {
		return self::$quiet;
	}

	/** Nothing is protected while ALASTOR_DISABLE is set. Settings and reports stay readable. */
	public static function disabled(): bool {
		return defined( 'ALASTOR_DISABLE' ) && ALASTOR_DISABLE;
	}

	public static function firewall_disabled(): bool {
		return self::disabled() || ( defined( 'ALASTOR_FIREWALL_DISABLE' ) && ALASTOR_FIREWALL_DISABLE );
	}

	/** @return array<string,Module> By id. Starts those that still wait. */
	public static function modules(): array {
		self::load();
		array_map( [ self::class, 'wake' ], array_keys( self::$later ) );
		return self::$modules;
	}

	/** One module. Reads only its own files as long as nobody needed the whole list. */
	public static function module( string $id ): ?Module {
		$folder = self::$loaded ? '' : OnDemand::folder( $id );
		return '' !== $folder && in_array( $folder, self::folders(), true ) ? self::one( $folder ) : ( self::modules()[ $id ] ?? null );
	}

	/** Modules that did not start, with the reason. */
	public static function errors(): array {
		return array_values( self::$errors );
	}

	/** Folder names in includes/ that contain a module. */
	public static function folders(): array {
		if ( null === self::$folders ) {
			self::$folders = [];
			foreach ( scandir( ALASTOR_DIR . 'includes' ) ?: [] as $name ) { // glob() would open every folder, on every page.
				if ( 'Core' !== $name && preg_match( '/^[A-Z][A-Za-z0-9]*$/', $name ) && ( isset( OnDemand::LATER[ $name ] ) || is_file( ALASTOR_DIR . "includes/$name/Module.php" ) ) ) {
					self::$folders[] = $name;
				}
			}
			sort( self::$folders );
		}
		return self::$folders;
	}

	/** Id of the module whose code is starting right now. */
	public static function current(): string {
		return self::$current;
	}

	private static function load(): void {
		if ( self::$loaded ) {
			return;
		}
		self::$loaded  = true;
		array_map( [ self::class, 'one' ], self::folders() );
		ksort( self::$files );
		self::$modules = [];
		foreach ( self::$files as $module ) {
			self::$modules[ $module->id() ] = $module;
		}
	}

	/** Reads one module and makes its object. Null when that is not possible; errors() says why. */
	private static function one( string $folder ): ?Module {
		if ( isset( self::$files[ $folder ] ) || isset( self::$errors[ $folder ] ) ) {
			return self::$files[ $folder ] ?? null;
		}
		if ( null === self::$faults ) {
			self::$faults = (array) get_option( self::FAULTS, [] );
			register_shutdown_function( [ self::class, 'on_shutdown' ] );
		}
		$fault = self::$faults[ $folder ] ?? null;
		if ( $fault && self::stamp( $folder ) === $fault['stamp'] && time() < (int) ( $fault['until'] ?? $fault['at'] + self::RETRY ) ) {
			self::$errors[ $folder ] = [ 'module' => $folder, 'phase' => 'start', 'text' => $fault['text'] ];
			return null; // It stopped the whole site a short time ago and its files have not changed.
		}
		$was           = self::$current;
		self::$current = $folder;
		try {
			$class = "Alastor\\$folder\\Module";
			if ( ! class_exists( $class ) || ! is_subclass_of( $class, Module::class ) ) {
				throw new \RuntimeException( "$class is not an ALASTOR module." );
			}
			$module = new $class();
			$id     = $module->id();
			if ( ! preg_match( '/^[a-z][a-z0-9_]{1,39}$/', $id ) || isset( self::$modules[ $id ] ) || isset( Core::sections()[ $id ] ) ) {
				throw new \RuntimeException( "The module id \"$id\" is not valid or already in use." );
			}
			self::$files[ $folder ] = $module;
			self::$modules[ $id ]   = $module;
		} catch ( \Throwable $e ) {
			self::fail( $folder, 'start', $e );
		}
		self::$current = $was;
		return self::$files[ $folder ] ?? null;
	}

	/** Lets one module add its hooks. */
	private static function run( string $folder ): void {
		$module = self::one( $folder );
		if ( ! $module ) {
			return;
		}
		$was           = self::$current;
		self::$current = $module->id();
		try {
			$module->boot();
		} catch ( \Throwable $e ) {
			self::fail( self::$current, 'boot', $e );
		}
		self::$current = $was;
	}

	/** @internal Starts a module that waited. */
	public static function wake( string $folder ): void {
		if ( isset( self::$later[ $folder ] ) ) {
			unset( self::$later[ $folder ] );
			self::run( $folder );
		}
	}

	/** Runs at plugins_loaded. */
	public static function boot(): void {
		if ( self::$booted ) {
			return;
		}
		self::$booted = true;
		add_filter( 'user_has_cap', [ self::class, 'limit_cap' ], 10, 4 );
		add_filter( 'cron_schedules', [ Cron::class, 'schedules' ] ); // phpcs:ignore
		self::texts();
		Recovery::handle(); // Before anything that could block the owner.
		self::$quiet = ! self::disabled() && OnDemand::quiet();
		if ( ! self::$quiet ) {
			self::load();
		}
		foreach ( OnDemand::CORE as $class => $hooks ) { // Here and not in a module: SiteHealth also says when ALASTOR_DISABLE is set.
			self::$quiet ? OnDemand::watch( $hooks, self::once( static fn() => $class::hooks() ) ) : $class::hooks();
		}
		Recovery::hooks();
		foreach ( self::disabled() ? [] : self::folders() as $folder ) {
			if ( self::$quiet && OnDemand::waits( $folder ) ) {
				self::$later[ $folder ] = true;
				OnDemand::watch( OnDemand::hooks( $folder ), static fn() => self::wake( $folder ) );
			} else {
				self::run( $folder );
			}
		}
		Cron::hooks();
		add_action( 'rest_api_init', [ self::class, 'routes' ] );
		if ( is_admin() ) {
			Admin::hooks();
		}
		if ( is_admin() || wp_doing_cron() || 'cli' === PHP_SAPI || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			add_action( 'init', [ Lifecycle::class, 'maybe_upgrade' ], 1 );
		}
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			add_action( 'init', [ Cli::class, 'register' ] );
		}
		do_action( 'alastor_loaded' );
	}

	private static function once( \Closure $code ): \Closure {
		return static function () use ( $code ): void {
			static $done = false;
			if ( ! $done ) {
				$done = true;
				$code();
			}
		};
	}

	/**
	 * ALASTOR starts before WordPress loads translations by itself, so it loads its
	 * own in the site language. If the user has another one, WordPress loads that
	 * from init on.
	 */
	private static function texts(): void {
		$site = get_locale();
		foreach ( "en_US" === $site ? [] : [ WP_LANG_DIR . "/plugins/", ALASTOR_DIR . "languages/" ] as $dir ) {
			if ( load_textdomain( "alastor", $dir . "alastor-$site.mo", $site ) ) {
				break;
			}
		}
		if ( ! isset( $GLOBALS["l10n"]["alastor"] ) ) {
			$GLOBALS["l10n"]["alastor"] = new \NOOP_Translations(); // phpcs:ignore -- says "no translation" instead of asking again too early.
		}
		add_action( "init", static function () use ( $site ): void {
			if ( determine_locale() !== $site ) {
				unload_textdomain( "alastor", true );
			}
		}, 0 );
	}

	public static function routes(): void {
		$rest = new Rest();
		( new Routes() )->register( $rest );
		foreach ( self::modules() as $id => $module ) {
			self::guard( $id . ' routes', static fn() => $module->routes( $rest ), null );
		}
	}

	/** Runs code of a module; an error is recorded and the default returned. */
	public static function guard( string $where, callable $code, mixed $default ): mixed {
		try {
			return $code();
		} catch ( \Throwable $e ) {
			ErrorLog::add( $where, $e );
			return $default;
		}
	}

	/** On multisite only super admins manage ALASTOR, whatever a site's roles say. */
	public static function limit_cap( array $all, array $caps, array $args, \WP_User $user ): array {
		if ( is_multisite() && ! empty( $all[ self::CAP ] ) && ! is_super_admin( $user->ID ) ) {
			unset( $all[ self::CAP ] );
		}
		return $all;
	}

	/** Lets modules that were skipped after a fatal error start again. */
	public static function clear_faults(): void {
		delete_option( self::FAULTS );
	}

	/** @internal True for an error in the code itself. Too little memory or time comes from the request or the server, so it must never switch a module off. */
	public static function is_code_error( array $error ): bool {
		return in_array( $error['type'], [ E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR ], true )
			&& ! preg_match( '/^(Allowed memory size|Out of memory|Maximum execution time)/i', $error['message'] );
	}

	/** @internal A fatal error that cannot be caught (for example a wrong method signature) skips the module for a while, then it is tried again. */
	public static function on_shutdown(): void {
		$error = error_get_last();
		if ( '' === self::$current || ! $error || ! in_array( $error['type'], [ E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR ], true ) ) {
			return;
		}
		if ( ! self::is_code_error( $error ) ) {
			ErrorLog::add( self::$current . ' start', $error['message'] );
			return;
		}
		$folder = self::$current;
		foreach ( self::folders() as $name ) {
			if ( isset( self::$modules[ $folder ] ) && get_class( self::$modules[ $folder ] ) === "Alastor\\$name\\Module" ) {
				$folder = $name;
			}
		}
		$faults            = (array) get_option( self::FAULTS, [] );
		$text              = Redact::paths( $error['message'] . ' (' . basename( $error['file'] ) . ':' . $error['line'] . ')' );
		$stamp             = self::stamp( $folder );
		$old               = $faults[ $folder ] ?? null;
		$count             = $old && $old['stamp'] === $stamp ? min( 8, (int) ( $old['count'] ?? 1 ) + 1 ) : 1;
		// 10 minutes, then twice as long each time, at most a day.
		$faults[ $folder ] = [ 'stamp' => $stamp, 'text' => Db::text( $text, 600 ), 'at' => time(), 'count' => $count, 'until' => time() + min( DAY_IN_SECONDS, self::RETRY * 2 ** ( $count - 1 ) ) ];
		update_option( self::FAULTS, $faults, true );
		ErrorLog::add( $folder . ' start', $text );
		try {
			if ( ! has_action( 'alastor_event', [ Notifier::class, 'on_event' ] ) ) {
				add_action( 'alastor_event', [ Notifier::class, 'on_event' ] ); // It stopped before the notifier was ready.
			}
			Audit::log( 'module.stopped', $folder, 'failed', [ 'error' => $text ], 'critical' );
		} catch ( \Throwable $e ) {
			ErrorLog::add( 'audit', $e );
		}
	}

	private static function fail( string $name, string $phase, \Throwable $e ): void {
		self::$errors[ $name ] = [
			'module' => $name,
			'phase'  => $phase,
			'text'   => Redact::paths( $e->getMessage() . ' (' . basename( $e->getFile() ) . ':' . $e->getLine() . ')' ),
		];
		ErrorLog::add( $name . ' ' . $phase, $e );
	}

	/** Changes when a file of the module changes. */
	private static function stamp( string $folder ): string {
		$out = ALASTOR_VERSION;
		foreach ( glob( ALASTOR_DIR . "includes/$folder/*.php" ) ?: [] as $file ) {
			$out .= '|' . filemtime( $file ) . filesize( $file );
		}
		return md5( $out );
	}
}
