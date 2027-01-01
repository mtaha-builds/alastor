#!/usr/bin/env bash
# Makes a WordPress test site for the PHP tests: files, database tables, and this copy of ALASTOR, activated.
#
#   bash tools/ci/test-site.sh <new folder> <WordPress version, or "latest"> [address]
#
# Reads DB_HOST, DB_NAME, DB_USER, DB_PASS and DB_PREFIX. The database must exist. Needs WP-CLI as "wp", or its place in WP.
# The site gets a random password that nobody sees. Use it for tests only.
#
# Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
set -euo pipefail

dir="${1:?Name a new folder}"
version="${2:?Name a WordPress version}"
url="${3:-http://localhost}"
source="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../plugin/alastor" && pwd)"

if [ -e "$dir/wp-load.php" ] || [ -e "$dir/wp-config.php" ]; then
	echo "There is a site in $dir already. Nothing was changed." >&2
	exit 1
fi
run() {
	if [ -n "${WP:-}" ]; then php -d memory_limit=512M "$WP" --path="$dir" "$@"; else wp --path="$dir" "$@"; fi
}

mkdir -p "$dir"
run core download --version="$version"
run config create --dbhost="${DB_HOST:-127.0.0.1}" --dbname="${DB_NAME:?}" --dbuser="${DB_USER:?}" --dbpass="${DB_PASS:-}" --dbprefix="${DB_PREFIX:-wp_}" --extra-php <<'PHP'
define( 'WP_ENVIRONMENT_TYPE', 'local' );
define( 'WP_DEBUG', true );
define( 'WP_DEBUG_LOG', true );
define( 'WP_DEBUG_DISPLAY', false );
defined( 'DISABLE_WP_CRON' ) || define( 'DISABLE_WP_CRON', true ); // The benchmark sets it before.
define( 'ALASTOR_VAULT_DIR', __DIR__ . '/wp-content/alastor-vault-test' );
PHP
run core install --url="$url" --title='ALASTOR tests' --admin_user=tester --admin_password="$(php -r 'echo bin2hex(random_bytes(16));')" --admin_email=tester@example.invalid --skip-email
# Copy (not symlink) the plugin into the test site. A symlink places the
# plugin folder outside ABSPATH, which makes every backup-walker test that
# expects files inside the plugin folder to be counted fail (the walker
# correctly refuses to follow a symlink out of the allowed roots — see
# CoreTest::test_walk_does_not_follow_links). Copying keeps the plugin
# where WordPress really installs it, so both safety and scan tests hold.
cp -R "$source" "$dir/wp-content/plugins/alastor"
# Readable addresses: without them the own login address stays off and its test fails.
run eval '$GLOBALS["wp_rewrite"]->set_permalink_structure( "/%postname%/" ); flush_rewrite_rules();'
run plugin activate alastor
run eval 'if ( Alastor\Core\Plugin::errors() ) { WP_CLI::error( "A module did not start: " . wp_json_encode( Alastor\Core\Plugin::errors() ) ); } WP_CLI::success( "WordPress " . $GLOBALS["wp_version"] . ", PHP " . PHP_VERSION . ", ALASTOR " . ALASTOR_VERSION );'
