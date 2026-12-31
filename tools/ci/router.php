<?php
/**
 * Router for "php -S" on a test site. The server that PHP brings does not read .htaccess. So this file closes the vault,
 * as Apache does. Everything else goes its normal way.
 *
 *   php -S localhost:8080 -t <site> tools/ci/router.php
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

if ( preg_match( '~/alastor-vault~i', rawurldecode( (string) parse_url( $_SERVER['REQUEST_URI'], PHP_URL_PATH ) ) ) ) {
	http_response_code( 403 );
	exit;
}
return false;
