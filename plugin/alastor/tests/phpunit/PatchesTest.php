<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 *
 * Every virtual patch: one request that must be stopped and normal requests of the same plugin that must pass.
 * The samples only have the shape of an attack. They read, change and run nothing.
 */

use Alastor\Core\Rules;
use Alastor\Core\Settings;
use Alastor\Firewall\Engine;
use Alastor\Firewall\Loader;
use Alastor\Firewall\Module;
use Alastor\Firewall\Patches;
use Alastor\Firewall\Request;
use Alastor\Firewall\Routes;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class PatchesTest extends TestCase {

	private const AJAX = '/wp-admin/admin-ajax.php';

	private static function ajax( array $body, array $more = [] ): array {
		return [ 'method' => 'POST', 'uri' => self::AJAX, 'body' => $body ] + $more;
	}

	private static function rest( string $route, array $body = [], array $headers = [] ): array {
		return [ 'method' => 'POST', 'uri' => '/wp-json' . $route, 'body' => $body, 'headers' => $headers ];
	}

	private static function get( string $uri, array $more = [] ): array {
		return [ 'uri' => $uri ] + $more;
	}

	/** @return array<string,array{0:array[],1:array[]}> Patch => requests to stop, requests to let through. */
	private static function samples(): array {
		$object = 'O' . ':4:"None":0:{}'; // The class does not exist, and nothing unpacks this text.
		$mark   = '<' . '!--mfunc x--' . '>nothing<' . '!--/mfunc x--' . '>';
		$tpl    = static fn( string $name, string $action = 'import_template' ) => (string) wp_json_encode( [ 'a1' => [ 'action' => $action, 'data' => [ 'fileName' => $name, 'fileData' => 'e30=' ] ] ] );
		$pack   = '\\LearnPress\\ExternalPlugin\\Elementor\\Widgets\\Course\\Skins\\SkinCoursesGrid';
		$signed = [ 'cookies' => [ 'wordpress_logged_in_x' => 'reader|1|a|b' ] ];
		return [
			'AL-VP-001' => [
				[ self::rest( '/reallysimplessl/v1/two_fa/skip_onboarding', [ 'user_id' => '1' ] ) ],
				[ self::rest( '/reallysimplessl/v1/two_fa/save_default_method_email' ), self::get( '/' ) ],
			],
			'AL-VP-002' => [
				[ self::get( '/', [ 'cookies' => [ 'litespeed_hash' => 'a', 'litespeed_role' => '1' ] ] ) ],
				[ self::get( '/', [ 'cookies' => [ '_lscache_vary' => 'a' ] ] ), self::get( '/?LSCWP_CTRL=before_optm' ) ],
			],
			'AL-VP-003' => [
				[ self::get( '/', [ 'headers' => [ 'x-wcpay-platform-checkout-user' => '1' ] ] ) ],
				[ self::rest( '/wc/v3/payments/accounts' ), self::get( '/?wc-ajax=wcpay_init_platform_checkout' ) ],
			],
			'AL-VP-004' => [
				[ [ 'method' => 'POST', 'uri' => '/', 'body' => [ 'eael-resetpassword-submit' => '1', 'rp_login' => 'x' ] ] ],
				[ [ 'method' => 'POST', 'uri' => '/', 'body' => [ 'eael-login-submit' => '1' ] ], self::ajax( [ 'action' => 'eael_product_grid' ] ) ],
			],
			'AL-VP-005' => [
				[ [ 'method' => 'POST', 'uri' => '/register/', 'body' => [ 'wp_capabilities' => [ 'x' => '1' ] ] ] ],
				[ [ 'method' => 'POST', 'uri' => '/register/', 'body' => [ 'user_login-5' => 'ada', 'user_email-5' => 'ada@example.test', 'form_id' => '5' ] ], self::get( '/user/ada/' ) ],
			],
			'AL-VP-006' => [
				[ self::rest( '/bricks/v1/render_element', [ 'postId' => '1' ] ) ],
				[ self::rest( '/bricks/v1/load_query_page' ), self::get( '/?bricks_preview=1' ) ],
			],
			'AL-VP-007' => [
				[ self::ajax( [ 'action' => 'give_process_donation', 'give_title' => $object ] ) ],
				[ self::ajax( [ 'action' => 'give_process_donation', 'give_first' => 'Ada', 'give_title' => 'Dr.' ] ), self::get( '/donations/test/?giveDonationFormInIframe=1' ) ],
			],
			'AL-VP-008' => [
				[ self::rest( '/hc/v1/themehunk-import', [ 'params' => 'x' ] ) ],
				[ self::rest( '/hc/v1/other' ), self::get( '/wp-json/' ) ],
			],
			'AL-VP-009' => [
				[ self::rest( '/post-smtp/v1/connect-app', [], [ 'auth-key' => '0', 'fcm-token' => 'x' ] ), self::rest( '/post-smtp/v1/connect-app' ) ],
				[ self::rest( '/post-smtp/v1/connect-app', [], [ 'auth-key' => '01a9f', 'fcm-token' => 'x' ] ), self::get( '/wp-json/post-smtp/v1/get-logs', [ 'headers' => [ 'fcm-token' => 'x' ] ] ) ],
			],
			'AL-VP-010' => [
				[ self::get( '/wp-json/psd/v1/get-logs' ), self::get( '/?rest_route=/psd/v1/get-details&id=1' ) ],
				[ self::get( '/wp-json/post-smtp/v2/get-logs' ), self::get( '/wp-json/wp/v2/posts' ) ],
			],
			'AL-VP-011' => [
				[ self::get( '/?page=postman_email_log&view=log&log_id=1' ) ],
				[ self::get( '/wp-admin/admin.php?page=postman_email_log' ), self::get( '/?view=log&log_id=1' ) ],
			],
			'AL-VP-012' => [
				[ self::rest( '/litespeed/v1/cdn_status', [ 'success' => '0', 'result' => [ '_msg' => '<b>x</b>' ] ] ) ],
				[ self::rest( '/litespeed/v1/cdn_status', [ 'success' => '1', 'result' => [ 'nameservers' => 'ns1.example.test, ns2.example.test' ] ] ), self::rest( '/litespeed/v1/notify_img', [ 'result' => '<' ] ) ],
			],
			'AL-VP-013' => [
				[ self::get( '/', [ 'cookies' => [ 'litespeed_hash' => 'a' ] ] ) ],
				[ self::get( '/', [ 'cookies' => [ 'litespeed_tab' => 'cache' ] ] ), self::get( '/wp-json/litespeed/v1/token' ) ],
			],
			'AL-VP-014' => [
				[ [ 'method' => 'POST', 'uri' => '/wp-admin/admin-post.php', 'body' => [ 'page' => 'es_subscribers', 'advanced_filter' => [ 'conditions' => [ [ [ 'field' => 'x', 'operator' => '=', 'value' => '1' ] ] ] ] ] ] ],
				[ self::ajax( [ 'action' => 'ig_es_add_subscriber_ajax', 'esfpx_email' => 'ada@example.test', 'esfpx_lists' => [ 'a1' ] ] ), self::get( '/?es=unsubscribe&hash=abc' ) ],
			],
			'AL-VP-015' => [
				[ self::ajax( [ 'action' => 'um_get_members', 'directory_id' => 'b9238', 'sorting' => "user_login'" ] ) ],
				[ self::ajax( [ 'action' => 'um_get_members', 'directory_id' => 'b9238', 'sorting' => 'user_registered_desc' ] ), self::ajax( [ 'action' => 'um_get_members', 'directory_id' => 'b9238', 'search' => "O'Neil (jr)" ] ) ],
			],
			'AL-VP-016' => [
				[ self::get( '/wp-json/wp-statistics/v2/hit?current_page_type=' . rawurlencode( "home'" ) . '&current_page_id=1' ), self::get( '/wp-json/wp-statistics/v2/hit?current_page_type=home&current_page_id=' . rawurlencode( '1 x' ) ), self::rest( '/wp-statistics/v2/hit', [ 'ip' => "1.1.1.1'" ] ) ],
				[ self::get( '/wp-json/wp-statistics/v2/hit?browser=Chrome&platform=OS+X&version=140.0&ip=%23hash%23a1%23&current_page_type=post_type_product&current_page_id=12&search_query=it%27s' ), self::get( '/wp-json/wp-statistics/v2/check' ) ],
			],
			'AL-VP-017' => [
				[ self::ajax( [ 'action' => 'wpr_addons_upload_file', 'allowed_file_types' => 'jpg,ph' . 'p$' ] ), self::ajax( [ 'action' => 'wpr_addons_upload_file', 'allowed_file_types' => 'jpg, ph' . 'tml' ] ) ],
				[ self::ajax( [ 'action' => 'wpr_addons_upload_file', 'allowed_file_types' => 'jpg,jpeg,png,gif,pdf,doc,docx,ppt,pptx,odt,avi,ogg,m4a,mov,mp3,mp4,mpg,wav,wmv,txt', 'triggering_event' => 'click' ] ), self::ajax( [ 'action' => 'wpr_addons_upload_file', 'allowed_file_types' => '.jpg, .png' ] ), self::ajax( [ 'action' => 'wpr_addons_upload_file', 'allowed_file_types' => '' ] ) ],
			],
			'AL-VP-018' => [
				[ self::ajax( [ 'action' => 'elementor_upload_and_install_pro', '_nonce' => 'x' ], $signed ) ],
				[ self::ajax( [ 'action' => 'elementor_ajax', 'actions' => '{}' ], $signed ), self::ajax( [ 'action' => 'elementor_pro_forms_send_form', 'form_id' => 'a1' ] ) ],
			],
			'AL-VP-019' => [
				[ self::ajax( [ 'action' => 'elementor_ajax', 'actions' => $tpl( 'x.ph' . 'p' ) ] ), self::ajax( [ 'action' => 'elementor_ajax', 'actions' => $tpl( '../x.json' ) ] ), self::ajax( [ 'action' => 'elementor_ajax', 'actions' => str_replace( 'fileName', 'file\u004eame', $tpl( 'x.txt' ) ) ] ) ],
				[ self::ajax( [ 'action' => 'elementor_ajax', 'actions' => $tpl( 'My template 2.json' ) ] ), self::ajax( [ 'action' => 'elementor_ajax', 'actions' => $tpl( 'kit.zip' ) ] ), self::ajax( [ 'action' => 'elementor_ajax', 'actions' => $tpl( 'photo.png', 'save_builder' ) ] ), self::ajax( [ 'action' => 'elementor_ajax', 'actions' => (string) wp_json_encode( [ 's' => [ 'action' => 'save_builder', 'data' => [ 'elements' => [ 'editor' => 'Write \u0041 for a letter' ] ] ] ] ) ] ) ],
			],
			'AL-VP-020' => [
				[ self::get( '/?spbc_remote_call_action=install_plugin&plugin_name=antispam&plugin=x' ), self::get( '/?spbc_remote_call_action=sfw_update&plugin_name=antispam&spbc_remote_call_token=' . md5( '' ) ), self::get( '/?spbc_remote_call_action=sfw_update&plugin_name=antispam&spbc_remote_call_token=' . hash( 'sha256', '' ) ) ],
				[ self::get( '/?spbc_remote_call_action=sfw_update&plugin_name=antispam&spbc_remote_call_token=' . md5( 'key' ) ), self::ajax( [ 'action' => 'apbct_js_keys__get' ] ), self::get( '/?spbc_remote_call_action=get_fresh_wpnonce&plugin_name=antispam' ) ],
			],
			'AL-VP-021' => [
				[ [ 'method' => 'POST', 'uri' => '/wp-comments-post.php', 'body' => [ 'comment' => $mark, 'comment_post_ID' => '1' ] ], self::rest( '/wp/v2/comments', [ 'post' => 1, 'content' => [ 'raw' => $mark ] ] ) ],
				[ [ 'method' => 'POST', 'uri' => '/wp-comments-post.php', 'body' => [ 'comment' => 'How do I use mfunc with <b>W3 Total Cache</b>?', 'author' => 'Ada' ] ], [ 'method' => 'POST', 'uri' => '/wp-comments-post.php', 'body' => [ 'comment' => 'Nice <' . '!-- really --' . '> post' ] ] ],
			],
			'AL-VP-022' => [
				[ self::get( '/wp-admin/profile.php?page=w3tc_dashboard', $signed ), self::ajax( [ 'action' => 'w3tc_ajax' ], $signed ) ],
				[ self::get( '/wp-admin/profile.php', $signed ), self::get( '/?w3tc_note=x' ), self::get( '/?page=w3tc_guide' ) ],
			],
			'AL-VP-023' => [
				[ self::ajax( [ 'action' => 'wpforms_stripe_payments_refund', 'payment_id' => '1' ], $signed ), self::ajax( [ 'action' => 'wpforms_stripe_payments_cancel' ], $signed ) ],
				[ self::ajax( [ 'action' => 'wpforms_submit', 'wpforms' => [ 'id' => '5', 'fields' => [ 1 => 'I want a refund' ] ] ] ), self::ajax( [ 'action' => 'wpforms_update_single_payment', 'form_id' => '5' ] ) ],
			],
			'AL-VP-024' => [
				[ [ 'method' => 'POST', 'uri' => '/', 'body' => [ 'sgpb-is-preview' => '1', 'post_ID' => '5' ] ] ],
				[ self::ajax( [ 'action' => 'sgpb_send_to_open_counter', 'params' => [ '5' => '1' ] ] ), self::ajax( [ 'action' => 'sgpb_subscription_submission', 'popupPostId' => '5' ] ) ],
			],
			'AL-VP-025' => [
				[ self::ajax( [ 'action' => 'forminator_submit_form_custom-forms', 'form_id' => '5', 'name-1' => [ 'file' => [ 'file_path' => 'nothing.txt' ] ] ] ), self::ajax( [ 'form_id' => '5', 'text-1' => [ 'file' => [ 'file_path' => [ 'nothing.txt' ] ] ] ] ) ],
				[ self::ajax( [ 'action' => 'forminator_submit_form_custom-forms', 'form_id' => '5', 'name-1' => 'Ada', 'checkbox-1' => [ 'one', 'two' ] ] ), self::ajax( [ 'action' => 'forminator_multiple_file_upload', 'element_name' => 'upload-1' ] ) ],
			],
			'AL-VP-026' => [
				[ self::ajax( [ 'action' => 'give_process_donation', 'give-form-id' => '5', 'card_address' => $object ] ), self::ajax( [ 'give-form-id' => '5', 'card_city' => str_replace( ':', ':\\', $object ) ] ), self::ajax( [ 'give-form-id' => '5', 'card_city' => str_replace( ':4', ':<b>4', $object ) ] ), self::ajax( [ 'give-form-id' => '5', 'card_city' => str_replace( ':4', ':%414', $object ) ] ) ],
				[ self::ajax( [ 'action' => 'give_process_donation', 'give-form-id' => '5', 'card_address' => 'c/o: 5 "Rose" St.', 'give_comment' => 'Room C: 12: "thanks"' ] ), [ 'method' => 'POST', 'uri' => '/?givewp-route=donate', 'body' => [ 'firstName' => 'Ada', 'comment' => 'Hello: "you"' ] ] ],
			],
			'AL-VP-027' => [
				[ self::get( '/wp-json/learnpress/v1/courses?c_only_fields=' . rawurlencode( 'ID,(x)' ) ), self::get( '/wp-json/lp/v1/courses/archive-course?c_fields=' . rawurlencode( "ID'" ) ) ],
				[ self::get( '/wp-json/learnpress/v1/courses?c_only_fields=ID,%20post_title,%20p.ID' ), self::get( '/wp-json/learnpress/v1/courses?c_only_fields=ID,post_title&c_search=' . rawurlencode( "it's (new)" ) ), self::get( '/wp-json/lp/v1/courses/archive-course?order_by=post_date' ) ],
			],
			'AL-VP-028' => [
				[ self::get( '/wp-json/lp/v1/courses/archive-course?order_by=' . rawurlencode( 'post_date,(x)' ) ) ],
				[ self::get( '/courses/?order_by=post_title_desc' ), self::get( '/wp-json/lp/v1/courses/archive-course?order_by=popular&paged=2' ) ],
			],
			'AL-VP-029' => [
				[ self::rest( '/lp/v1/load_content_via_ajax', [ 'callback' => [ 'class' => 'SomeClass', 'method' => 'render_courses' ], 'args' => [ 'x' ] ] ), self::rest( '/lp/v1/load_content_via_ajax', [ 'callback' => [ 'class' => $pack, 'method' => 'other' ], 'args' => [ 'x' ] ] ), self::get( '/wp-json/lp/v1/load_content_via_ajax?args=%7B%7D&callback=' . rawurlencode( '{"class":"SomeClass","method":"other"}' ) ) ],
				[ self::rest( '/lp/v1/load_content_via_ajax', [ 'callback' => [ 'class' => ltrim( $pack, '\\' ), 'method' => 'render_courses' ], 'args' => [ 'paged' => 2 ] ] ), self::get( '/wp-json/lp/v1/load_content_via_ajax?args=%7B%7D&callback=' . rawurlencode( (string) wp_json_encode( [ 'class' => ltrim( $pack, '\\' ), 'method' => 'render_courses' ] ) ) ) ],
			],
			'AL-VP-030' => [
				[ self::rest( '/mcp/v1/messages', [ 'method' => 'tools/list' ] ) + $signed, self::rest( '/mcp/v1/messages', [ 'method' => 'tools/list' ], [ 'authorization' => 'basic eDp5' ] ) ],
				[ self::rest( '/mcp/v1/messages', [ 'method' => 'tools/list' ], [ 'authorization' => 'Bearer key' ] ), self::rest( '/mwai-ui/v1/chats/submit', [ 'newMessage' => 'Hello' ] ) + $signed ],
			],
			'AL-VP-031' => [
				[ self::rest( '/sure-triggers/v1/automation/action', [ 'x' => '1' ] ), self::rest( '/sure-triggers/v1/automation/action', [], [ 'st-authorization' => 'Bearer ' ] ), self::rest( '/sure-triggers/v1/automation/action', [], [ 'st-authorization' => 'bearer key' ] ) ],
				[ self::rest( '/sure-triggers/v1/automation/action', [ 'x' => '1' ], [ 'st-authorization' => 'Bearer key' ] ), self::get( '/wp-json/sure-triggers/v1/api-test' ) ],
			],
			'AL-VP-032' => [
				[ self::rest( '/sure-triggers/v1/connection/create-wp-connection', [ 'wp-username' => 'x' ], [ 'user-agent' => 'OttoKit' ] ) ],
				[ self::rest( '/sure-triggers/v1/connection/update', [], [ 'st-authorization' => 'Bearer key' ] ), self::get( '/?sure-trigger-connect=1' ) ],
			],
			'AL-VP-033' => [
				[ self::get( '/', [ 'cookies' => [ 'wordpress_logged_in_x' => 'x"|1|a|b' ] ] ), self::get( '/', [ 'cookies' => [ 'xWordPress_logged_in' => 'x"' ] ] ) ],
				[ self::get( '/', [ 'cookies' => [ 'wordpress_logged_in_x' => "o'neil@example.test|1|a|b", 'other' => '{"a":"b"}' ] ] ), self::get( '/' ) ],
			],
			'AL-VP-034' => [
				[ self::ajax( [ 'action' => 'heartbeat', 'data' => [ 'updraftplus' => [ 'log_fetch' => '1' ] ] ], $signed ), self::get( '/wp-admin/options-general.php?page=updraftplus&action=updraft_download_backup&type=db', $signed ) ],
				[ self::ajax( [ 'action' => 'heartbeat', 'data' => [ 'wp-auth-check' => '1' ] ], $signed ), self::get( '/?page=updraftplus' ) ],
			],
			'AL-VP-035' => [
				[ self::get( '/wp-json/wc/store/products/collection-data?calculate_attribute_counts[0][taxonomy]=' . rawurlencode( 'pa_size%22' ) . '&calculate_attribute_counts[0][query_type]=or' ) ],
				[ self::get( '/wp-json/wc/store/products/collection-data?calculate_attribute_counts[0][taxonomy]=pa_size&calculate_attribute_counts[0][query_type]=or&search=' . rawurlencode( "men's (blue)" ) ), self::get( '/wp-json/wc/store/products/collection-data?calculate_attribute_counts[0][taxonomy]=pa_%d1%86%d0%b2%d0%b5%d1%82' ) ],
			],
			'AL-VP-036' => [
				[ self::ajax( [ 'action' => 'acfe/form/render_form_ajax', 'form' => [ 'name' => 'x' ] ] ) ],
				[ self::ajax( [ 'action' => 'acf/validate_save_post', '_acf_screen' => 'acfe_form', 'acf' => [ 'field_1' => 'Ada' ] ] ), self::ajax( [ 'action' => 'acf/fields/select/query' ] ) ],
			],
			'AL-VP-037' => [
				[ [ 'method' => 'POST', 'uri' => '/join/', 'body' => [ '_acf_screen' => 'acfe_form', 'acf' => [ 'field_1' => 'ada', 'field_2' => 'Administrator' ] ] ], [ 'method' => 'POST', 'uri' => '/join/', 'body' => [ '_acf_screen' => 'acfe_form', 'acf' => [ 'field_2' => [ 'administrator' ] ] ] ] ],
				[ [ 'method' => 'POST', 'uri' => '/join/', 'body' => [ '_acf_screen' => 'acfe_form', 'acf' => [ 'field_1' => 'ada', 'field_2' => 'subscriber', 'field_3' => 'I am a database administrator.' ] ] ], [ 'method' => 'POST', 'uri' => '/contact/', 'body' => [ 'job' => 'administrator' ] ] ],
			],
			'AL-VP-038' => [
				[ self::ajax( [ 'action' => 'GOTMLS_scan', 'GOTMLS_scan' => 'x' ], $signed ), self::ajax( [ 'action' => 'GOTMLS_View_Quarantine' ], $signed ) ],
				[ self::ajax( [ 'action' => 'GOTMLS_logintime' ] ), self::ajax( [ 'action' => 'GOTMLS_log_session' ] ) ],
			],
			'AL-VP-039' => [
				[ self::get( self::AJAX . '?action=depicter-lead-index&s=x' ), self::get( self::AJAX . '?action=depicter-lead-list&s=x' ) ],
				[ self::ajax( [ 'action' => 'depicter-lead-submit', '_sourceId' => '1', 'email' => 'ada@example.test' ] ), self::get( self::AJAX . '?action=depicter-document-render&ID=1' ) ],
			],
			'AL-VP-040' => [
				[ self::ajax( [ 'action' => 'user_registration_membership_register_member', 'members_data' => '{"membership":"5","role":"editor"}' ] ), self::ajax( [ 'action' => 'user_registration_membership_register_member', 'members_data' => '{"r\u006fle":"editor"}' ] ) ],
				[ self::ajax( [ 'action' => 'user_registration_membership_register_member', 'members_data' => '{"membership":"5","payment_method":"free","start_date":"2026-12-29","username":"role"}' ] ), self::ajax( [ 'action' => 'user_registration_membership_validate_coupon', 'coupon' => 'X' ] ) ],
			],
			'AL-VP-041' => [
				[ self::rest( '/sureforms/v1/submit-form', [ 'form-id' => '5', 'srfm-upload-1-lbl-x' => [ 'nothing.txt' ] ] ), self::rest( '/sureforms/v1/submit-form', [ 'form-id' => '5', 'srfm-multi-choice-1' => [ '/nothing.txt' ] ] ), self::rest( '/sureforms/v1/submit-form', [ 'srfm-upload-1' => [ 'http://example.test/uploads/%2e%2e/nothing.txt' ] ] ) ],
				[ self::rest( '/sureforms/v1/submit-form', [ 'form-id' => '5', 'srfm-input-1-lbl-x' => '/ and ../ in a text', 'srfm-multi-choice-1' => [ 'Red', 'Blue/green' ] ] ), self::rest( '/sureforms/v1/submit-form', [ 'form-id' => '5', 'srfm-upload-1-lbl-x' => [ 'https://example.test/wp-content/uploads/sureforms/a.pdf', '' ] ] ), self::rest( '/sureforms/v1/submit-form', [ 'srfm-upload-1-lbl-x' => [ rawurlencode( 'https://example.test/a.pdf' ) ] ] ) ],
			],
			'AL-VP-042' => [
				[ [ 'method' => 'POST', 'uri' => '/', 'body' => [ 'wpvivid_action' => 'send_to_site', 'wpvivid_content' => 'x' ] ], [ 'method' => 'POST', 'uri' => '/', 'body' => [ 'wpvivid_action' => 'send_to_site_file_status', 'wpvivid_content' => 'x' ] ] ],
				[ self::ajax( [ 'action' => 'wpvivid_prepare_backup' ] ), [ 'method' => 'POST', 'uri' => '/', 'body' => [ 'wpvivid_action' => 'clear_backup_cache' ] ] ],
			],
			'AL-VP-043' => [
				[ self::get( '/api/modular-connector/login/x?origin=mo&type=x' ), self::get( '/index.php/api/modular-connector/server-information?origin=mo&type=x' ) ],
				[ self::get( '/wp-load.php?origin=mo&type=request&mrid=a1' ), self::get( '/api/modular-connector/oauth?code=x&state=y&origin=mo&type=oauth' ), self::get( '/api/modular-connector/schedule/run?origin=mo&type=lb' ), self::get( '/shop/?type=shirt' ) ],
			],
			'AL-VP-044' => [
				[ self::ajax( [ 'action' => 'smart-slider3', 'nextendcontroller' => 'sliders', 'nextendaction' => 'exportAll' ], $signed ), self::get( self::AJAX . '?action=smart-slider3&nextendcontroller=sliders&nextendaction=ex-port!all', $signed ) ],
				[ self::ajax( [ 'action' => 'smart-slider3', 'nextendcontroller' => 'generator', 'nextendaction' => 'getData' ] ), self::get( '/?n2prerender=1' ) ],
			],
			'AL-VP-045' => [
				[ self::get( "/x'(1)/" ), self::get( "/x'or'1" ), self::get( "/x'--" ) ],
				[ self::get( "/it's-here/" ), self::get( '/rock-%27n%27-roll/' ), self::get( "/?s=it's+(new)+isn't" ), self::get( '/a(b)=c/' ) ],
			],
			'AL-VP-046' => [
				[ self::get( '/wp-json/wp/v2/users', [ 'headers' => [ 'x-burstmainwp' => '1', 'authorization' => 'Basic eDp5' ] ] ) ],
				[ self::get( '/wp-json/wp/v2/users', [ 'headers' => [ 'authorization' => 'Basic eDp5' ] ] ), self::rest( '/burst/v1/mainwp-auth', [ 'function' => 'x' ] ) ],
			],
		];
	}

	public static function patches(): array {
		$out = [];
		foreach ( self::samples() as $id => [ $stop, $pass ] ) {
			$out[ $id ] = [ $id, $stop, $pass ];
		}
		return $out;
	}

	/** @return string[] */
	private static function hits( array $request, string $trust = '', ?array $on = null ): array {
		$on ??= array_fill_keys( array_keys( Rules::load( 'firewall/patches' ) ), '1' );
		return array_column( Patches::match( Request::make( $request ), $trust, $on ), 'id' );
	}

	public function test_every_patch_has_samples(): void {
		$this->assertSame( array_keys( Rules::load( 'firewall/patches' ) ), array_keys( self::samples() ) );
	}

	#[DataProvider( 'patches' )]
	public function test_the_attack_is_stopped_and_normal_use_is_not( string $id, array $stop, array $pass ): void {
		foreach ( $stop as $i => $request ) {
			$this->assertContains( $id, self::hits( $request ), "Request $i has to be stopped." );
			$this->assertNotContains( $id, self::hits( $request, '', [] ), 'Without an affected version the rule sleeps.' );
			$this->assertSame( 'blocked', Engine::decide( Patches::match( Request::make( $request ), '', [ $id => '1' ] ), 'block' )['action'] );
			$this->assertSame( 'monitored', Engine::decide( Patches::match( Request::make( $request ), '', [ $id => '1' ] ), 'monitor' )['action'] );
		}
		$this->assertGreaterThan( 1, count( $pass ) );
		foreach ( $pass as $i => $request ) {
			$this->assertSame( [], self::hits( $request ), "Normal request $i of $id has to pass all patches together." );
		}
	}

	#[DataProvider( 'patches' )]
	public function test_the_patch_covers_only_affected_versions( string $id ): void {
		$p = Rules::load( 'firewall/patches' )[ $id ];
		$this->assertMatchesRegularExpression( '/^CVE-\d{4}-\d{4,}$/', $p['cve'] );
		$this->assertNotSame( '', $p['effect'] );
		foreach ( $p['affected'] as [ $from, $before ] ) {
			$this->assertTrue( version_compare( $from, $before, '<' ) );
			$this->assertArrayNotHasKey( $id, Patches::applicable( [ $p['component'] => $before ] ), $before );
			$parts = explode( '.', $before );
			for ( $i = count( $parts ) - 1; $i > 0 && 0 === (int) $parts[ $i ]; $i-- ) {
				$parts[ $i ] = '99';
			}
			--$parts[ $i ];
			$this->assertArrayHasKey( $id, Patches::applicable( [ $p['component'] => implode( '.', $parts ) ] ), implode( '.', $parts ) );
		}
		$this->assertArrayNotHasKey( $id, Patches::applicable( [ $p['component'] => $p['fixed'] ] ) );
		$this->assertArrayNotHasKey( $id, Patches::applicable( [ 'plugin:other' => '1.0' ] ) );
	}

	public function test_new_patches_name_their_source(): void {
		foreach ( array_slice( Rules::load( 'firewall/patches' ), 8 ) as $id => $p ) {
			$this->assertMatchesRegularExpression( '~^https://(?:(?:plugins\.svn\.)?wordpress\.org/|developer\.woocommerce\.com/)~', $p['source'] ?? '', $id );
			foreach ( $p['also'] ?? [] as $cve ) {
				$this->assertMatchesRegularExpression( '/^CVE-\d{4}-\d{4,}$/', $cve );
			}
		}
	}

	public function test_the_route_cannot_be_hidden(): void {
		$on = [ 'AL-VP-010' => '1' ];
		$this->assertSame( [ 'AL-VP-010' ], self::hits( self::get( '/wp-json/wp/v2/posts?rest_route=/psd/v1/get-logs' ), '', $on ), 'WordPress reads the field, not the path.' );
		$this->assertSame( [ 'AL-VP-010' ], self::hits( [ 'method' => 'POST', 'uri' => '/wp-json/', 'body' => [ 'rest_route' => '/psd/v1/get-logs' ] ], '', $on ) );
		$this->assertSame( [ 'AL-VP-010' ], self::hits( self::get( '/index.php/wp-json/PSD/v1/get-logs/' ), '', $on ) );
		$this->assertSame( [ 'AL-VP-010' ], self::hits( self::get( '/fr/wp-json/psd/v1/get-logs' ), '', $on ) );
		$this->assertSame( [ 'AL-VP-001' ], self::hits( self::get( '/wp-json/wp/v2/posts?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding' ), '', [ 'AL-VP-001' => '1' ] ) );
		$this->assertSame( [], self::hits( self::get( '/?s=/psd/v1/get-logs' ), '', $on ) );
	}

	/** @return array<string,array{0:string,1:array}> Ways around a patch that were found in a review. */
	public static function disguises(): array {
		$el   = static fn( string $name ) => self::ajax( [ 'action' => 'elementor_ajax', 'actions' => '{"a":{"action":"import_template","data":{"fileName":"' . $name . '"}}}' ] );
		$lp   = '/wp-json/lp/v1/load_content_via_ajax';
		$json = [ 'content-type' => 'application/json' ];
		$form = [ 'content-type' => 'application/x-www-form-urlencoded' ];
		return [
			'a percent code that WordPress leaves alone' => [ 'AL-VP-019', $el( 'x.json%22.ph' . 'p' ) ],
			'an entity that WordPress leaves alone'      => [ 'AL-VP-019', $el( 'x.json&#34;.ph' . 'p' ) ],
			'comment signs inside JSON'                  => [ 'AL-VP-040', self::ajax( [ 'action' => 'user_registration_membership_register_member', 'members_data' => '{"a":"/*","role":"editor","b":"*/"}' ] ) ],
			'comment signs inside quotes'                => [ 'AL-VP-035', self::get( '/?calculate_attribute_counts[0][taxonomy]=' . rawurlencode( "pa/*' x */" ) ) ],
			'comment that MariaDB runs'                  => [ 'AL-VP-027', self::get( '/?c_only_fields=' . rawurlencode( 'a,/*M!(x)*/' ) ) ],
			'words without any sign'                     => [ 'AL-VP-027', self::get( '/?c_only_fields=' . rawurlencode( 'a FROM b' ) ) ],
			'tag in the role'                            => [ 'AL-VP-037', self::ajax( [ '_acf_screen' => 'acfe_form', 'acf' => [ 'f' => '<x>administrator' ] ] ) ],
			'tag in the action'                          => [ 'AL-VP-020', self::get( '/?spbc_remote_call_action=install_%3Cb%3Eplugin' ) ],
			'tag in the token'                           => [ 'AL-VP-020', self::get( '/?spbc_remote_call_action=sfw_update&spbc_remote_call_token=%3Cb%3E' . md5( '' ) ) ],
			'tag before the word'                        => [ 'AL-VP-021', self::ajax( [ 'comment' => '<' . '!--<x>mfunc a--' . '>' ] ) ],
			'tag in the word'                            => [ 'AL-VP-021', self::ajax( [ 'comment' => '<' . '!--m<x>func a--' . '>' ] ) ],
			'tag in a very long text'                    => [ 'AL-VP-026', self::ajax( [ 'give-form-id' => '5', 'card_city' => str_repeat( '< ', 20000 ) . 'O' . ':<b>4:"None":0:{}' ] ) ],
			'spaces before the key'                      => [ 'AL-VP-031', self::rest( '/sure-triggers/v1/automation/action', [], [ 'st-authorization' => ' Bearer x' ] ) ],
			'thousands of slashes'                       => [ 'AL-VP-010', self::get( str_repeat( '/', 4200 ) . 'wp-json/psd/v1/get-logs' ) ],
			'another prefix of the REST API'             => [ 'AL-VP-010', self::get( '/api/psd/v1/get-logs' ) ],
			'a file in place of a field'                 => [ 'AL-VP-043', [ 'method' => 'POST', 'uri' => '/api/modular-connector/login/x?origin=mo', 'files' => [ 'type' => [ 'name' => 'a', 'tmp_name' => '' ] ] ] ],
			'thousands of fields first'                  => [ 'AL-VP-018', self::ajax( [ 'z' => array_fill( 0, 6000, '1' ), 'action' => 'elementor_upload_and_install_pro' ] ) ],
			'very long names'                            => [ 'AL-VP-041', self::rest( '/sureforms/v1/submit-form', [ str_repeat( 'a', 200 ) => [ str_repeat( 'b', 200 ) => '/nothing.txt' ] ] ) ],
			'JSON too large to read'                     => [ 'AL-VP-029', [ 'method' => 'POST', 'uri' => $lp, 'headers' => $json, 'raw' => '{"z":"' . str_repeat( 'a', 3200000 ) . '","callback":{"class":"X","method":"y"}}' ] ],
			'a form that looks like JSON'                => [ 'AL-VP-029', [ 'method' => 'PUT', 'uri' => $lp, 'headers' => $form, 'raw' => '{"a=1&callback[method]=y&z":1}' ] ],
			'a form with a bracket first'                => [ 'AL-VP-029', [ 'method' => 'PUT', 'uri' => $lp, 'headers' => $form, 'raw' => '{=1&callback[method]=y' ] ],
			'JSON in a GET request'                      => [ 'AL-VP-028', [ 'uri' => '/wp-json/lp/v1/courses/archive-course', 'headers' => $json, 'raw' => '{"order_by":"a,(x)"}' ] ],
		];
	}

	#[DataProvider( 'disguises' )]
	public function test_a_disguise_does_not_help( string $id, array $request ): void {
		$this->assertContains( $id, self::hits( $request, '', [ $id => '1' ] ) );
	}

	public function test_long_texts_do_not_take_long(): void {
		$all = array_fill_keys( array_keys( Rules::load( 'firewall/patches' ) ), '1' );
		foreach ( [ '<' . '!--', '<', "/*'", '/*', "'", '\\', '%25', 'O:' ] as $part ) {
			$text  = str_repeat( $part, intdiv( 1000000, strlen( $part ) ) );
			$start = microtime( true );
			self::hits( self::ajax( [ 'action' => 'elementor_ajax', 'actions' => $text, 'comment' => $text, 'members_data' => $text, 'give-form-id' => '1', 'sorting' => $text, 'order_by' => $text ] ), '', $all );
			$this->assertLessThan( 8, microtime( true ) - $start, $part );
		}
	}

	public function test_people_who_write_posts(): void {
		$filter = [ 'method' => 'POST', 'uri' => '/wp-admin/admin.php', 'body' => [ 'advanced_filter' => [ 'conditions' => [ [ [ 'field' => 'x' ] ] ] ] ] ];
		$this->assertSame( [], self::hits( $filter, 'editor' ) );
		$this->assertSame( [ 'AL-VP-010' ], self::hits( self::get( '/wp-json/psd/v1/get-logs' ), 'editor' ), 'Only administrators use this dashboard.' );
		$this->assertSame( [], Engine::inspect( Request::make( self::get( '/wp-json/psd/v1/get-logs' ) ), 'admin' ) );
	}

	public function test_conditions_that_are_unknown_or_broken_stop_nothing(): void {
		$fits = static fn( array $when ) => ( new ReflectionMethod( Patches::class, 'fits' ) )->invoke( null, Request::make( self::get( '/?a=1' ) ), $when, '' );
		$this->assertNotNull( $fits( [ 'field' => '^a$' ] ) );
		$this->assertNotNull( $fits( [ [ 'field' => '^b$' ], [ 'field' => '^a$' ] ] ), 'One set of the list is enough.' );
		$this->assertNull( $fits( [ 'field' => '^a$', 'from_a_later_version' => 1 ] ) );
		$this->assertNull( $fits( [] ) );
		$this->assertNull( $fits( [ 'visitor' => true ] ) );
		$this->assertNull( @$fits( [ 'headers' => [ [ 'name' => 'x', 'not' => '(' ] ] ] ) );
	}

	public function test_patches_can_block_while_the_firewall_records(): void {
		$saved = Settings::section( 'firewall' );
		try {
			Settings::reset( 'firewall' );
			$patch = Patches::match( Request::make( self::get( '/wp-json/psd/v1/get-logs' ) ), '', [ 'AL-VP-010' => '1' ] );
			$other = [ [ 'id' => 'AL-FW-X', 'category' => 'sqli', 'score' => 10 ] ];
			$this->assertFalse( Settings::get( 'firewall.patches_block' ), 'Off at the start.' );
			$this->assertSame( 'monitored', Engine::decide( $patch, 'monitor' )['action'] );
			Settings::update( 'firewall', [ 'patches_block' => true ] );
			$this->assertSame( 'blocked', Engine::decide( $patch, 'monitor' )['action'] );
			$this->assertSame( 'monitored', Engine::decide( $other, 'monitor' )['action'] );
			Settings::update( 'firewall', [ 'rule_modes' => [ 'AL-VP-010' => 'monitor' ] ] );
			$this->assertSame( 'monitored', Engine::decide( $patch, 'monitor' )['action'], 'The mode of one patch wins.' );
		} finally {
			Settings::update( 'firewall', $saved );
		}
	}

	public function test_the_rules_page_gets_what_it_shows(): void {
		update_option( 'alastor_fw_patches', [ 'at' => time(), 'v' => ALASTOR_VERSION, 'on' => [ 'AL-VP-011' => '3.2.0' ] ] );
		$data  = ( new Routes() )->rules();
		$first = $data['patches'][0];
		$this->assertCount( 46, $data['patches'] );
		$this->assertSame( [ 'AL-VP-011', '3.2.0', [ 'CVE-2025-11833' ], 'on' !== Loader::state() ], [ $first['id'], $first['installed'], $first['cves'], $first['waits'] ] );
		$this->assertStringStartsWith( 'https://', $first['source'] );
		$this->assertContains( $data['patch_mode'], [ 'off', 'monitor', 'block' ] );
		$titles = array_column( ( new Module() )->overview()['next'], 'link' );
		$this->assertContains( '#/firewall/settings', $titles );
		Patches::refresh();
	}

	public function test_only_two_patches_need_the_early_start(): void {
		update_option( 'alastor_fw_patches', [ 'at' => time(), 'v' => ALASTOR_VERSION, 'on' => [ 'AL-VP-010' => '3.2.0', 'AL-VP-011' => '3.2.0', 'AL-VP-033' => '1.2.1' ] ] );
		$this->assertSame( [ 'AL-VP-011' => '3.2.0', 'AL-VP-033' => '1.2.1' ], Patches::early() );
		Patches::refresh();
	}
}
