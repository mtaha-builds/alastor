<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\IncidentDesk;

defined( 'ABSPATH' ) || exit;

/**
 * Free places for help outside ALASTOR. Every address was opened by hand on the date below.
 * ALASTOR does not call any of them.
 */
final class Places {

	public const CHECKED = '2026-12-28';

	public static function all(): array {
		return [
			[
				'title' => __( 'Your host', 'alastor' ),
				'text'  => __( 'Ask here first. The host can see server logs, older backups and other sites in your account. Use the support form inside your hosting account. The guide for a hacked site has a message that you can copy.', 'alastor' ),
				'links' => [ [ 'label' => __( 'Message for the host', 'alastor' ), 'to' => '/expert' ] ],
				'note'  => '',
			],
			[
				'title' => __( 'WordPress support forum', 'alastor' ),
				'text'  => __( 'Volunteers answer free of charge when they have time. You need a free WordPress.org account.', 'alastor' ),
				'links' => [
					[ 'label' => __( 'Forum "Fixing WordPress"', 'alastor' ), 'to' => 'https://wordpress.org/support/forum/how-to-and-troubleshooting/' ],
					[ 'label' => __( 'Rules of the forum', 'alastor' ), 'to' => 'https://wordpress.org/support/guidelines/' ],
				],
				'note'  => __( 'Everything there is public. Never post your case file, passwords, log files or addresses of customers.', 'alastor' ),
			],
			[
				'title' => __( 'WordPress guide for a hacked site', 'alastor' ),
				'text'  => __( 'Steps in the official documentation, in English.', 'alastor' ),
				'links' => [ [ 'label' => __( 'FAQ My site was hacked', 'alastor' ), 'to' => 'https://wordpress.org/documentation/article/faq-my-site-was-hacked/' ] ],
				'note'  => '',
			],
			[
				'title' => __( 'National team for computer security (CERT or CSIRT)', 'alastor' ),
				'text'  => __( 'Many countries have a public team that takes reports about attacks. FIRST, the association of such teams, lists its members with their country. Search the page for "national" or for your country code.', 'alastor' ),
				'links' => [ [ 'label' => __( 'Teams in FIRST', 'alastor' ), 'to' => 'https://www.first.org/members/teams/' ], [ 'label' => __( 'Members on a map', 'alastor' ), 'to' => 'https://www.first.org/members/map' ] ],
				'note'  => __( 'Not every team on the list helps the public, and not every country is on it. A team may take your report without answering it.', 'alastor' ),
			],
			[
				'title' => __( 'Warnings in Google and Bing', 'alastor' ),
				'text'  => __( 'If browsers or search results warn about your site, both have a free page that names the problem. After the clean-up you ask there for a new check.', 'alastor' ),
				'links' => [
					[ 'label' => __( 'Google: security issues report', 'alastor' ), 'to' => 'https://support.google.com/webmasters/answer/9044101' ],
					[ 'label' => __( 'Google: ask for a review', 'alastor' ), 'to' => 'https://web.dev/articles/request-a-review' ],
					[ 'label' => 'Bing Webmaster Tools', 'to' => 'https://www.bing.com/webmasters/' ],
				],
				'note'  => '',
			],
			[
				'title' => __( 'Data protection authority', 'alastor' ),
				'text'  => __( 'If personal data may be affected, the authority of your country can say what you have to do. This page lists those of the European Economic Area.', 'alastor' ),
				'links' => [ [ 'label' => __( 'Authorities in Europe', 'alastor' ), 'to' => 'https://www.edpb.europa.eu/about-edpb/our-members_en' ] ],
				'note'  => __( 'A time limit for a report may already be running. This is no legal advice.', 'alastor' ),
			],
		];
	}
}
