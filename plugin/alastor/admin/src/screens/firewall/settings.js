/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */

import { __, _n, sprintf } from '@wordpress/i18n';
import { ConfirmAction, Notice, Section, SettingsForm, Skeleton, Status, invalidate } from '../../kit';
import { EarlyStart } from './early';

const range = ( min, max, text ) => ( v ) => ( v >= min && v <= max ? '' : text );

export function FirewallSettings( { summary } ) {
	const bans = __( 'Bans and limits', 'alastor' );
	const doors = __( 'Open doors', 'alastor' );
	const traps = __( 'Bots and searches', 'alastor' );
	const other = __( 'Other', 'alastor' );
	const patches = __( 'Virtual patches', 'alastor' );
	return (
		<div className="al-firewall-sections">
			<SettingsForm module="firewall" onSaved={ () => invalidate( '/firewall', '/overview' ) } fields={ [
				{ id: 'patches_block', groupNow: ( v ) => ( v.patches_block ? __( 'They always block.', 'alastor' ) : __( 'They follow the mode of the firewall.', 'alastor' ) ), group: patches, type: 'switch', label: __( 'Virtual patches block even while the firewall only records', 'alastor' ), help: __( 'They stop known attacks on old versions of your plugins. Each one can have a side effect; the rules page shows it.', 'alastor' ) },
				{ id: 'bans', groupNow: ( v ) => [ v.bans ? sprintf( /* translators: 1: such as "3 blocked requests", 2: such as "60 minutes" */ __( 'Banned after %1$s, for %2$s.', 'alastor' ), sprintf( /* translators: %s: number */ _n( '%s blocked request', '%s blocked requests', Number( v.ban_after ), 'alastor' ), v.ban_after ), sprintf( /* translators: %s: number */ _n( '%s minute', '%s minutes', Number( v.ban_minutes ), 'alastor' ), v.ban_minutes ) ) : __( 'No automatic bans.', 'alastor' ), v.rate_per_minute > 0 && sprintf( /* translators: %s: number */ __( 'At most %s requests a minute.', 'alastor' ), v.rate_per_minute ) ].filter( Boolean ).join( ' ' ), group: bans, groupHelp: __( 'Bans need blocking mode. In monitor mode limits are only recorded.', 'alastor' ), type: 'switch', label: __( 'Ban addresses that attack again and again', 'alastor' ) },
				{ id: 'ban_after', group: bans, type: 'number', label: __( 'Blocked requests within 10 minutes', 'alastor' ), min: 1, max: 100, when: ( v ) => v.bans, validate: range( 1, 100, __( 'Enter 1 to 100.', 'alastor' ) ) },
				{ id: 'ban_minutes', group: bans, type: 'number', label: __( 'Length of the first ban', 'alastor' ), unit: __( 'minutes', 'alastor' ), min: 1, max: 1440, when: ( v ) => v.bans, validate: range( 1, 1440, __( 'Enter 1 to 1440.', 'alastor' ) ) },
				{ id: 'rate_per_minute', group: bans, type: 'number', label: __( 'Most requests per address', 'alastor' ), unit: __( 'a minute', 'alastor' ), min: 0, max: 10000, help: __( '0 switches the limit off. Pages from a cache and pictures do not count. 240 fits most sites. Each counted request writes once to the database.', 'alastor' ), validate: ( v ) => ( ! Number( v ) || v >= 30 ? '' : __( 'Enter 0, or at least 30.', 'alastor' ) ) },
				{ id: 'decoys', groupNow: ( v ) => [ v.decoys ? __( 'Decoys are watched.', 'alastor' ) : __( 'Decoys are not watched.', 'alastor' ), v.crawlers === 'off' ? __( 'Search engines are not checked.', 'alastor' ) : __( 'Search engines are checked.', 'alastor' ) ].join( ' ' ), group: traps, type: 'switch', label: __( 'Watch decoy addresses', 'alastor' ), help: __( 'Files such as /wp-config.php.bak or /backup.sql that nobody needs and that do not exist here. In blocking mode, whoever asks for one is banned.', 'alastor' ) },
				{ id: 'decoy_robots', group: traps, type: 'switch', label: __( 'Add a decoy to robots.txt', 'alastor' ), help: __( 'A secret address that robots.txt tells bots not to visit. Honest search engines obey. It needs the robots.txt that WordPress makes, so it does not work with a file of your own or when the site is in a subfolder.', 'alastor' ) },
				{ id: 'probe_limit', group: traps, type: 'number', label: __( 'Missing pages one address may ask for', 'alastor' ), unit: __( 'in 10 minutes', 'alastor' ), min: 0, max: 1000, help: __( 'Finds bots that search for weak spots. Missing pictures and styles do not count. 0 switches it off.', 'alastor' ), validate: range( 0, 1000, __( 'Enter 0 to 1000.', 'alastor' ) ) },
				{ id: 'crawlers', group: traps, type: 'radio', label: __( 'Visitors who claim to be a search engine', 'alastor' ), options: [
					{ value: 'off', label: __( 'Do not check', 'alastor' ), help: __( 'They are never banned automatically.', 'alastor' ) },
					{ value: 'monitor', label: __( 'Check and record', 'alastor' ), help: __( 'Your server asks DNS for the name of the address, after the page was sent.', 'alastor' ) },
					{ value: 'block', label: __( 'Check and block false ones', 'alastor' ), help: __( 'Needs blocking mode. The first visit passes; the check follows. If DNS gives no clear answer, nothing is blocked.', 'alastor' ) },
				] },
				{ id: 'xmlrpc', groupNow: ( v ) => sprintf( /* translators: 1, 2: such as "Open" */ __( 'XML-RPC: %1$s. REST API: %2$s.', 'alastor' ), { allow: __( 'Open', 'alastor' ), limited: __( 'Partly closed', 'alastor' ), off: __( 'Closed', 'alastor' ) }[ v.xmlrpc ], { open: __( 'Open', 'alastor' ), members: __( 'Only for people who are signed in', 'alastor' ) }[ v.rest ] ), group: doors, groupHelp: __( 'These work in monitor mode too.', 'alastor' ), type: 'radio', label: __( 'XML-RPC', 'alastor' ), options: [
					{ value: 'allow', label: __( 'Open', 'alastor' ), help: __( 'As WordPress delivers it. Jetpack and the WordPress app may need it.', 'alastor' ) },
					{ value: 'limited', label: __( 'Without pingbacks and combined calls', 'alastor' ), help: __( 'Closes the two parts that attacks use. Some services combine calls; check them afterwards.', 'alastor' ) },
					{ value: 'off', label: __( 'Closed', 'alastor' ), help: __( 'Jetpack and apps that use XML-RPC stop working.', 'alastor' ) },
				] },
				{ id: 'hide_users', group: doors, type: 'switch', label: __( 'Hide user names from visitors', 'alastor' ), help: __( 'Closes the user list of the REST API, the user sitemap and addresses such as ?author=1. Author pages that your theme links to stay public.', 'alastor' ) },
				{ id: 'rest', group: doors, type: 'radio', label: __( 'REST API', 'alastor' ), options: [
					{ value: 'open', label: __( 'Open', 'alastor' ), help: __( 'As WordPress delivers it.', 'alastor' ) },
					{ value: 'members', label: __( 'Only for people who are signed in', 'alastor' ), help: __( 'Forms, shops and payment services often need parts of it. Test your site afterwards.', 'alastor' ) },
				] },
				{ id: 'rest_allow', group: doors, type: 'list', mono: true, label: __( 'Parts that stay open', 'alastor' ), placeholder: 'contact-form-7/v1', when: ( v ) => v.rest === 'members', help: __( 'The start of the address after /wp-json/.', 'alastor' ), max: 100 },
				{ id: 'direct', groupNow: ( v ) => sprintf( /* translators: %s: number */ _n( 'Requests are kept for %s day.', 'Requests are kept for %s days.', Number( v.keep_days ), 'alastor' ), v.keep_days ), group: other, type: 'switch', label: __( 'This site is not behind a proxy or CDN', 'alastor' ), help: __( 'Only needed if ALASTOR wrongly reports a proxy. If there is one, all visitors share its address and a ban would lock everybody out.', 'alastor' ) },
				{ id: 'keep_days', group: other, type: 'number', label: __( 'Keep the request list for', 'alastor' ), unit: __( 'days', 'alastor' ), min: 1, max: 365, validate: range( 1, 365, __( 'Enter 1 to 365.', 'alastor' ) ) },
			] } />
			<Section title={ __( 'Early start', 'alastor' ) } description={ __( 'Normally the firewall starts after WordPress has loaded all plugins. A small extra file lets it check visitors before that. Program files that attackers open directly, without WordPress, are not covered by this.', 'alastor' ) }>
				<div className="al-stack">
					{ ! summary && <Skeleton lines={ 1 } /> }
					{ summary && summary.loader === 'foreign' && <Notice tone="warning" title={ __( 'The file wp-content/mu-plugins/alastor-firewall.php is not the one from ALASTOR', 'alastor' ) }>{ __( 'Look at it, then remove it yourself. ALASTOR does not touch it.', 'alastor' ) }</Notice> }
					{ summary && summary.loader !== 'foreign' && <div className="al-row">
						<Status value={ summary.loader === 'off' ? 'off' : 'on' } />
						<ConfirmAction path="/firewall/loader" args={ { on: summary.loader === 'off' } } label={ summary.loader === 'off' ? __( 'Switch on', 'alastor' ) : __( 'Switch off', 'alastor' ) } title={ summary.loader === 'off' ? __( 'Start the firewall early?', 'alastor' ) : __( 'Switch the early start off?', 'alastor' ) } onDone={ () => invalidate( '/firewall/summary' ) } />
					</div> }
				</div>
			</Section>
			<EarlyStart />
		</div>
	);
}
