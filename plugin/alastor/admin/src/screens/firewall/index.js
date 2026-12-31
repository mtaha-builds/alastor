/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */

import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, ConfirmAction, Link, Load, Notice, Page, Status, Tabs, invalidate, useApi, useRoute } from '../../kit';
import { Requests } from './requests';
import { Rules, Exceptions } from './rules';
import { Addresses } from './addresses';
import { TestTool } from './test-tool';
import { FirewallSettings } from './settings';
import { Suggest } from './suggest';
import './style.scss';

function Mode( { data } ) {
	const mode = data.effective;
	const saved = data.mode;
	const texts = {
		block: [ 'on', __( 'Blocking', 'alastor' ), __( 'Requests that look like attacks are refused.', 'alastor' ) ],
		monitor: [ 'monitor', __( 'Monitor mode', 'alastor' ), __( 'ALASTOR writes down what it would block. Only addresses on your block list and your own blocking rules are refused.', 'alastor' ) ],
		off: [ 'off', __( 'Off', 'alastor' ), __( 'No request is checked.', 'alastor' ) ],
	};
	const [ status, label, text ] = texts[ mode ];
	const change = ( to, title, props ) => <ConfirmAction key={ to } path="/firewall/mode" args={ { mode: to } } title={ title } onDone={ () => invalidate( '/firewall', '/overview', '/settings/firewall' ) } { ...props } />;
	return (
		<div className="al-firewall-mode">
			<div>
				<Status value={ status }>{ label }</Status>
				<p>{ text }</p>
			</div>
			{ ! data.disabled && ! data.lockdown && <div className="al-row">
				{ saved !== 'block' && ! data.suggest && change( 'block', __( 'Switch blocking on?', 'alastor' ), { label: __( 'Switch blocking on', 'alastor' ), variant: 'primary', icon: 'shield' } ) }
				{ saved !== 'monitor' && change( 'monitor', __( 'Go to monitor mode?', 'alastor' ), { label: __( 'Monitor only', 'alastor' ) } ) }
				{ saved !== 'off' && change( 'off', __( 'Switch the firewall off?', 'alastor' ), { label: __( 'Switch off', 'alastor' ), variant: 'quiet', danger: true } ) }
			</div> }
		</div>
	);
}

function Notes( { data } ) {
	return (
		<>
			{ data.disabled && <Notice tone="warning" title={ __( 'The firewall is switched off in wp-config.php', 'alastor' ) }>{ __( 'Remove the line with ALASTOR_FIREWALL_DISABLE or ALASTOR_DISABLE to use it again.', 'alastor' ) }</Notice> }
			{ data.lockdown && <Notice tone="info" title={ __( 'A lockdown is on', 'alastor' ) }>{ __( 'The firewall blocks until the lockdown ends. Then it returns to the mode you chose.', 'alastor' ) }</Notice> }
			{ data.proxy && <Notice tone="warning" title={ __( 'Your site seems to be behind a proxy that ALASTOR does not know', 'alastor' ) } actions={ <Button size="sm" href="/settings">{ __( 'Open general settings', 'alastor' ) }</Button> }>
				{ sprintf( /* translators: 1: IP address, 2: header name. */ __( 'Requests arrive from %1$s with the header %2$s. All visitors may share that address, so automatic bans and request limits are paused. Add the proxy under General settings. If there is no proxy, say so under Firewall, Settings.', 'alastor' ), data.proxy.ip, data.proxy.header ) }
			</Notice> }
		</>
	);
}

function FirewallScreen() {
	const { parts } = useRoute();
	const tab = parts[ 0 ] && ! /^\d+$/.test( parts[ 0 ] ) ? parts[ 0 ] : 'requests';
	const state = useApi( '/firewall/summary' );
	const d = state.data;
	const View = { requests: Requests, rules: Rules, exceptions: Exceptions, addresses: Addresses, test: TestTool, settings: FirewallSettings }[ tab ] || Requests;
	return (
		<Page
			title={ __( 'Firewall', 'alastor' ) }
			intro={ __( 'Checks requests that reach WordPress. It is not a filter in front of your server: pages from a cache do not pass through it, and it cannot absorb a flood of traffic (DDoS). For that you need your host or a CDN.', 'alastor' ) }
			tabs={ <Tabs label={ __( 'Firewall', 'alastor' ) } value={ tab } items={ [
				{ id: 'requests', label: __( 'Requests', 'alastor' ), to: '/firewall' },
				{ id: 'rules', label: __( 'Rules', 'alastor' ), to: '/firewall/rules' },
				{ id: 'exceptions', label: __( 'Exceptions', 'alastor' ), to: '/firewall/exceptions', count: d?.exceptions || undefined },
				{ id: 'addresses', label: __( 'Addresses', 'alastor' ), to: '/firewall/addresses', count: d ? ( d.bans + d.lists ) || undefined : undefined },
				{ id: 'test', label: __( 'Test', 'alastor' ), to: '/firewall/test' },
				{ id: 'settings', label: __( 'Settings', 'alastor' ), to: '/firewall/settings' },
			] } /> }
		>
			{ tab === 'requests' && <Load state={ state }>{ ( data ) => (
				<div className="al-stack al-stack--loose">
					<Notes data={ data } />
					<Mode data={ data } />
					{ data.suggest && <Suggest { ...data.suggest } /> }
					{ data.patches > 0 && <p>{ sprintf( /* translators: %d: number of patches. */ _n( '%d virtual patch covers a known hole in an old version on this site.', '%d virtual patches cover known holes in old versions on this site.', data.patches, 'alastor' ), data.patches ) } <Link to="/firewall/rules">{ __( 'Show', 'alastor' ) }</Link></p> }
				</div>
			) }</Load> }
			<View summary={ d } waiting={ state.loading } id={ tab === 'requests' ? parts[ 0 ] : '' } />
		</Page>
	);
}

export default {
	id: 'firewall',
	group: 'protection',
	order: 40,
	label: __( 'Firewall', 'alastor' ),
	icon: 'firewall',
	component: FirewallScreen,
	keywords: 'waf block ip ban rules xmlrpc rest bots attack',
	pages: [
		{ to: '/firewall/rules', label: __( 'Firewall rules', 'alastor' ), icon: 'rules' },
		{ to: '/firewall/addresses', label: __( 'Blocked and allowed addresses', 'alastor' ), icon: 'ban' },
		{ to: '/firewall/test', label: __( 'Test the firewall rules', 'alastor' ), icon: 'play' },
		{ to: '/firewall/settings', label: __( 'Firewall settings', 'alastor' ), icon: 'settings' },
	],
};
