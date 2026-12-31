/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __, sprintf } from '@wordpress/i18n';
import { Button, Cell, DataTable, Empty, Filter, KeyValue, Link, Load, Notice, Page, Section, SettingsForm, Status, Tabs, Time, api, fmt, go, invalidate, toast, useAction, useApi, useRoute } from '../../kit';
import './style.scss';

const GOOGLE_NOTE = () => __( 'Google works to provide the most accurate and up-to-date information about unsafe web resources, but cannot guarantee that its information is comprehensive and error-free: some risky sites may not be identified, and some safe sites may be identified in error.', 'alastor' );
const ADVISORY = { webrisk: 'https://cloud.google.com/web-risk/docs/advisory', safebrowsing: 'https://developers.google.com/safe-browsing/v4/advisory' };

function State( { row } ) {
	if ( ! row ) {
		return <Status value="unknown">{ __( 'Not checked yet', 'alastor' ) }</Status>;
	}
	if ( row.state === 'listed' ) {
		return row.current
			? <Status value="problem">{ __( 'Listed', 'alastor' ) }</Status>
			: <Status value="outdated">{ __( 'Was listed. Check again', 'alastor' ) }</Status>;
	}
	if ( row.state === 'not_listed' ) {
		return row.current
			? <Status value="ok">{ __( 'No warning found', 'alastor' ) }</Status>
			: <Status value="outdated">{ __( 'No warning found, old result', 'alastor' ) }</Status>;
	}
	return <Status value="unknown">{ __( 'Not checked', 'alastor' ) }</Status>;
}

function Source( { s } ) {
	const listed = s.last?.state === 'listed';
	let detail = s.last?.message;
	if ( listed ) {
		/* translators: 1: date and time, 2: kind of warning. */
		detail = sprintf( __( 'Listed on %1$s: %2$s.', 'alastor' ), fmt.datetime( s.last.checked_at ), s.last.threats.join( ', ' ) );
	}
	if ( s.on && s.problem ) {
		return <><Status value="unknown">{ __( 'Cannot be checked', 'alastor' ) }</Status><p>{ s.problem }</p></>;
	}
	return (
		<>
			{ s.on ? <State row={ s.last } /> : <Status value="off">{ __( 'Off, nothing is sent', 'alastor' ) }</Status> }
			{ s.on && detail && <p>{ detail }</p> }
			{ s.on && s.last && <p className="al-dim"><Time value={ s.last.checked_at } prefix={ __( 'Checked', 'alastor' ) } /></p> }
			{ s.on && listed && s.google && <p className="al-dim"><Link to={ ADVISORY[ s.id ] }>{ __( 'Advisory provided by Google', 'alastor' ) }</Link>. { GOOGLE_NOTE() }</p> }
		</>
	);
}

function Now() {
	const state = useApi( '/reputation' );
	const check = useAction( () => api.post( '/reputation/check' ) );
	const run = () => check.run().then( ( d ) => {
		state.setData( d );
		invalidate( '/reputation/history', '/overview' );
		toast.ok( __( 'Check finished', 'alastor' ) );
	}, toast.error );
	return (
		<Load state={ state }>
			{ ( d ) => {
				const on = d.sources.filter( ( s ) => s.on );
				const listed = on.some( ( s ) => s.last?.state === 'listed' );
				return (
					<>
						{ ! on.length && (
							<Empty art="unread" title={ __( 'No service is turned on', 'alastor' ) } action={ <Button variant="primary" href="/reputation/settings">{ __( 'Choose services', 'alastor' ) }</Button> }>
								<p>{ __( 'ALASTOR sends nothing until you choose. One service works without an account.', 'alastor' ) }</p>
							</Empty>
						) }
						{ on.length > 0 && (
							<Section
								title={ d.address }
								description={ d.next ? sprintf( /* translators: %s: date and time. */ __( 'ALASTOR asks once a day. Next check: %s.', 'alastor' ), fmt.datetime( d.next ) ) : undefined }
								actions={ <Button variant="primary" icon="refresh" busy={ check.busy } onClick={ run }>{ __( 'Check now', 'alastor' ) }</Button> }
							>
								<KeyValue items={ d.sources.map( ( s ) => ( { key: s.id, label: s.name, value: <Source s={ s } /> } ) ) } />
								<p className="al-dim">{ __( '"No warning found" means only that this service did not list the address when asked. It does not prove that the site is clean.', 'alastor' ) }</p>
							</Section>
						) }
						<Steps listed={ listed } host={ d.host } address={ d.address } scanner={ d.scanner } />
					</>
				);
			} }
		</Load>
	);
}

function Steps( { listed, host, address, scanner } ) {
	const q = encodeURIComponent( address );
	return (
		<>
			<Section title={ listed ? __( 'Get the warning removed', 'alastor' ) : __( 'If a service warns about your site', 'alastor' ) } description={ __( 'Only the service that lists the site can remove the warning. ALASTOR cannot do it for you, and nobody can speed it up for money.', 'alastor' ) }>
				<ol className="al-reputation-steps">
					<li>{ __( 'Find and remove the cause first. A review of a site that is still infected fails and costs time.', 'alastor' ) } { scanner && <Link to="/scanner">{ __( 'Open the malware scanner', 'alastor' ) }</Link> }</li>
					<li>{ __( 'Change the passwords of administrators and update all plugins and themes, so that it does not come back.', 'alastor' ) }</li>
					<li>
						{ __( 'For a warning from Google: open the security issues report in Search Console, read which pages are affected, and choose "Request review" when all of them are repaired. Say what was wrong and what you did. A review takes from a few days to a few weeks.', 'alastor' ) }{ ' ' }
						<Link to="https://search.google.com/search-console/security-issues">{ __( 'Open Search Console', 'alastor' ) }</Link>{ ' · ' }
						<Link to="https://support.google.com/webmasters/answer/9044101">{ __( 'Read the help from Google', 'alastor' ) }</Link>
					</li>
					<li>{ __( 'If Google calls the site phishing and that is wrong, report the mistake.', 'alastor' ) } <Link to="https://safebrowsing.google.com/safebrowsing/report_error/">{ __( 'Report an incorrect phishing warning', 'alastor' ) }</Link></li>
					<li>{ sprintf( /* translators: %s: host name. */ __( 'For a warning from Cloudflare: ask for another category for %s. No account is needed. Cloudflare does not promise to accept it.', 'alastor' ), host ) } <Link to="https://radar.cloudflare.com/domains/feedback">{ __( 'Open the Cloudflare form', 'alastor' ) }</Link></li>
					<li>{ __( 'Then press "Check now". It can take a day until every browser stops the warning.', 'alastor' ) }</li>
				</ol>
			</Section>
			<Section title={ __( 'Look it up yourself', 'alastor' ) } description={ __( 'This page opens in your browser. ALASTOR does not read it.', 'alastor' ) }>
				<p><Link to={ `https://transparencyreport.google.com/safe-browsing/search?url=${ q }` }>{ __( 'Safe Browsing site status at Google', 'alastor' ) }</Link></p>
			</Section>
		</>
	);
}

function History() {
	const { query } = useRoute();
	const changes = query.changes || '';
	return (
		<div>
			<div className="al-toolbar"><Filter label={ __( 'Show', 'alastor' ) } value={ changes } onChange={ ( v ) => go( { changes: v }, { replace: true } ) } options={ [ { value: '1', label: __( 'Only changes', 'alastor' ) } ] } /></div>
			<DataTable
				label={ __( 'Earlier checks', 'alastor' ) } path="/reputation/history" params={ { changes } } syncUrl
				filtered={ !! changes } onClearFilters={ () => go( { changes: '' }, { replace: true } ) }
				empty={ <Empty art="book" title={ __( 'No checks yet', 'alastor' ) }><p>{ __( 'Each check is listed here with its answer.', 'alastor' ) }</p></Empty> }
				rowLabel={ ( r ) => r.name }
				columns={ [
					{ id: 'name', label: __( 'Service', 'alastor' ), lines: 2, render: ( r ) => <Cell title={ r.name } detail={ r.message || r.threats.join( ', ' ) } /> },
					{ id: 'state', label: __( 'Answer', 'alastor' ), render: ( r ) => ( { listed: <Status value="problem">{ __( 'Listed then', 'alastor' ) }</Status>, not_listed: <Status value="ok">{ __( 'No warning found', 'alastor' ) }</Status> }[ r.state ] || <Status value="unknown">{ __( 'Not checked', 'alastor' ) }</Status> ) },
					{ id: 'changed', label: __( 'Change', 'alastor' ), priority: 3, render: ( r ) => ( r.changed ? __( 'New answer', 'alastor' ) : '\u2013' ) },
					{ id: 'checked_at', label: __( 'When', 'alastor' ), priority: 2, nowrap: true, render: ( r ) => <Time value={ r.checked_at } exact /> },
				] }
			/>
		</div>
	);
}

function Settings() {
	return (
		<SettingsForm module="reputation" onSaved={ () => invalidate( '/reputation' ) } fields={ [
			{ id: 'cloudflare_on', group: __( 'Without an account', 'alastor' ), type: 'switch', label: __( 'Ask Cloudflare 1.1.1.1 for Families', 'alastor' ), help: __( 'Once a day, ALASTOR sends the domain name of this site to Cloudflare and learns whether its malware filter blocks it. Free, no key.', 'alastor' ) },
			{ id: 'site_use', group: __( 'Google, with your own key', 'alastor' ), groupHelp: __( 'Google offers two services with different terms. ALASTOR sends the address of your home page and your key, once a day. The key is stored encrypted.', 'alastor' ), type: 'radio', label: __( 'What is this site used for?', 'alastor' ), options: [
				{ value: 'business', label: __( 'Business', 'alastor' ), help: __( 'A shop, a company, a site with adverts, or anything else that earns money.', 'alastor' ) },
				{ value: 'private', label: __( 'Private or non-commercial', 'alastor' ), help: __( 'When in doubt, choose Business.', 'alastor' ) },
			] },
			{ id: 'webrisk_on', group: __( 'Google, with your own key', 'alastor' ), type: 'switch', label: __( 'Ask Google Web Risk', 'alastor' ), help: __( 'Allowed for every site. Google includes 100,000 questions a month at no charge (read on 28 December 2026); ALASTOR asks about 30. Google may want a billing account.', 'alastor' ) },
			{ id: 'webrisk_key', group: __( 'Google, with your own key', 'alastor' ), type: 'secret', label: __( 'Web Risk API key', 'alastor' ), help: <Link to="https://cloud.google.com/web-risk/docs/detect-malicious-urls">{ __( 'How to turn on Web Risk and get a key', 'alastor' ) }</Link>, when: ( v ) => v.webrisk_on },
			{ id: 'safebrowsing_on', group: __( 'Google, with your own key', 'alastor' ), type: 'switch', label: __( 'Ask Google Safe Browsing', 'alastor' ), help: __( 'Google allows this one only for non-commercial use. Free.', 'alastor' ), when: ( v ) => v.site_use === 'private' || v.safebrowsing_on, warning: ( v ) => ( v.safebrowsing_on && v.site_use !== 'private' ? __( 'Turn this off for a business site and use Web Risk.', 'alastor' ) : '' ) },
			{ id: 'safebrowsing_key', group: __( 'Google, with your own key', 'alastor' ), type: 'secret', label: __( 'Safe Browsing API key', 'alastor' ), help: <Link to="https://developers.google.com/safe-browsing/v4/get-started">{ __( 'How to get a key', 'alastor' ) }</Link>, when: ( v ) => v.safebrowsing_on && v.site_use === 'private' },
		] }>
			{ () => <Notice title={ __( 'These are outside services', 'alastor' ) }><p>{ __( 'They see the address of your server and what is listed above, never data about your visitors. Each has its own terms:', 'alastor' ) } <Link to="https://www.cloudflare.com/website-terms/">Cloudflare</Link>, <Link to="https://cloud.google.com/terms/service-terms">Google Web Risk</Link>, <Link to="https://developers.google.com/safe-browsing/terms">Google Safe Browsing</Link>.</p></Notice> }
		</SettingsForm>
	);
}

function ReputationScreen() {
	const tab = useRoute().parts[ 0 ] || 'now';
	const View = { now: Now, history: History, settings: Settings }[ tab ] || Now;
	return (
		<Page title={ __( 'Site reputation', 'alastor' ) } intro={ __( 'Do browsers and filters warn people about this site?', 'alastor' ) } tabs={ <Tabs label={ __( 'Site reputation', 'alastor' ) } value={ tab } items={ [
			{ id: 'now', label: __( 'Now', 'alastor' ), to: '/reputation' },
			{ id: 'history', label: __( 'History', 'alastor' ), to: '/reputation/history' },
			{ id: 'settings', label: __( 'Services', 'alastor' ), to: '/reputation/settings' },
		] } /> }>
			<View />
		</Page>
	);
}

export default {
	id: 'reputation', group: 'protection', order: 70, label: __( 'Site reputation', 'alastor' ), icon: 'globe', component: ReputationScreen,
	keywords: 'google blacklist blocklist safe browsing web risk warning',
	pages: [ { to: '/reputation/history', label: __( 'Reputation history', 'alastor' ) }, { to: '/reputation/settings', label: __( 'Reputation services', 'alastor' ) } ],
};
