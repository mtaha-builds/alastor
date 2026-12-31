/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */

import { useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Code, DataTable, Empty, Field, Input, JobProgress, KeyValue, Link, Load, Notice, Page, Section, SettingsForm, Severity, Tabs, Tag, Textarea, Time, api, fmt, invalidate, named, toast, useAction, useApi, useJob, useRoute, Switch } from '../../kit';
import './style.scss';

const TONES = () => ( {
	ok: [ 'ok', 'ok', __( 'Good', 'alastor' ) ],
	attention: [ 'medium', 'medium', __( 'Can be better', 'alastor' ) ],
	problem: [ 'high', 'high', __( 'Problem', 'alastor' ) ],
	info: [ 'info', 'info', __( 'For information', 'alastor' ) ],
	unknown: [ 'neutral', 'ask', __( 'Not checked', 'alastor' ) ],
} );
const State = ( { value } ) => {
	const [ tone, shape, label ] = TONES()[ value ] || TONES().unknown;
	return <Tag plain tone={ tone } shape={ shape }>{ label }</Tag>;
};
const KINDS = () => ( { config: __( 'Settings with passwords', 'alastor' ), code: __( 'Code history', 'alastor' ), log: __( 'Log', 'alastor' ), backup: __( 'Backup or database', 'alastor' ), phpinfo: __( 'PHP information', 'alastor' ), tool: __( 'Admin tool', 'alastor' ), version: __( 'Shows versions', 'alastor' ), listing: __( 'Folder list', 'alastor' ) } );
const VIEWS = () => ( { visitor: __( 'Visitor', 'alastor' ), search: __( 'From a search result', 'alastor' ), bot: __( 'Search engine', 'alastor' ) } );

function Cloak( { page } ) {
	return (
		<div className="al-stack">
			<p><Link to={ page.url }>{ page.url }</Link></p>
			{ page.notes.length ? <ul className="al-exposure-notes">{ page.notes.map( ( n ) => <li key={ n.text }><State value={ n.level } /> { n.text }</li> ) }</ul>
				: <p><State value={ page.views.visitor.status ? 'ok' : 'unknown' } /> { page.views.visitor.status ? __( 'All three got the same status, title, linked domains and scripts.', 'alastor' ) : __( 'The page did not answer.', 'alastor' ) }</p> }
			<DataTable label={ __( 'The same page, asked three times', 'alastor' ) } dense rows={ Object.entries( page.views ).map( ( [ id, v ] ) => ( { ...v, id } ) ) } rowLabel={ ( v ) => VIEWS()[ v.id ] } columns={ [
				{ id: 'id', label: __( 'Seen as', 'alastor' ), render: ( v ) => VIEWS()[ v.id ] },
				{ id: 'title', label: __( 'Title', 'alastor' ), priority: 2, render: ( v ) => <>{ v.title }{ v.location && <span className="al-dim"> { sprintf( /* translators: %s: address */ __( 'Sent to %s', 'alastor' ), v.location ) }</span> }</> },
				{ id: 'status', label: __( 'Status', 'alastor' ), width: 110, align: 'end', render: ( v ) => v.status || __( 'no answer', 'alastor' ) },
				{ id: 'words', label: __( 'Words', 'alastor' ), width: 90, align: 'end', render: ( v ) => fmt.number( v.words ) },
				{ id: 'links', label: __( 'Linked domains', 'alastor' ), width: 140, align: 'end', priority: 3, render: ( v ) => fmt.number( v.links.length ) },
			] } />
		</div>
	);
}

function Result( { state, run } ) {
	const [ url, setUrl ] = useState( '/' );
	const [ page, setPage ] = useState( null );
	const look = useAction( ( u ) => api.post( '/exposure/cloak', { url: u } ) );
	return (
		<Load state={ state }>
			{ ( { result: r, stale } ) => (
				<div className="al-stack al-stack--loose">
					<JobProgress run={ run } unit={ __( 'tests', 'alastor' ) } hideFinished />
					{ ! r && ! run.open && <Empty art="unread" title={ __( 'Not checked yet', 'alastor' ) } action={ <Button variant="primary" busy={ run.busy === 'start' } onClick={ () => run.start( {} ) }>{ __( 'Check now', 'alastor' ) }</Button> }>{ __( 'ALASTOR opens addresses on this site that attackers try first, and reads the certificate and the mail records of your domain. It asks only this site and the name server.', 'alastor' ) }</Empty> }
					{ r && <>
						{ stale && <Notice tone="warning" title={ __( 'The last check is more than two weeks old', 'alastor' ) } /> }
						<Section title={ __( 'Files anyone can open', 'alastor' ) } description={ sprintf( /* translators: 1: number of addresses, 2: number without an answer */ __( '%1$s addresses tried, %2$s without an answer.', 'alastor' ), fmt.number( r.tested ), fmt.number( r.unknown ) ) }>
							<DataTable
								label={ __( 'Open files', 'alastor' ) } rows={ r.files } rowKey="path" perPage={ 25 } sort={ { by: 'severity', dir: 'desc' } } rowLabel={ ( f ) => f.path }
								empty={ <Empty compact title={ __( 'None of the tried addresses opened', 'alastor' ) }>{ __( 'Files with unusual names can still be open. ALASTOR tries known names and private-looking files it finds in the main folders.', 'alastor' ) }</Empty> }
								detail={ ( f ) => <div className="al-stack"><p>{ f.advice }</p>{ f.closable && <p>{ __( 'The rule "Logs, backups and settings files are closed" covers this file.', 'alastor' ) } <Link to="/hardening?search=backups">{ __( 'Open Hardening', 'alastor' ) }</Link></p> }{ f.severity !== 'info' && <p><Link to={ `/findings?search=${ encodeURIComponent( f.path ) }` }>{ __( 'Open the finding to close or quarantine it', 'alastor' ) }</Link></p> }</div> }
								columns={ [
									{ id: 'path', label: __( 'Address', 'alastor' ), render: ( f ) => <Link to={ f.url }><span className="al-mono al-exposure-wrap">/{ f.path }</span></Link> },
									{ id: 'severity', label: __( 'Severity', 'alastor' ), width: 110, sortable: true, sortValue: ( f ) => [ 'info', 'low', 'medium', 'high', 'critical' ].indexOf( f.severity ), render: ( f ) => <Severity level={ f.severity } /> },
									{ id: 'kind', label: __( 'What it is', 'alastor' ), priority: 2, render: ( f ) => KINDS()[ f.kind ] || f.kind },
									{ id: 'size', label: __( 'Size', 'alastor' ), priority: 3, width: 100, align: 'end', render: ( f ) => ( f.size === null ? <span className="al-dim">{ __( 'unknown', 'alastor' ) }</span> : fmt.bytes( f.size ) ) },
								] }
							/>
						</Section>
						<Section title={ __( 'Certificate', 'alastor' ) }>
							<KeyValue items={ [
								{ label: __( 'State', 'alastor' ), value: <><State value={ r.certificate.state } /> { r.certificate.text }</> },
								{ label: __( 'Valid until', 'alastor' ), value: r.certificate.until && fmt.datetime( r.certificate.until ) },
								{ label: __( 'Issued by', 'alastor' ), value: r.certificate.issuer },
								{ label: __( 'For', 'alastor' ), value: r.certificate.names.join( ', ' ) },
							] } />
						</Section>
						<Section title={ __( 'Mail records', 'alastor' ) } description={ __( 'They make it harder to send forged mail in the name of your domain.', 'alastor' ) }>
							{ r.mail.local ? <p className="al-dim">{ __( 'This is a local test address without mail records.', 'alastor' ) }</p>
								: r.mail.rows.length ? <KeyValue items={ r.mail.rows.map( ( m ) => ( { label: m.name, value: <span className="al-stack al-stack--tight"><span><State value={ m.state } /> { m.text }</span>{ m.value && <span className="al-mono al-exposure-wrap">{ m.value }</span> }</span> } ) ) } />
									: <p className="al-dim">{ __( 'This server cannot ask the name server.', 'alastor' ) }</p> }
							{ ! r.mail.local && <p className="al-dim">{ __( 'DKIM is not tested, because its name differs at each mail provider.', 'alastor' ) }</p> }
						</Section>
						<Section title={ __( 'Response headers', 'alastor' ) } actions={ <Button size="sm" href="/hardening?group=browser">{ __( 'Set them under Hardening', 'alastor' ) }</Button> }>
							{ r.headers.length ? <KeyValue items={ r.headers.map( ( h ) => ( { label: h.name, value: <span className="al-exposure-header"><State value={ h.state } /><span className="al-mono al-exposure-wrap">{ h.value || __( 'not sent', 'alastor' ) }</span></span> } ) ) } /> : <p>{ __( 'The home page did not answer.', 'alastor' ) }</p> }
						</Section>
						<Section title={ __( 'The page as a search engine sees it', 'alastor' ) } description={ __( 'Hacked sites often show spam only to search engines or to people who come from one.', 'alastor' ) }>
							<div className="al-stack al-stack--loose">{ r.cloak.map( ( p ) => <Cloak key={ p.url } page={ p } /> ) }</div>
							<form className="al-exposure-form" onSubmit={ ( e ) => {
								e.preventDefault();
								look.run( url ).then( setPage, toast.error );
							} }>
								<Field label={ __( 'Compare another page of this site', 'alastor' ) }><Input mono value={ url } onChange={ setUrl } placeholder="/about/" /></Field>
								<Button type="submit" busy={ look.busy }>{ __( 'Compare', 'alastor' ) }</Button>
							</form>
							{ page && <Cloak page={ page } /> }
							<p className="al-dim">{ __( 'ALASTOR names itself as a search engine but asks from your own server. Malware that checks the address of the visitor can still hide. The URL inspection in Google Search Console shows what Google really got.', 'alastor' ) }</p>
						</Section>
					</> }
				</div>
			) }
		</Load>
	);
}

function SecurityTxt() {
	const state = useApi( '/exposure/securitytxt' );
	return (
		<div className="al-stack al-stack--loose">
			<p className="al-exposure-text">{ __( 'A small text file tells people who find a hole on your site how to reach you. It has a fixed address, so they know where to look.', 'alastor' ) }</p>
			<Load state={ state }>
				{ ( s ) => (
					<div className="al-stack">
						{ s.file && <Notice tone="warning" title={ __( 'There is already a file with this name', 'alastor' ) }>{ __( 'The server shows that file and not the text from here. Remove it from the folder .well-known if you want to use this form.', 'alastor' ) }</Notice> }
						{ s.subfolder && s.text && <Notice tone="info" title={ __( 'This site is in a subfolder', 'alastor' ) }>{ __( 'People look for the file at the top of the domain. Copy the text to a file there.', 'alastor' ) }</Notice> }
						{ s.text && s.expired && <Notice tone="danger" title={ __( 'The end date has passed, so readers ignore the text', 'alastor' ) } /> }
						{ s.text && ! s.expired && s.ends_soon && <Notice tone="warning" title={ __( 'The end date is less than 30 days away', 'alastor' ) } /> }
						<KeyValue items={ [ { label: __( 'Address', 'alastor' ), value: <Link to={ s.url }>{ s.url }</Link> }, { label: __( 'Now', 'alastor' ), value: s.live ? <State value={ s.same || ! s.text ? 'ok' : 'attention' } /> : __( 'Nothing is published there.', 'alastor' ), help: s.live && ( s.same ? __( 'The address shows the text below.', 'alastor' ) : __( 'The address shows another text than the one below.', 'alastor' ) ) } ] } />
						{ s.text && <Code block copy label="security.txt">{ s.text }</Code> }
					</div>
				) }
			</Load>
			<SettingsForm module="exposure" onSaved={ () => invalidate( '/exposure/securitytxt' ) } fields={ [
				{ id: 'txt_on', type: 'switch', label: __( 'Publish security.txt', 'alastor' ) },
				{ id: 'txt_contact', type: 'list', label: __( 'Contact', 'alastor' ), help: __( 'Everyone can read this. An email address, or the https address of a form.', 'alastor' ), placeholder: 'security@example.com', max: 5 },
				{ id: 'txt_expires', type: 'text', label: __( 'Valid until', 'alastor' ), help: __( 'Year-month-day, at most a year ahead. Left empty, ALASTOR sets eleven months.', 'alastor' ), placeholder: '2027-11-30', width: 180, optional: true },
				{ id: 'txt_languages', type: 'text', label: __( 'Languages you read', 'alastor' ), placeholder: 'en, fr', width: 180, optional: true },
				{ id: 'txt_policy', type: 'url', label: __( 'Page with your rules for reports', 'alastor' ), optional: true },
				{ id: 'txt_encryption', type: 'url', label: __( 'Address of your encryption key', 'alastor' ), optional: true },
				{ id: 'txt_thanks', type: 'url', label: __( 'Page where you thank people', 'alastor' ), optional: true },
			] } />
		</div>
	);
}

function Policy() {
	const state = useApi( '/exposure/csp' );
	const [ draft, setDraft ] = useState( null );
	const build = useAction( () => api.post( '/exposure/csp/suggest', {} ) );
	const save = useAction( ( values ) => api.put( '/settings/exposure', values ) );
	const other = useAction( ( fn ) => fn() );
	const after = () => {
		setDraft( null );
		return state.reload();
	};
	return (
		<Load state={ state }>
			{ ( d ) => {
				const text = draft ?? d.policy;
				const store = ( on ) => save.run( { csp_policy: text, csp_on: on } ).then( after ).then( () => toast.ok( on ? __( 'The policy is sent with every page. Browsers report and block nothing.', 'alastor' ) : __( 'Saved.', 'alastor' ) ), toast.error );
				return (
					<div className="al-stack al-stack--loose">
						<p className="al-exposure-text">{ __( 'A Content-Security-Policy tells browsers which domains may give scripts, styles and pictures to your pages. ALASTOR sends it in report-only mode: nothing is blocked, and you see what a real policy would stop.', 'alastor' ) }</p>
						<Section title={ __( 'Policy', 'alastor' ) } actions={ <Button size="sm" icon="code" busy={ build.busy } onClick={ () => build.run().then( ( a ) => {
							setDraft( a.policy );
							toast.ok( sprintf( /* translators: %s: number */ _n( 'Built from %s page. Read it, then save.', 'Built from %s pages. Read it, then save.', a.pages.length, 'alastor' ), fmt.number( a.pages.length ) ) );
						}, toast.error ) }>{ __( 'Build from my pages', 'alastor' ) }</Button> }>
							<div className="al-stack">
								<Field label={ __( 'One rule per line', 'alastor' ) } error={ save.error?.message }><Textarea mono rows={ 12 } value={ text } onChange={ setDraft } /></Field>
								<Switch checked={ d.on } busy={ save.busy } disabled={ ! text.trim() } onChange={ store } label={ __( 'Send in report-only mode', 'alastor' ) } help={ __( 'For visitors on the public pages, not in the dashboard.', 'alastor' ) } />
								<div className="al-row"><Button variant="primary" disabled={ text === d.policy } busy={ save.busy } onClick={ () => store( d.on ) }>{ __( 'Save policy', 'alastor' ) }</Button>{ draft !== null && draft !== d.policy && <Button variant="quiet" onClick={ () => setDraft( null ) }>{ __( 'Discard', 'alastor' ) }</Button> }</div>
								{ text.includes( "'unsafe-inline'" ) && <p className="al-dim">{ __( 'WordPress and most plugins put scripts into the page itself, so the policy allows that. It then stops scripts from unknown domains, but not a script an attacker puts into the page.', 'alastor' ) }</p> }
							</div>
						</Section>
						<Section title={ __( 'What browsers reported', 'alastor' ) } description={ __( 'Only the domain and the page are stored, no address of a visitor. Browser extensions cause reports too, so allow only what you know.', 'alastor' ) } actions={ d.reports.length > 0 && <Button size="sm" variant="quiet" icon="trash" busy={ other.busy } onClick={ () => other.run( () => api.delete( '/exposure/csp/reports' ) ).then( after, toast.error ) }>{ __( 'Clear', 'alastor' ) }</Button> }>
							<DataTable
								label={ __( 'Reports', 'alastor' ) } rows={ d.reports } perPage={ 25 } sort={ { by: 'hits', dir: 'desc' } } rowLabel={ ( r ) => r.source }
								empty={ <Empty compact title={ d.on ? __( 'No reports yet', 'alastor' ) : __( 'The policy is off, so nothing is reported', 'alastor' ) } /> }
								columns={ [
									{ id: 'source', label: __( 'Source', 'alastor' ), mono: true, render: ( r ) => <span className="al-exposure-wrap">{ r.source }</span> },
									{ id: 'directive', label: __( 'Rule', 'alastor' ), mono: true, priority: 2, width: 130 },
									{ id: 'hits', label: __( 'Reports', 'alastor' ), sortable: true, align: 'end', width: 100, priority: 2, render: ( r ) => fmt.number( r.hits ) },
									{ id: 'page', label: __( 'Last page', 'alastor' ), mono: true, priority: 3 },
									{ id: 'last_at', label: __( 'Last', 'alastor' ), priority: 3, width: 130, render: ( r ) => <Time value={ r.last_at } /> },
									{ id: 'do', label: __( 'Action', 'alastor' ), hideLabel: true, align: 'end', width: 110, render: ( r ) => ( r.allowed ? <span className="al-dim">{ __( 'Allowed', 'alastor' ) }</span> : <Button label={ named( __( 'Allow', 'alastor' ), r.source ) } size="sm" disabled={ draft !== null } onClick={ () => other.run( () => api.post( `/exposure/csp/allow/${ r.id }`, {} ) ).then( after, toast.error ) }>{ __( 'Allow', 'alastor' ) }</Button> ) },
								] }
							/>
						</Section>
						<Section title={ __( 'When the reports stay quiet', 'alastor' ) }>
							<p className="al-exposure-text">{ __( 'ALASTOR does not enforce the policy itself, because a missing domain breaks a page. After some weeks without unknown reports, your host can send the same text as "Content-Security-Policy".', 'alastor' ) }</p>
						</Section>
					</div>
				);
			} }
		</Load>
	);
}

function ExposureScreen() {
	const { parts } = useRoute();
	const state = useApi( '/exposure' );
	const run = useJob( { type: 'exposure.check' }, { onFinish: () => invalidate( '/exposure', '/findings', '/overview' ) } );
	const tab = [ 'securitytxt', 'policy', 'settings' ].includes( parts[ 0 ] ) ? parts[ 0 ] : 'result';
	return (
		<Page
			title={ __( 'Outside view', 'alastor' ) }
			intro={ __( 'What visitors, search engines and attackers see on this site.', 'alastor' ) }
			meta={ state.data?.checked_at && <span className="al-dim">{ __( 'Checked', 'alastor' ) } <Time value={ state.data.checked_at } /></span> }
			actions={ tab === 'result' && state.data?.result && <Button variant="primary" icon="refresh" busy={ run.busy === 'start' } disabled={ run.open } onClick={ () => run.start( {} ) }>{ __( 'Check now', 'alastor' ) }</Button> }
			tabs={ <Tabs label={ __( 'Outside view', 'alastor' ) } value={ tab } items={ [ { id: 'result', label: __( 'Result', 'alastor' ), to: '/exposure' }, { id: 'securitytxt', label: 'security.txt', to: '/exposure/securitytxt' }, { id: 'policy', label: __( 'Content policy', 'alastor' ), to: '/exposure/policy' }, { id: 'settings', label: __( 'Settings', 'alastor' ), to: '/exposure/settings' } ] } /> }
		>
			{ tab === 'result' && <Result state={ state } run={ run } /> }
			{ tab === 'securitytxt' && <SecurityTxt /> }
			{ tab === 'policy' && <Policy /> }
			{ tab === 'settings' && <SettingsForm module="exposure" fields={ [ { id: 'schedule', type: 'select', label: __( 'Check by itself', 'alastor' ), options: [ { value: 'weekly', label: __( 'Every week', 'alastor' ) }, { value: 'daily', label: __( 'Every day', 'alastor' ) }, { value: 'off', label: __( 'Only when I start it', 'alastor' ) } ] } ] } /> }
		</Page>
	);
}

export default {
	id: 'exposure', group: 'protection', order: 65, label: __( 'Outside view', 'alastor' ), icon: 'globe', component: ExposureScreen,
	keywords: 'exposure backups env git certificate tls spf dmarc security.txt csp cloaking headers',
	pages: [ { to: '/exposure/securitytxt', label: 'security.txt' }, { to: '/exposure/policy', label: __( 'Content policy (CSP)', 'alastor' ) } ],
};
