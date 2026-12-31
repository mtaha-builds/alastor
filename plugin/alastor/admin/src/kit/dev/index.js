/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */

// A page with every component, for looking at and testing the kit. It is a separate entry and is
// never part of the production bundle. See docs/development/ui-kit.md.
import '../../styles/index.scss';
import { createRoot, useState } from '@wordpress/element';
import { App } from '../../app/App';
import { setScreens } from '../../app/registry';
import * as K from '..';

const { Page, Section, Panel, Button, Tag, Severity, Confidence, Status, Load, useApi } = K;
const NOW = Math.floor( Date.now() / 1000 );
const DIFF = '--- a/x\n+++ b/x\n@@ -12,6 +12,7 @@ function theme_setup()\n \tadd_theme_support( \'title-tag\' );\n \tadd_theme_support( \'post-thumbnails\' );\n-\tregister_nav_menus( array( \'main\' => \'Main\' ) );\n+\tregister_nav_menus( array( \'main\' => \'Main menu\' ) );\n+\tadd_action( \'init\', \'theme_extra\' );\n }\n \n add_action( \'after_setup_theme\', \'theme_setup\' );\n@@ -88,5 +89,4 @@\n \treturn $out;\n-\t// old note\n }\n \n';
const series = Array.from( { length: 30 }, ( _, i ) => ( { label: K.fmt.shortDay( NOW - ( 29 - i ) * 86400 ), tip: K.fmt.day( NOW - ( 29 - i ) * 86400 ), values: [ Math.round( 14 + 11 * Math.sin( i / 3 ) + ( i % 5 ) * 2 ), Math.round( 6 + 5 * Math.cos( i / 4 ) ), i % 6 ] } ) );

function Findings() {
	const { query, go } = K.useRoute();
	const [ row, setRow ] = useState( null );
	const severity = query.severity || [];
	const filtered = !! ( severity.length || query.search || query.state );
	const clear = () => go( { severity: '', search: '', state: '' }, { replace: true } );
	return (
		<Page title="Findings" intro="Everything ALASTOR found on this site, with the evidence for it." actions={ <><Button icon="download">Export</Button><Button variant="primary" icon="scan">Start scan</Button></> }>
			<div>
				<K.Toolbar actions={ <Button icon="refresh" variant="quiet" label="Refresh" /> }>
					<K.Search value={ query.search } placeholder="Search findings" onChange={ ( search ) => go( { search }, { replace: true } ) } />
					<K.Filter label="Severity" multiple value={ severity } options={ K.SEVERITIES.map( ( v ) => ( { value: v, label: K.severityLabel( v ), mark: <Severity level={ v } />, count: 4 } ) ) } onChange={ ( v ) => go( { severity: v }, { replace: true } ) } />
					<K.Filter label="Status" value={ query.state } options={ [ 'new', 'acknowledged', 'resolved' ].map( ( v ) => ( { value: v, label: K.statusLabel( v ) } ) ) } onChange={ ( v ) => go( { state: v }, { replace: true } ) } />
				</K.Toolbar>
				<K.DataTable
					label="Findings" path="/findings" syncUrl selectable params={ { severity, search: query.search, status: query.state } } filtered={ filtered } onClearFilters={ clear } rowLabel={ ( r ) => r.title } onRow={ setRow }
					sort={ { by: 'severity', dir: 'desc' } }
					bulk={ ( rows, done ) => <Button size="sm" onClick={ () => {
						K.toast.ok( `${ rows.length } acknowledged` );
						done();
					} }>Acknowledge</Button> }
					columns={ [
						{ id: 'severity', label: 'Severity', sortable: true, width: 108, render: ( r ) => <Severity level={ r.severity } /> },
						{ id: 'title', label: 'Finding', lines: 2, render: ( r ) => <K.Cell title={ r.title } detail={ <K.Path value={ r.object } short max={ 52 } /> } /> },
						{ id: 'confidence', label: 'Confidence', width: 124, priority: 3, render: ( r ) => <Confidence level={ r.confidence } /> },
						{ id: 'status', label: 'Status', width: 138, priority: 2, render: ( r ) => <Status value={ r.status } /> },
						{ id: 'last_seen', label: 'Last seen', sortable: true, width: 116, priority: 3, nowrap: true, render: ( r ) => <K.Time value={ r.last_seen } /> },
					] }
				/>
			</div>
			<K.Drawer open={ !! row } onClose={ () => setRow( null ) } size="lg" title={ row?.title } description={ row && <Severity level={ row.severity } /> } footer={ <Button variant="primary" onClick={ () => setRow( null ) }>Done</Button> }>
				{ row && <div className="al-stack"><K.KeyValue items={ [ { label: 'File', value: <K.Path value={ row.object } copy /> }, { label: 'SHA-256', value: <K.Hash value="9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08" /> }, { label: 'Confidence', value: <Confidence level={ row.confidence } /> }, { label: 'First seen', value: <K.Time value={ row.last_seen - 86400 * 3 } exact /> } ] } /><K.Diff text={ DIFF } path={ row.object } from="Official 6.5" to="On this site" /></div> }
			</K.Drawer>
		</Page>
	);
}

function Look() {
	const [ s, setS ] = useState( { on: true, off: false, check: true, radio: 'monitor', list: [ '10.0.0.4', '192.168.1.0/24' ], tab: 'a', text: 'wp-content/uploads', n: 30 } );
	const set = ( k ) => ( v ) => setS( ( x ) => ( { ...x, [ k ]: v } ) );
	const run = K.useJob( { type: 'scan' } );
	const missing = useApi( '/nothing' );
	return (
		<Page title="Components" intro="Every part of the interface on one page." meta={ <><Status value="completed" /><span className="al-dim">Checked <K.Time value={ NOW - 7200 } /></span></> } actions={ <K.ConfirmAction path="/demo/quarantine" args={ { id: 1 } } label="Quarantine" title="Quarantine this file?" danger variant="default" icon="quarantine" reason /> } tabs={ <K.Tabs label="Parts" value={ s.tab } onChange={ set( 'tab' ) } items={ [ { id: 'a', label: 'Everything' }, { id: 'b', label: 'Changed files', count: 12 }, { id: 'c', label: 'Baseline' } ] } /> }>
			<Section title="Scan" description="The horizon shows how far the work has come.">
				<Panel><K.JobProgress run={ run } unit="files" /></Panel>
			</Section>
			<K.Diptych
				left={ <Section title="What happened" description="In the last 30 days."><K.Figures><K.Figure value={ 1284 } label="Blocked requests" detail="31 today" to="/findings" /><K.Figure value={ 7 } label="Changed files" /></K.Figures></Section> }
				right={ <Section title="Where someone could get in" description="Or come back."><K.Figures><K.Figure value={ 2 } label="Vulnerable plugins" tone="high" /><K.Figure value={ 1 } label="Unknown administrator" tone="critical" /></K.Figures></Section> }
			/>
			<Section title="Severity, confidence and status">
				<div className="al-stack">
					<div className="al-row" style={ { gap: 20 } }>{ K.SEVERITIES.map( ( v ) => <Severity key={ v } level={ v } /> ) }</div>
					<div className="al-row">{ K.SEVERITIES.map( ( v ) => <Severity key={ v } level={ v } plain={ false } count={ 3 } /> ) }<Tag>Heuristic</Tag><Tag tone="ok" shape="ok">Verified</Tag></div>
					<div className="al-row" style={ { gap: 20 } }>{ [ 'confirmed', 'high', 'medium', 'low' ].map( ( v ) => <Confidence key={ v } level={ v } /> ) }</div>
					<div className="al-row" style={ { gap: 20 } }>{ [ 'new', 'investigating', 'reopened', 'resolved', 'dismissed', 'running', 'failed', 'unknown', 'monitor' ].map( ( v ) => <Status key={ v } value={ v } /> ) }</div>
				</div>
			</Section>
			<Section title="Buttons">
				<div className="al-row"><Button variant="primary">Start scan</Button><Button>Export</Button><Button icon="refresh">Refresh</Button><Button variant="danger">Delete</Button><Button variant="quiet">Cancel</Button><Button variant="link">Show all</Button><Button busy variant="primary">Saving</Button><Button disabled>Disabled</Button><Button size="sm" icon="plus">Add</Button><K.Menu items={ [ { label: 'Open', icon: 'eye' }, { label: 'Restore', icon: 'undo', detail: 'Puts the file back where it was' }, '-', { label: 'Delete', icon: 'trash', danger: true } ] } /></div>
			</Section>
			<Section title="Messages">
				<div className="al-stack"><K.Notice tone="info" title="Monitor mode">Requests are recorded and not blocked.</K.Notice><K.Notice tone="warning" title="41 files could not be read" actions={ <Button size="sm">Show files</Button> }>They were not checked.</K.Notice><K.Notice tone="danger">The backup could not be written.</K.Notice><K.Notice tone="ok">All core files match the official checksums.</K.Notice><div className="al-row"><Button onClick={ () => K.toast.ok( 'Settings saved' ) }>Toast</Button><Button onClick={ () => K.toast.ok( 'File quarantined', { detail: 'wp-content/uploads/a.php', action: { label: 'Undo', run: () => {} } } ) }>With undo</Button><Button onClick={ () => K.toast.error( 'The file could not be moved' ) }>Error</Button></div></div>
			</Section>
			<Section title="Controls">
				<div className="al-columns">
					<div className="al-stack al-stack--loose">
						<K.Field label="Folder" help="Relative to the WordPress folder." optional><K.Input value={ s.text } onChange={ set( 'text' ) } mono /></K.Field>
						<K.Field label="Largest file" error="Enter a size between 1 and 64 MB."><K.Input type="number" unit="MB" value={ s.n } onChange={ set( 'n' ) } /></K.Field>
						<K.Field label="Schedule"><K.Select value="daily" options={ [ { value: 'daily', label: 'Every day' }, { value: 'weekly', label: 'Every week' } ] } onChange={ () => {} } /></K.Field>
						<K.Field label="API key"><K.Input type="password" value="abc" onChange={ () => {} } /></K.Field>
						<K.Field label="Note"><K.Textarea rows={ 2 } value="" onChange={ () => {} } placeholder="Why this is safe" /></K.Field>
					</div>
					<div className="al-stack al-stack--loose">
						<div className="al-stack"><K.Switch label="Check uploads" help="Finds PHP files where only media belongs." checked={ s.on } onChange={ set( 'on' ) } /><K.Switch label="Follow large files" checked={ s.off } onChange={ set( 'off' ) } /><K.Checkbox label="Include themes" checked={ s.check } onChange={ set( 'check' ) } /></div>
						<K.Field group label="Firewall mode"><K.Radios value={ s.radio } onChange={ set( 'radio' ) } options={ [ { value: 'off', label: 'Off' }, { value: 'monitor', label: 'Monitor', help: 'Records what would be blocked.' }, { value: 'block', label: 'Block', help: 'Stops matching requests.' } ] } /></K.Field>
						<K.Field label="Allowed addresses"><K.ListInput value={ s.list } onChange={ set( 'list' ) } placeholder="IP address or range" validate={ ( v ) => ( /^[\d./:a-f]+$/i.test( v ) ? '' : `${ v } is not an IP address or range.` ) } /></K.Field>
					</div>
				</div>
			</Section>
			<Section title="Charts">
				<div className="al-columns" style={ { '--al-column': '380px' } }><K.BarChart title="Blocked requests per day" data={ series.map( ( d ) => ( { ...d, values: [ d.values[ 0 ] ] } ) ) } /><K.LineChart title="Failed logins per day" data={ series } series={ [ { label: 'Unknown user' }, { label: 'Wrong password' } ] } /><K.BarChart title="Requests by result" data={ series } series={ [ { label: 'Blocked' }, { label: 'Limited' }, { label: 'Monitored' } ] } /><div className="al-stack"><K.Meter label="Backup space" value={ 7.2 } max={ 10 } detail="7.2 GB of 10 GB" /><K.Meter label="Vault" value={ 9.7 } max={ 10 } detail="97 MB of 100 MB" /></div></div>
			</Section>
			<Section title="Evidence">
				<div className="al-stack"><K.Diff text={ DIFF } path="wp-content/themes/site/functions.php" from="Baseline, 3 Dec" to="Now" /><K.Code block label="wp-content/uploads/2026/12/cache.php" start={ 41 } mark={ 43 }>{ '<?php\n$name = $_GET[ "file" ];\n$text = str_rot13( $name );\necho strlen( $text );\n' }</K.Code></div>
			</Section>
			<Section title="Timeline"><K.Timeline items={ [ { id: 1, time: NOW - 600, title: 'File quarantined', detail: 'wp-content/uploads/a.php', tone: 'ok', actor: 'admin' }, { id: 2, time: NOW - 5000, title: 'New administrator created', tone: 'critical', detail: 'support_user' }, { id: 3, time: NOW - 90000, title: 'Scan completed', detail: '12,408 files, 3 findings' } ] } /></Section>
			<Section title="States">
				<div className="al-columns" style={ { '--al-column': '380px' } }><Panel><K.Empty title="No findings" action={ <Button>Start scan</Button> }>The last scan found nothing that matches the supported indicators.</K.Empty></Panel><Load state={ missing }>{ () => null }</Load><Panel title="Loading"><K.Skeleton lines={ 5 } /></Panel></div>
			</Section>
		</Page>
	);
}

const Broken = () => {
	throw new Error( 'Shown on purpose by the kit page' );
};
const Settings = () => (
	<Page title="General" narrow intro="These settings apply to the whole site.">
		<K.SettingsForm module="general" fields={ [
			{ id: 'mode', group: 'Protection', type: 'radio', label: 'Mode', options: [ { value: 'monitor', label: 'Monitor', help: 'Records only.' }, { value: 'block', label: 'Block' } ], warning: ( v ) => v.mode === 'block' && 'Test the site after you switch this on.' },
			{ id: 'uploads', group: 'Protection', type: 'switch', label: 'Check uploads', help: 'Finds PHP files where only media belongs.' },
			{ id: 'days', group: 'Data', type: 'number', label: 'Keep events for', unit: 'days', min: 1, max: 365, validate: ( v ) => ( v >= 1 && v <= 365 ? '' : 'Enter 1 to 365 days.' ) },
			{ id: 'key', group: 'Data', type: 'secret', label: 'API key', help: 'Stored encrypted.' },
			{ id: 'skip', group: 'Data', type: 'list', label: 'Folders to skip', placeholder: 'wp-content/cache' },
		] } />
	</Page>
);
const none = ( label ) => () => <Page title={ label }><K.Empty /></Page>;
setScreens( [
	{ id: 'overview', group: 'overview', order: 1, label: 'Overview', icon: 'overview', component: Look },
	{ id: 'scan-centre', group: 'overview', order: 2, label: 'Scan centre', icon: 'target', component: none( 'Scan centre' ) },
	{ id: 'findings', group: 'overview', order: 3, label: 'Findings', icon: 'findings', component: Findings, badge: { path: '/overview', read: ( d ) => d.findings.open, label: 'open' } },
	{ id: 'incidents', group: 'overview', order: 4, label: 'Incidents', icon: 'incidents', component: none( 'Incidents' ) },
	...[ [ 'scanner', 'Malware scanner', 'scan' ], [ 'integrity', 'File integrity', 'integrity' ], [ 'persistence', 'Persistence', 'persistence' ], [ 'vulnerabilities', 'Vulnerabilities', 'vulnerabilities' ], [ 'firewall', 'Firewall', 'firewall' ], [ 'login', 'Login security', 'login' ], [ 'hardening', 'Hardening', 'hardening' ], [ 'database', 'Database', 'database' ] ].map( ( [ id, label, icon ], i ) => ( { id, group: 'protection', order: i, label, icon, component: id === 'hardening' ? Broken : none( label ) } ) ),
	...[ [ 'backups', 'Backups', 'backups' ], [ 'reports', 'Reports', 'reports' ], [ 'activity', 'Activity log', 'activity' ], [ 'notifications', 'Notifications', 'notifications' ] ].map( ( [ id, label, icon ], i ) => ( { id, group: 'operations', order: i, label, icon, component: none( label ) } ) ),
	{ id: 'general', group: 'configuration', order: 1, label: 'General', icon: 'settings', component: Settings },
	...[ [ 'rules', 'Detection rules', 'rules' ], [ 'privacy', 'Privacy', 'privacy' ], [ 'diagnostics', 'Diagnostics', 'diagnostics' ], [ 'about', 'About', 'about' ] ].map( ( [ id, label, icon ], i ) => ( { id, group: 'configuration', order: 5 + i, label, icon, component: none( label ) } ) ),
] );
createRoot( document.getElementById( 'alastor-root' ) ).render( <App /> );
