/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useRef, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Ask, Button, Code, DataTable, Empty, JobProgress, KeyValue, Link, Load, Notice, Page, Path, Section, Skeleton, Status, Tabs, Time, announceJob, api, fmt, invalidate, toast, useAction, useApi, useJob } from '../../kit';
import './style.scss';

const REASONS = () => ( {
	unreadable: __( 'Could not be opened', 'alastor' ),
	too_large: __( 'Program file larger than the limit', 'alastor' ),
	partial: __( 'Only partly analysed', 'alastor' ),
	link: __( 'Reached only through a link', 'alastor' ),
	gone: __( 'Disappeared during the scan', 'alastor' ),
	time: __( 'Time limit reached', 'alastor' ),
	special: __( 'Not a normal file', 'alastor' ),
	too_deep: __( 'Folder too deep', 'alastor' ),
	error: __( 'Error while checking', 'alastor' ),
	outside: __( 'Lies outside the WordPress folder', 'alastor' ),
} );

function Run( { d } ) {
	return (
		<Section title={ __( 'Run the scan', 'alastor' ) } description={ __( 'You need a terminal on the server (SSH), or the terminal in your hosting panel. The scan only reads files. It changes nothing.', 'alastor' ) }>
			<div className="al-stack al-stack--loose">
				{ ! d.exists && <Notice tone="danger" title={ __( 'The scan file is missing', 'alastor' ) }>{ __( 'The file tools/alastor-scan.php is not in the ALASTOR folder. Install ALASTOR again from a fresh download.', 'alastor' ) }</Notice> }
				{ ! d.php_ok && <Notice tone="warning" title={ __( 'PHP for the command line was not found', 'alastor' ) }>{ __( 'The commands use "php". If the server does not know it, ask your host for the path of PHP 8.2 or newer.', 'alastor' ) }</Notice> }
				<Code block copy wrap label={ __( 'Look at the result in the terminal', 'alastor' ) }>{ d.commands.look }</Code>
				<Code block copy wrap label={ __( 'Save the result, to import it below', 'alastor' ) }>{ d.commands.save }</Code>
				<p className="al-dim">{ sprintf( /* translators: %s: path of a file. */ __( 'The result is saved as %s, outside the site. Copy it to your computer, import it here, then delete it.', 'alastor' ), d.commands.file ) } { d.commands.system === 'windows' && __( 'Use the Command Prompt, not PowerShell.', 'alastor' ) }</p>
				<p className="al-dim">{ __( '"--online" gets the official checksums from api.wordpress.org and sends the WordPress version and language. Without a network, download the checksums yourself and use "--checksums=FILE". "--help" lists all options.', 'alastor' ) }</p>
			</div>
		</Section>
	);
}

function About() {
	return (
		<Section title={ __( 'Why scan from outside?', 'alastor' ) }>
			<div className="al-columns al-outside-about">
				<div className="al-stack">
					<h3>{ __( 'What makes it stronger', 'alastor' ) }</h3>
					<ul className="al-bullets">
						<li>{ __( 'WordPress, plugins and themes are not loaded, so malware in them does not run and cannot switch the scan off or filter its result.', 'alastor' ) }</li>
						<li>{ __( 'It works when ALASTOR is deactivated, or when the site does not open any more.', 'alastor' ) }</li>
						<li>{ __( 'It checks its own files and rules first. For the best result, unpack a fresh download of ALASTOR outside the site, run tools/alastor-scan.php from there and keep the --path option.', 'alastor' ) }</li>
					</ul>
				</div>
				<div className="al-stack">
					<h3>{ __( 'What it cannot see', 'alastor' ) }</h3>
					<ul className="al-bullets">
						<li>{ __( 'The database: users, options, posts and scheduled tasks. The malware scanner reads those.', 'alastor' ) }</li>
						<li>{ __( 'Files outside the WordPress folder, and folders reached through a link.', 'alastor' ) }</li>
						<li>{ __( 'Malware that no rule describes yet, and code that runs only in memory.', 'alastor' ) }</li>
						<li>{ __( 'A server that is taken over itself. Then PHP or the system can lie to every program on it.', 'alastor' ) }</li>
					</ul>
				</div>
			</div>
		</Section>
	);
}

function Files( { last } ) {
	const [ tab, setTab ] = useState( 'must_use' );
	const names = {
		must_use: __( 'Must-use plugins', 'alastor' ),
		drop_ins: __( 'Drop-ins', 'alastor' ),
		uploads_php: __( 'PHP in uploads', 'alastor' ),
		recent: __( 'Changed recently', 'alastor' ),
		unread: __( 'Not checked', 'alastor' ),
	};
	const why = REASONS();
	const rows = tab === 'unread'
		? last.unread.examples.map( ( x, i ) => ( { id: i, path: x.path, reason: x.reason } ) )
		: last.lists[ tab ].map( ( x, i ) => ( { id: i, ...x } ) );
	const total = tab === 'unread' ? last.unread.total : last.list_totals[ tab ];
	const notes = {
		must_use: __( 'WordPress always runs these, and they cannot be switched off on the Plugins page. Know every one of them.', 'alastor' ),
		drop_ins: __( 'These replace parts of WordPress. Cache plugins often add one.', 'alastor' ),
		uploads_php: __( 'The uploads folder is for pictures and documents. Program files there need a reason.', 'alastor' ),
		/* translators: %s: date and time. */
		recent: sprintf( __( 'Program files changed since %s. Updates change many files at once.', 'alastor' ), fmt.datetime( last.since ) ),
		unread: __( 'The scan says nothing about these files.', 'alastor' ),
	};
	return (
		<Section title={ __( 'Files to look at', 'alastor' ) } description={ __( 'Lists, not findings. An entry here is not a warning by itself.', 'alastor' ) }>
			<Tabs label={ __( 'Files to look at', 'alastor' ) } value={ tab } onChange={ setTab } items={ Object.keys( names ).map( ( id ) => ( { id, label: names[ id ], count: id === 'unread' ? last.unread.total : last.list_totals[ id ] } ) ) } />
			<div className="al-stack">
				<p className="al-dim">{ notes[ tab ] }{ total > rows.length && ' ' + sprintf( /* translators: 1: number shown, 2: total number. */ __( 'Shown: %1$s of %2$s.', 'alastor' ), fmt.number( rows.length ), fmt.number( total ) ) }</p>
				<DataTable
					key={ tab } label={ names[ tab ] } rows={ rows } dense
					empty={ <Empty compact title={ __( 'None', 'alastor' ) } /> }
					columns={ [
						{ id: 'path', label: __( 'File', 'alastor' ), sortable: true, render: ( r ) => <Path value={ r.path } short /> },
						...( tab === 'unread'
							? [ { id: 'reason', label: __( 'Reason', 'alastor' ), render: ( r ) => why[ r.reason ] } ]
							: [
								{ id: 'changed', label: __( 'Changed', 'alastor' ), sortable: true, nowrap: true, priority: 2, render: ( r ) => <Time value={ r.changed } exact /> },
								{ id: 'size', label: __( 'Size', 'alastor' ), sortable: true, align: 'end', nowrap: true, priority: 3, render: ( r ) => fmt.bytes( r.size ) },
							] ),
					] }
				/>
			</div>
		</Section>
	);
}

const ENDED = [ 'completed', 'completed_with_warnings' ];

/** The running import, or one that did not reach its end. A finished one shows in the result. */
function Import( { run, last } ) {
	if ( ! run.job || ENDED.includes( run.job.state ) ) {
		return null;
	}
	return (
		<div className="al-stack">
			<JobProgress run={ run } unit={ __( 'entries', 'alastor' ) } />
			{ ! run.open && <Notice tone="warning" title={ __( 'The last import did not finish', 'alastor' ) }>{ __( 'Some of its findings may be stored already. Resume it if that is offered, or import the file again.', 'alastor' ) } { last && __( 'The result below is from an earlier import.', 'alastor' ) }</Notice> }
		</div>
	);
}

function Result( { d, run, refreshing, actions } ) {
	const last = d.last;
	const ended = run.job && ENDED.includes( run.job.state );
	if ( ended && refreshing && run.job.id > ( last?.job || 0 ) ) {
		return <Section title={ __( 'Result', 'alastor' ) } actions={ actions }><Skeleton lines={ 5 } /></Section>;
	}
	if ( ! last ) {
		return (
			<Section title={ __( 'Result', 'alastor' ) } actions={ actions }>
				<Import run={ run } />
				{ ( ! run.job || ended ) && <Empty compact title={ __( 'No result imported yet', 'alastor' ) }><p>{ __( 'Nothing is known from an outside scan. Run the second command above and import the file it saves.', 'alastor' ) }</p></Empty> }
			</Section>
		);
	}
	const state = last.findings_total ? <Status value="attention">{ __( 'Something was found', 'alastor' ) }</Status>
		: last.complete ? <Status value="ok">{ __( 'Nothing found in the files', 'alastor' ) }</Status>
			: <Status value="unknown">{ __( 'Nothing found, but not everything was checked', 'alastor' ) }</Status>;
	const core = {
		/* translators: %s: number of files. */
		compared: sprintf( __( '%s compared with the official checksums', 'alastor' ), fmt.number( last.core.checked ) ),
		not_compared: __( 'Not compared. Use --online or --checksums.', 'alastor' ),
		skipped: __( 'Left out with --no-core', 'alastor' ),
	}[ last.core.state ];
	const own = {
		ok: __( 'The scan matched its file list', 'alastor' ),
		changed: __( 'The scan differed from its file list', 'alastor' ),
		unchecked: __( 'The scan could not check itself', 'alastor' ),
	}[ last.own ];
	return (
		<Section title={ __( 'Result', 'alastor' ) } actions={ actions }>
			<div className="al-stack al-stack--loose">
				<Import run={ run } last={ last } />
				{ last.own !== 'ok' && <Notice tone="danger" title={ own }>{ __( 'Do not trust this result. Run the scan again from a fresh download of ALASTOR.', 'alastor' ) }</Notice> }
				{ d.stale && <Notice tone="warning" title={ __( 'This result is more than 30 days old', 'alastor' ) }>{ __( 'Run the scan again to know the present state.', 'alastor' ) }</Notice> }
				{ last.hidden > 0 && <Notice tone="warning" title={ sprintf( /* translators: %s: number. */ __( 'Files WordPress does not see: %s', 'alastor' ), fmt.number( last.hidden ) ) }>{ __( 'The outside scan found them, but WordPress could not find them during the import. They were removed since, or something hides them.', 'alastor' ) }</Notice> }
				{ last.unknown > 0 && <Notice tone="warning" title={ sprintf( /* translators: %s: number. */ __( 'Findings that were not imported: %s', 'alastor' ), fmt.number( last.unknown ) ) }>{ __( 'They come from rules this ALASTOR does not have. Use the same version for the scan and the site.', 'alastor' ) }</Notice> }
				{ last.warnings.length > 0 && <Notice tone="warning" title={ __( 'Warnings of the scan', 'alastor' ) }><ul className="al-bullets">{ last.warnings.map( ( w, i ) => <li key={ i }>{ w }</li> ) }</ul></Notice> }
				<KeyValue items={ [
					{ label: __( 'Result', 'alastor' ), value: state },
					{ label: __( 'Scanned', 'alastor' ), value: <Time value={ last.finished } exact /> },
					{ label: __( 'Findings', 'alastor' ), value: <>
						{ sprintf( /* translators: 1: findings in the result, 2: new ones, 3: still open. */ __( '%1$s in this result, %2$s new. Open now: %3$s.', 'alastor' ), fmt.number( last.imported ), fmt.number( last.added ), fmt.number( d.open ) ) }{ ' ' }
						<Link to="/findings?module=outside_scan">{ __( 'Show findings', 'alastor' ) }</Link>
					</> },
					{ label: __( 'Files', 'alastor' ), value: sprintf( /* translators: 1: files read, 2: not completely checked, 3: left out. */ __( '%1$s read, %2$s not completely checked, %3$s left out', 'alastor' ), fmt.number( last.counts.read ), fmt.number( last.unread.total ), fmt.number( last.counts.excluded ) ) },
					{ label: __( 'WordPress files', 'alastor' ), value: core },
					{ label: __( 'ALASTOR itself', 'alastor' ), value: own },
				] } />
			</div>
		</Section>
	);
}

function Upload( { max, busy } ) {
	const input = useRef();
	const [ other, setOther ] = useState( null );
	const send = useAction( ( body ) => api.post( '/outside-scan/import', body ) );
	const run = ( text, force ) => send.run( { text, other_path: force } ).then( ( answer ) => {
		setOther( null );
		announceJob( answer.job );
	}, ( e ) => {
		if ( e.code === 'alastor_outside_path' ) {
			setOther( { text, message: e.message } );
		} else {
			setOther( null );
			toast.error( e );
		}
	} );
	const pick = ( event ) => {
		const file = event.target.files[ 0 ];
		event.target.value = '';
		if ( ! file ) {
			return;
		}
		if ( file.size > max ) {
			toast.error( __( 'The file is larger than 3 MB. Choose the file that the scan saved.', 'alastor' ) );
			return;
		}
		file.text().then( ( text ) => run( text, false ), () => toast.error( __( 'The file could not be read.', 'alastor' ) ) );
	};
	return (
		<>
			<input ref={ input } type="file" accept=".json,application/json" hidden onChange={ pick } aria-label={ __( 'Result file', 'alastor' ) } />
			<Button variant="primary" icon="upload" busy={ send.busy } disabled={ busy } onClick={ () => input.current.click() }>{ __( 'Import result', 'alastor' ) }</Button>
			<Ask open={ !! other } title={ __( 'Is this the same site?', 'alastor' ) } confirmLabel={ __( 'Import anyway', 'alastor' ) } onConfirm={ () => run( other.text, true ) } onClose={ () => setOther( null ) }>
				<p>{ other?.message }</p>
			</Ask>
		</>
	);
}

function OutsideScreen() {
	const state = useApi( '/outside-scan' );
	const run = useJob( { type: 'outside_scan.import' }, { onFinish: ( job ) => {
		invalidate( '/outside-scan', '/findings', '/overview' );
		if ( ENDED.includes( job.state ) ) {
			toast.ok( __( 'Result imported', 'alastor' ), { detail: sprintf( /* translators: %s: number. */ __( 'Findings: %s', 'alastor' ), fmt.number( job.summary.imported ) ) } );
		}
	} } );
	return (
		<Page title={ __( 'Outside scan', 'alastor' ) } intro={ __( 'Checks the files of this site from the command line, without starting WordPress.', 'alastor' ) }>
			<Load state={ state }>
				{ ( d ) => (
					<>
						<Run d={ d } />
						<Result d={ d } run={ run } refreshing={ state.refreshing } actions={ <Upload max={ d.max } busy={ run.open } /> } />
						{ d.last && <Files last={ d.last } /> }
						<About />
					</>
				) }
			</Load>
		</Page>
	);
}

export default {
	id: 'outside', group: 'protection', order: 12, label: __( 'Outside scan', 'alastor' ), icon: 'server', component: OutsideScreen,
	keywords: 'command line cli ssh terminal malware checksums must-use drop-in import',
};
