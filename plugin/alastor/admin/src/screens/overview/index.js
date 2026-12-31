/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useRef, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Ask, Button, Link, Load, Notice, Path, Severity, Skeleton, Time, cx, fmt, invalidate, useApi, useRoute } from '../../kit';
import { PLANES, asked, isOld, partOf, readParts, URGENT } from './parts';
import { useCheck } from './check';
import { Questions } from './questions';
import { Setup } from './setup';
import { Stage } from './stage';
import { GoBack } from '../backups/last';
import { Watch } from './line';
import { Suggest } from '../firewall/suggest';
import { useTest } from '../notifications';
import './style.scss';
import './stage.scss';

const urgentOf = ( d ) => URGENT.reduce( ( n, s ) => n + ( d.findings.by_severity[ s ] || 0 ), 0 );
const hasPlan = ( d ) => ( d.modules || [] ).some( ( m ) => m.id === 'incident' );
const needs = ( n, file ) => {
	if ( n === 1 ) {
		return file ? __( 'One file needs you now.', 'alastor' ) : __( 'One finding needs you now.', 'alastor' );
	}
	return sprintf( /* translators: %s: number */ _n( '%s finding needs you now.', '%s findings need you now.', n, 'alastor' ), fmt.number( n ) );
};

/** A sentence whose claim opens its own proof. */
function Claim( { text, children } ) {
	const [ open, setOpen ] = useState( false );
	return (
		<div className={ cx( 'al-claim', open && 'is-open' ) }>
			<button type="button" aria-expanded={ open } onClick={ () => setOpen( ! open ) }>{ text }</button>
			{ open && <div className="al-claim__proof al-appear">{ children }</div> }
		</div>
	);
}

/** What can wait and what nobody knows. Both stand under every result, also under a good one. */
function Claims( { d, parts, others, next } ) {
	const wait = d.findings.open - urgentOf( d );
	const blind = parts.filter( ( p ) => p.state === 'unseen' );
	const gap = parts.find( ( p ) => p.gap )?.gap;
	const later = d.findings.later || [];
	const looks = parts.filter( ( p ) => p.state === 'look' ).length;
	return (
		<div className="al-claims">
			{ wait > 0 && <Claim text={ sprintf( /* translators: %s: number */ _n( '%s finding can wait.', '%s findings can wait.', wait, 'alastor' ), fmt.number( wait ) ) }>
				{ later.length > 0 && <ul>{ later.map( ( f ) => <li key={ f.id }><Severity level={ f.severity } /><Link quiet to={ `/findings/${ f.id }` }>{ f.title }</Link></li> ) }</ul> }
				<Link to="/findings">{ __( 'All findings', 'alastor' ) }</Link>
			</Claim> }
			{ others.length > 0 && <Claim text={ sprintf( /* translators: %d: number */ _n( '%d more place needs a look.', '%d more places need a look.', others.length, 'alastor' ), others.length ) }>
				<ul>{ others.map( ( o ) => <li key={ o.id }><Link quiet to={ o.to }>{ o.label }</Link><span className="al-dim">{ o.text }</span></li> ) }</ul>
			</Claim> }
			{ next.length > 0 && <Claim text={ sprintf( /* translators: %d: number */ _n( '%d suggestion for this site.', '%d suggestions for this site.', next.length, 'alastor' ), next.length ) }>
				<ul>{ next.map( ( n, i ) => <li key={ i }><Link quiet to={ n.link.replace( /^#/, '' ) }>{ n.title }</Link>{ n.why && <span className="al-dim">{ n.why }</span> }</li> ) }</ul>
			</Claim> }
			{ ! wait && looks > 0 && <p>{ sprintf( /* translators: %d: number of parts */ _n( '%d setting is worth a look.', '%d settings are worth a look.', looks, 'alastor' ), looks ) }</p> }
			{ ( blind.length > 0 || gap ) && <Claim text={ blind.length ? sprintf( /* translators: %d: number of parts */ _n( '%d part was not checked.', '%d parts were not checked.', blind.length, 'alastor' ), blind.length ) : sprintf( /* translators: %s: number */ _n( '%s file was not read.', '%s files were not read.', gap.n, 'alastor' ), fmt.number( gap.n ) ) }>
				<ul>{ blind.map( ( p ) => <li key={ p.id }><Link quiet to={ p.to }>{ p.label }</Link><span className="al-dim">{ p.text }</span></li> ) }{ gap && <li><Link quiet to={ gap.to }>{ __( 'Malware scan', 'alastor' ) }</Link><span className="al-dim">{ sprintf( /* translators: %s: number */ _n( '%s file was not read or only in part', '%s files were not read or only in part', gap.n, 'alastor' ), fmt.number( gap.n ) ) }</span></li> }</ul>
			</Claim> }
		</div>
	);
}

/** The most serious finding, or the three most serious ones, each with a way to it. */
function Top( { d } ) {
	const list = d.findings.top.filter( ( f ) => URGENT.includes( f.severity ) ).slice( 0, 3 );
	return <ul className="al-urgent">{ list.map( ( f ) => <li key={ f.id } data-carry><Severity level={ f.severity } /><Link quiet to={ `/findings/${ f.id }` } data-carry-title>{ f.title }</Link>{ f.object && ( f.object_type === 'file' ? <Path value={ f.object } short /> : <span className="al-dim">{ f.object }</span> ) }</li> ) }</ul>;
}

function Lead( { d } ) {
	const urgent = urgentOf( d );
	const first = d.findings.top[ 0 ];
	const many = urgent > 1 && hasPlan( d );
	return <Button variant="primary" className="al-btn--facet" iconEnd="arrow-right" href={ many ? '/incidents/plan' : `/findings/${ first.id }` }>{ many ? __( 'Clean up in the right order', 'alastor' ) : first.object_type === 'file' ? __( 'Look at the file', 'alastor' ) : __( 'Look at it', 'alastor' ) }</Button>;
}

const Again = ( { check, primary, children } ) => check.can && <Button variant={ primary ? 'primary' : 'default' } className={ primary ? 'al-btn--facet' : undefined } iconEnd={ primary ? 'arrow-right' : undefined } busy={ check.run.busy === 'start' } onClick={ check.start }>{ children || __( 'Check again', 'alastor' ) }</Button>;

/** The page title is said here, because it belongs to the mark. */
const Title = ( { children } ) => <h1 tabIndex={ -1 } data-al-heading>{ children }</h1>;

function First( { check, setup } ) {
	return (
		<>
			<Title>{ __( 'ALASTOR is on. It has not looked yet.', 'alastor' ) }</Title>
			<p>{ __( 'The first check reads the files that your server can run, your database and your settings. Then it tells you what needs you.', 'alastor' ) }</p>
			<div className="al-stage__do"><Again check={ check } primary>{ __( 'Start the first check', 'alastor' ) }</Again></div>
			<p className="al-stage__small">{ __( 'It changes nothing, and no file leaves your server. The lists of official files come from WordPress.org.', 'alastor' ) } <Link to="/overview/setup">{ setup.done.length ? __( 'Continue the setup step by step', 'alastor' ) : __( 'Or set it up step by step first', 'alastor' ) }</Link></p>
			{ ! check.can && <Notice tone="warning" title={ __( 'The scanner did not start', 'alastor' ) }><Link to="/diagnostics">{ __( 'Open Diagnostics', 'alastor' ) }</Link></Notice> }
		</>
	);
}

function Working( { check, d, setup, answered, onAnswered } ) {
	const { run, now } = check;
	const { job } = run;
	const [ asking, setAsking ] = useState( false );
	const urgent = d ? urgentOf( d ) : 0;
	const paused = job.state === 'paused';
	const can = job.can || { pause: run.active, resume: paused, cancel: true };
	return (
		<>
			<Title>{ paused ? __( 'Paused.', 'alastor' ) : job.state === 'cancelling' ? __( 'Stopping.', 'alastor' ) : now.name ? sprintf( /* translators: %s: name of a check, such as "Malware scan" */ __( 'Now: %s', 'alastor' ), now.name ) : __( 'Starting', 'alastor' ) }</Title>
			<p>{ sprintf( /* translators: 1: number, 2: number */ __( '%1$d of %2$d checks made.', 'alastor' ), now.made, now.total ) }{ now.count && ` ${ now.count }.` }</p>
			<div className="al-stage__progress" role="progressbar" aria-label={ __( 'Checks made', 'alastor' ) } aria-valuemin={ 0 } aria-valuemax={ now.total } aria-valuenow={ now.made }><i style={ { '--p': now.whole } } /></div>
			{ urgent > 0 && <div className="al-stage__already"><p><strong>{ needs( urgent, d.findings.top[ 0 ].object_type === 'file' ) }</strong> { paused ? __( 'You can look now.', 'alastor' ) : __( 'You can look now. The check goes on.', 'alastor' ) }</p><Top d={ d } /></div> }
			<div className="al-stage__do">
				{ can.pause && <Button icon="pause" busy={ run.busy === 'pause' } onClick={ run.pause }>{ __( 'Pause', 'alastor' ) }</Button> }
				{ can.resume && <Button icon="play" busy={ run.busy === 'resume' } onClick={ run.resume }>{ __( 'Go on', 'alastor' ) }</Button> }
				{ can.cancel && <Button variant="quiet" busy={ run.busy === 'cancel' } onClick={ () => setAsking( true ) }>{ __( 'Stop', 'alastor' ) }</Button> }
			</div>
			{ run.error ? <p className="al-stage__small" role="status">{ run.error.title }. { __( 'The numbers above are from the last answer. ALASTOR asks again by itself.', 'alastor' ) }</p>
				: <p className="al-stage__small">{ paused ? __( 'It waits for you. Planned checks wait as well.', 'alastor' ) : __( 'You can leave this page. The check goes on if this server allows background work; if not, it waits and goes on when you open ALASTOR again.', 'alastor' ) }</p> }
			{ setup?.needed && ! answered && ! paused && <Questions setup={ setup } onDone={ onAnswered } /> }
			{ answered === 'saved' && <p className="al-stage__small" role="status">{ __( 'Saved. You can change it under Settings at any time.', 'alastor' ) }</p> }
			<Ask open={ asking } title={ __( 'Stop this check?', 'alastor' ) } confirmLabel={ __( 'Stop', 'alastor' ) } cancelLabel={ __( 'Keep going', 'alastor' ) } onClose={ () => setAsking( false ) } onConfirm={ () => {
				setAsking( false );
				run.cancel();
			} }><p>{ __( 'What was found so far is kept. Parts that were not reached stay unchecked.', 'alastor' ) }</p></Ask>
		</>
	);
}

function Broken( { check, d } ) {
	const { ended } = check;
	const urgent = urgentOf( d );
	const why = { cancelled: __( 'The check was stopped.', 'alastor' ), stale: __( 'The server stopped answering.', 'alastor' ), failed: __( 'The check did not finish.', 'alastor' ) }[ ended.state ] || __( 'The check did not finish.', 'alastor' );
	const made = ended.rows.length;
	return (
		<>
			<Title>{ urgent ? needs( urgent, d.findings.top[ 0 ].object_type === 'file' ) : why }</Title>
			<p>{ urgent > 0 && `${ why } ` }{ sprintf( /* translators: 1: number, 2: number */ __( '%1$d of %2$d checks were made. The rest counts as not checked.', 'alastor' ), made, check.checkup.data?.stages.length || made ) } { ended.state === 'failed' && ended.job.error }</p>
			{ urgent > 0 && <Top d={ d } /> }
			<div className="al-stage__do">
				{ urgent > 0 && <Lead d={ d } /> }
				{ ended.job.can?.resume && ended.state !== 'cancelled' ? <Button variant={ urgent ? 'default' : 'primary' } icon="play" busy={ check.run.busy === 'resume' } onClick={ check.run.resume }>{ __( 'Go on from there', 'alastor' ) }</Button> : <Again check={ check } primary={ ! urgent }>{ __( 'Read the rest', 'alastor' ) }</Again> }
			</div>
			{ ended.state === 'cancelled' && <p className="al-stage__small">{ __( '"Read the rest" starts at the beginning. Files that were read already and did not change are skipped where that is possible.', 'alastor' ) }</p> }
		</>
	);
}

function Result( { check, d, s, parts, others } ) {
	const urgent = urgentOf( d );
	const broken = urgent ? [] : parts.filter( ( p ) => p.state === 'bad' ); // Without a finding, such as a part that did not start.
	const fresh = check.ended;
	const scan = d.last_jobs?.find( ( j ) => j.type === 'scanner.scan' );
	const at = d.modules.find( ( m ) => m.id === 'scanner' )?.state.checked_at || s.scanned_at;
	const old = isOld( s.scanned_at );
	const read = scan?.summary && sprintf( /* translators: 1: number of files, 2: number of database entries, 3: duration */ __( '%1$s files and %2$s database entries read in %3$s.', 'alastor' ), fmt.number( ( scan.summary.files || 0 ) + ( scan.summary.unchanged || 0 ) ), fmt.number( scan.summary.rows || 0 ), fmt.duration( scan.elapsed ) );
	const setup = ! urgent && s.needed && s.scanned_at;
	const list = d.next.filter( ( n ) => ! n.suggest ); // A suggestion with its own place below.
	const next = ! urgent && ! broken.length && ! old && ! setup && list[ 0 ];
	return (
		<>
			<Title>{ urgent ? needs( urgent, d.findings.top[ 0 ].object_type === 'file' ) : broken.length ? sprintf( /* translators: %d: number of parts of the plugin */ _n( '%d part needs you now.', '%d parts need you now.', broken.length, 'alastor' ), broken.length ) : old ? __( 'The last check is too old to rely on.', 'alastor' ) : fresh && ! d.findings.open ? __( 'No rule matched.', 'alastor' ) : d.findings.open ? __( 'Nothing urgent is open.', 'alastor' ) : __( 'Nothing needs you now.', 'alastor' ) }</Title>
			<p>{ fresh ? <>{ __( 'Check complete.', 'alastor' ) } { read }</> : at ? <><Time value={ at } prefix={ __( 'Last checked', 'alastor' ) } />. </> : __( 'No complete scan yet.', 'alastor' ) }{ old && ! fresh && __( 'Newer changes are not checked.', 'alastor' ) }</p>
			{ urgent > 0 && <Top d={ d } /> }
			<div className="al-stage__do">
				{ urgent > 0 && <Lead d={ d } /> }
				{ urgent > 0 && <GoBack only /> }
				{ broken.length > 0 && <Button variant="primary" className="al-btn--facet" iconEnd="arrow-right" href={ broken[ 0 ].to }>{ sprintf( /* translators: %s: name of a part, such as Firewall */ __( 'Look at: %s', 'alastor' ), broken[ 0 ].label ) }</Button> }
				{ setup && ! broken.length && <Button variant="primary" className="al-btn--facet" iconEnd="arrow-right" href="/overview/setup">{ __( 'Finish the setup', 'alastor' ) }</Button> }
				{ next && <Button variant="primary" className="al-btn--facet" iconEnd="arrow-right" href={ next.link.replace( /^#/, '' ) }>{ next.title }</Button> }
				<Again check={ check } primary={ old && ! urgent && ! broken.length } />
			</div>
			{ next?.why && <p className="al-stage__small">{ next.why }</p> }
			<Claims d={ d } parts={ parts } others={ others } next={ next ? list.slice( 1 ) : list } />
			{ fresh && (
				<section className="al-limits" aria-labelledby="al-limits">
					<h2 id="al-limits">{ __( 'What this result does not say', 'alastor' ) }</h2>
					<ul>
						<li>{ urgent ? __( 'A finding is a reason to look. It is not proof of an attack.', 'alastor' ) : __( 'It is not proof that the site is clean. New or well hidden code can be missed.', 'alastor' ) }</li>
						<li>{ __( 'It covers what was read, at the time it was read.', 'alastor' ) }</li>
					</ul>
				</section>
			) }
		</>
	);
}

/** A warning that nobody gets helps nobody, so this stays until an email goes out again. */
function Unheard( { mail } ) {
	const [ busy, test ] = useTest( () => invalidate( '/overview', '/channels' ) );
	const address = mail.why === 'address';
	return (
		<Notice tone="warning" title={ __( 'ALASTOR cannot reach you by email', 'alastor' ) } actions={ <>{ ! address && <Button size="sm" icon="send" busy={ busy === 'email' } onClick={ () => test( 'email' ) }>{ __( 'Send a test', 'alastor' ) }</Button> }<Link to={ address ? '/notifications' : '/notifications/log?state=failed' }>{ address ? __( 'Enter an address', 'alastor' ) : __( 'What was not sent', 'alastor' ) }</Link></> }>
			<p>{ address ? __( 'There is no valid email address. You would not hear about a problem.', 'alastor' ) : __( 'The last message did not go out, so you would not hear about a problem. Ask your host whether this site may send email.', 'alastor' ) } { __( 'Until this works, look here from time to time.', 'alastor' ) }</p>
			{ ! address && mail.at > 0 && <p className="al-dim"><Time value={ mail.at } />{ mail.error && <>. { __( 'Answer of the server:', 'alastor' ) } { mail.error }</> }</p> }
		</Notice>
	);
}

/** Before the first check the planes have names and a sentence, but no rows: there is nothing to say yet. */
const Empty = () => <div className="al-planes">{ PLANES().map( ( p ) => <section key={ p.id }><h2>{ p.label }</h2><p>{ p.about }</p></section> ) }</div>;
const IDLE = { open: false, job: null };

function Home() {
	const { query, go } = useRoute();
	const setup = useApi( '/overview/setup' );
	const check = useCheck( setup.data );
	const main = useApi( '/overview', { poll: check.run.open ? 6000 : 0 } );
	const line = useApi( '/overview/line' );
	const [ answered, setAnswered ] = useState( '' );
	const [ setting, setSetting ] = useState( false );
	const box = useRef( null );
	const { now, ended, run } = check;
	const d = main.data;
	const s = setup.data;

	// When the state of the page changes, the title says so, and whoever used a button here goes on from there.
	const state = now ? 'work' : ended ? ended.state : 'rest';
	const was = useRef( state );
	useEffect( () => {
		if ( was.current === state ) {
			return undefined;
		}
		const lost = ! document.activeElement || document.activeElement === document.body || box.current?.contains( document.activeElement );
		was.current = state;
		if ( lost ) {
			box.current?.querySelector( 'h1' )?.focus( { preventScroll: true } );
		}
		if ( state === 'done' ) {
			setSetting( true );
			const t = setTimeout( () => setSetting( false ), 900 );
			return () => clearTimeout( t );
		}
		return undefined;
	}, [ state ] );
	useEffect( () => {
		document.title = `${ __( 'Overview', 'alastor' ) } \u2039 ALASTOR`;
	}, [] );

	const failed = [ main, setup ].find( ( x ) => x.error && ! x.data );
	if ( failed ) {
		return <div className="al-page"><Title>{ __( 'Overview', 'alastor' ) }</Title><Load state={ failed }>{ () => null }</Load></div>;
	}
	const ready = d && s && ! run.loading && ( check.checkup.data || check.checkup.error );
	const first = ready && ! s.scanned_at && ! now && ! ended && ! d.findings.open;
	const view = now || ! [ 'checked', 'week' ].includes( query.view ) ? 'now' : query.view;
	const read = readParts( { overview: d, checkup: check.checkup.data, check: now || check.over } );
	const blank = ! ready || first;
	const planes = read.planes.map( ( p ) => ( { ...p, parts: p.parts.map( ( x ) => ( blank ? { ...x, state: 'blank', short: '' } : asked( x, view ) ) ) } ) );
	const reading = now && read.parts.find( ( p ) => p.state === 'reading' );
	const aim = blank || view !== 'now' ? null : now ? reading?.id : urgentOf( d ) ? partOf( d.findings.top[ 0 ] ) : read.parts.find( ( p ) => p.state === 'bad' )?.id;
	const say = () => {
		if ( ! ready ) {
			return <><Title>{ __( 'Overview', 'alastor' ) }</Title><Skeleton lines={ 2 } /></>;
		}
		if ( first ) {
			return <First check={ check } setup={ s } />;
		}
		if ( now ) {
			return <Working check={ check } d={ d } setup={ s } answered={ answered } onAnswered={ ( saved ) => {
				setAnswered( saved ? 'saved' : 'later' );
				box.current?.querySelector( 'h1' )?.focus( { preventScroll: true } );
			} } />;
		}
		return ended && ended.state !== 'done' ? <Broken check={ check } d={ d } /> : <Result check={ check } d={ d } s={ s } parts={ read.parts } others={ read.others } />;
	};
	const suggest = ready && ! first && ! now && ! urgentOf( d ) && d.next.find( ( n ) => n.id === 'firewall-block' )?.suggest;
	const stale = [ main, setup, line ].find( ( x ) => x.stale );
	const told = now ? ( run.job.state === 'paused' ? __( 'Paused.', 'alastor' ) : now.name ? `${ now.name }. ${ sprintf( /* translators: 1: number, 2: number */ __( '%1$d of %2$d checks made.', 'alastor' ), now.made, now.total ) }` : '' ) : '';
	return (
		<div className={ cx( 'al-page', 'al-overview', blank && 'is-blank', now && 'is-working' ) } ref={ box }>
			<p className="al-sr" role="status">{ told }</p>
			{ d?.disabled && <Notice tone="danger" title={ __( 'ALASTOR is switched off in wp-config.php', 'alastor' ) }>{ __( 'Nothing is protected. Remove the line with ALASTOR_DISABLE to switch it on again.', 'alastor' ) }</Notice> }
			{ s?.mail && <Unheard mail={ s.mail } /> }
			{ stale && ready && <Load state={ stale }>{ () => null }</Load> }
			<Stage planes={ planes } open={ blank ? null : query.part } onOpen={ ( id ) => go( { part: query.part === id ? '' : id } ) } aim={ aim } setting={ setting } view={ view } onView={ blank || now ? null : ( v ) => go( { view: v === 'now' ? '' : v }, { replace: true } ) }
				lids={ blank ? 'closed' : run.job?.state === 'paused' && now ? 'half' : 'open' }>{ say() }</Stage>
			{ first && <Empty /> }
			{ suggest && <div className="al-overview-suggest"><Suggest { ...suggest } more /></div> }
			{ ready && ! first && ! now && line.data && (
				<section className="al-overview-lately" aria-labelledby="al-lately">
					<h2 id="al-lately">{ __( 'What happened, and what is planned', 'alastor' ) }</h2>
					<Watch plain line={ line.data } findings={ d.findings } run={ IDLE } />
				</section>
			) }
		</div>
	);
}

function OverviewScreen() {
	const { parts } = useRoute();
	return parts[ 0 ] === 'setup' ? <Setup step={ parts[ 1 ] } /> : <Home />;
}

export default {
	id: 'overview', group: 'overview', order: 10, label: __( 'Overview', 'alastor' ), icon: 'overview', component: OverviewScreen,
	keywords: 'home dashboard start state summary',
	pages: [ { to: '/overview/setup', label: __( 'Setup', 'alastor' ), keywords: 'wizard first run onboarding' } ],
};
