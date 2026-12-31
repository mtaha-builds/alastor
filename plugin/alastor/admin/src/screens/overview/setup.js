/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { Art, Button, Code, JobProgress, KeyValue, Link, Load, Notice, Page, Section, SettingsForm, Time, api, go, invalidate, toast, useApi, useJob } from '../../kit';
import { generalFields } from '../settings/fields';
import { HostFacts } from '../settings/Host';
import { ruleFields } from '../notifications/fields';
import { useTest } from '../notifications';
import { SchedulePlan } from '../backups/last';

export const STEPS = () => [
	{ id: 'address', label: __( 'Visitor address', 'alastor' ) },
	{ id: 'signin', label: __( 'Sign-in', 'alastor' ) },
	{ id: 'notifications', label: __( 'Notifications', 'alastor' ) },
	{ id: 'scan', label: __( 'First scan', 'alastor' ) },
	{ id: 'backup', label: __( 'Backups', 'alastor' ) },
];

function Address() {
	const state = useApi( '/tools/address' );
	return (
		<Section title={ __( 'Is this your address?', 'alastor' ) } description={ __( 'Lockouts and blocks go by the address of the visitor, so ALASTOR must see the right one.', 'alastor' ) }>
			<Load state={ state }>
				{ ( a ) => (
					<div className="al-stack">
						<KeyValue items={ [ { label: __( 'You, as ALASTOR sees you', 'alastor' ), value: a.client, mono: true, copy: true }, { label: __( 'Connection comes from', 'alastor' ), value: a.remote, mono: true }, ...a.headers.map( ( h ) => ( { label: h.header, value: h.value, mono: true } ) ) ] } />
						{ a.suspect ? <Notice tone="warning" title={ __( 'A proxy seems to be in front of this server', 'alastor' ) }>{ __( 'The request carries a forwarded address, but the proxy is not on your list. If you use a CDN or load balancer, enter its addresses below. If you do not, leave the list empty: anyone can send such a header.', 'alastor' ) }</Notice>
							: a.trusted ? <Notice tone="ok">{ __( 'The request came through a proxy on your list, and the forwarded address is used.', 'alastor' ) }</Notice>
								: a.private ? <Notice tone="info">{ __( 'This is an address of a private network, which is normal on a test site. On a public site it means that a proxy is in between.', 'alastor' ) }</Notice>
									: <Notice tone="ok">{ __( 'Visitors reach this server directly. Compare the address with one from a "what is my IP" page. If they match, nothing needs to change.', 'alastor' ) }</Notice> }
						<SettingsForm module="general" fields={ generalFields( [ 'trusted_proxies', 'proxy_header' ] ) } onSaved={ () => invalidate( '/tools/address', '/overview/setup' ) } />
					</div>
				) }
			</Load>
		</Section>
	);
}

const SignIn = ( { setup } ) => (
	<Section title={ __( 'Protect the sign-in', 'alastor' ) } description={ __( 'Most break-in attempts try passwords. Two things stop nearly all of them: a limit on tries, and a second step for administrators.', 'alastor' ) }><div className="al-stack al-stack--loose">
		{ setup.login ? (
			<div className="al-stack">
				<ul className="al-bullets">
					<li>{ __( 'Check the limit on failed tries, and set up a second step for your own account.', 'alastor' ) }</li>
					<li>{ __( 'Save your recovery codes in a safe place before you require the second step for everyone.', 'alastor' ) }</li>
				</ul>
				<div><Button iconEnd="arrow-right" href={ `/${ setup.login }` }>{ __( 'Open sign-in protection', 'alastor' ) }</Button></div>
				<p className="al-dim">{ __( 'Come back here afterwards. The setup remembers where you were.', 'alastor' ) }</p>
			</div>
		) : <Notice tone="warning" title={ __( 'Sign-in protection did not start', 'alastor' ) }>{ __( 'This part of ALASTOR is not running on this site. Diagnostics shows why.', 'alastor' ) } <Link to="/diagnostics">{ __( 'Open Diagnostics', 'alastor' ) }</Link></Notice> }
		<div className="al-stack al-stack--tight">
			<h3>{ __( 'If you ever lock yourself out', 'alastor' ) }</h3>
			<p>{ __( 'Add this line to wp-config.php. It switches ALASTOR off until you remove the line. The help page lists gentler ways.', 'alastor' ) }</p>
			<Code block label="wp-config.php">{ "define( 'ALASTOR_DISABLE', true );" }</Code>
		</div>
	</div></Section>
);

function Notify() {
	const [ busy, test ] = useTest();
	const fields = ruleFields().filter( ( f ) => [ 'enabled', 'recipients', 'min_severity', 'digest' ].includes( f.id ) ).map( ( f ) => ( { ...f, group: undefined, groupHelp: undefined } ) );
	return (
		<Section title={ __( 'Who should hear from ALASTOR?', 'alastor' ) } description={ __( 'Email works at once. Slack, Teams, Discord, Telegram and webhooks can be added later.', 'alastor' ) }><div className="al-stack al-stack--loose">
			<SettingsForm module="notifications" fields={ fields } onSaved={ () => invalidate( '/channels' ) } />
			<div className="al-row"><Button icon="send" busy={ busy === 'email' } onClick={ () => test( 'email' ) }>{ __( 'Send a test email', 'alastor' ) }</Button><span className="al-dim">{ __( 'Save first. Then check that it arrives, also in the spam folder.', 'alastor' ) }</span></div>
		</div></Section>
	);
}

function Scan( { setup } ) {
	const run = useJob( setup.scan_type ? { type: setup.scan_type } : null, { onFinish: () => invalidate( '/overview', '/findings' ) } );
	if ( ! setup.scan_type ) {
		return <Section title={ __( 'First scan', 'alastor' ) }><Notice tone="warning" title={ __( 'The scanner did not start', 'alastor' ) }>{ __( 'This part of ALASTOR is not running on this site. Diagnostics shows why.', 'alastor' ) } <Link to="/diagnostics">{ __( 'Open Diagnostics', 'alastor' ) }</Link></Notice></Section>;
	}
	return (
		<><Section title={ __( 'May ALASTOR ask WordPress.org?', 'alastor' ) } description={ __( 'With your permission it compares your files with the official ones once a day. This is off until you allow it. Your answer counts from the next check.', 'alastor' ) }>
			<SettingsForm module="general" fields={ generalFields( [ 'wporg_compare' ] ).map( ( x ) => ( { ...x, group: undefined, groupNow: undefined } ) ) } />
		</Section>
		<Section title={ __( 'First scan', 'alastor' ) } description={ __( 'Reads all files and the main database tables, and compares them with the detection rules. Nothing is changed or deleted. It continues when you leave this page.', 'alastor' ) }>
			<JobProgress run={ run }>{ () => <Link to="/findings">{ __( 'See the findings', 'alastor' ) }</Link> }</JobProgress>
			{ ! run.open && ! run.loading && <div className="al-row"><Button icon="scan" busy={ run.busy === 'start' } onClick={ () => run.start( { mode: 'full' } ) }>{ run.job ? __( 'Scan again', 'alastor' ) : __( 'Start the first scan', 'alastor' ) }</Button>{ setup.scanned_at && <span className="al-dim"><Time value={ setup.scanned_at } prefix={ __( 'Last scan:', 'alastor' ) } /></span> }</div> }
		</Section></>
	);
}

export function Setup( { step } ) {
	const state = useApi( '/overview/setup' );
	const [ busy, setBusy ] = useState( false );
	const steps = STEPS();
	const known = steps.findIndex( ( s ) => s.id === step );
	const open = steps.findIndex( ( s ) => ! state.data?.done?.includes( s.id ) );
	const at = known >= 0 ? known : Math.max( 0, open );
	const last = at === steps.length - 1;
	const next = async () => {
		setBusy( true );
		try {
			state.setData( await api.post( '/overview/setup', { step: steps[ at ].id, ...( last ? { finish: true } : {} ) } ) );
			invalidate( '/overview' );
			go( last ? '/overview' : `/overview/setup/${ steps[ at + 1 ].id }` );
		} catch ( e ) {
			toast.error( e );
		}
		setBusy( false );
	};
	return (
		<Page narrow title={ __( 'Set up ALASTOR', 'alastor' ) } intro={ __( 'Five short steps. You can skip each one and change everything later.', 'alastor' ) } back={ { to: '/overview', label: __( 'Overview', 'alastor' ) } }>
			<Load state={ state }>
				{ ( setup ) => (
					<>
						<nav aria-label={ __( 'Steps', 'alastor' ) } className="al-overview-steps"><ol>{ steps.map( ( s, i ) => {
							const done = setup.done.includes( s.id );
							return <li key={ s.id }><a href={ `#/overview/setup/${ s.id }` } aria-current={ i === at ? 'step' : undefined }><span aria-hidden="true">{ i + 1 }</span>{ s.label }{ done && <span className="al-dim">{ __( 'done', 'alastor' ) }</span> }</a></li>;
						} ) }</ol></nav>
						{ at === 0 && <><Address /><HostFacts /></> }
						{ at === 1 && <SignIn setup={ setup } /> }
						{ at === 2 && <Notify /> }
						{ at === 3 && <Scan setup={ setup } /> }
						{ at === 4 && <Section title={ __( 'A way back', 'alastor' ) } description={ __( 'A backup from before a problem is the shortest way back. With a schedule there is always a recent one.', 'alastor' ) }><SchedulePlan always /></Section> }
						<div className="al-row al-row--between al-overview-steer">
							{ at > 0 ? <Button variant="quiet" icon="arrow-left" href={ `/overview/setup/${ steps[ at - 1 ].id }` }>{ __( 'Back', 'alastor' ) }</Button> : <span /> }
							<Button variant="primary" busy={ busy } onClick={ next }>{ last ? __( 'Finish', 'alastor' ) : __( 'Continue', 'alastor' ) }</Button>
						</div>
					</>
				) }
			</Load>
		</Page>
	);
}

/** Shown on the overview until the site has been checked once. */
export function FirstLook( { setup } ) {
	const why = { address: __( 'So that the right visitor is blocked', 'alastor' ), signin: __( 'Limit tries, add a second step', 'alastor' ), notifications: __( 'Who hears about a finding', 'alastor' ), scan: __( 'See what is there today', 'alastor' ), backup: __( 'Have a way back', 'alastor' ) };
	return (
		<section className="al-welcome">
			<div>
				<h2>{ __( 'Nothing has been checked yet', 'alastor' ) }</h2>
				<p>{ __( 'The first scan reads the files and the main database tables and compares them with the detection rules. It changes nothing, and it runs on your own server.', 'alastor' ) }</p>
				<div className="al-row"><Button variant="primary" href="/overview/setup">{ setup.done.length ? __( 'Continue the setup', 'alastor' ) : __( 'Set up ALASTOR', 'alastor' ) }</Button>{ setup.scan_type && <Button href="/overview/setup/scan">{ __( 'Go straight to the first scan', 'alastor' ) }</Button> }</div>
			</div>
			<div className="al-welcome__art"><Art name="unread" /></div>
			<ol className="al-welcome__steps" aria-label={ __( 'Steps', 'alastor' ) }>{ STEPS().map( ( s ) => {
				const done = setup.done.includes( s.id );
				return <li key={ s.id } className={ done ? 'is-done' : undefined }><Link quiet to={ `/overview/setup/${ s.id }` }>{ s.label }</Link><span>{ done ? __( 'Done', 'alastor' ) : why[ s.id ] }</span></li>;
			} ) }</ol>
		</section>
	);
}
