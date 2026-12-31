/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __, _n, sprintf } from '@wordpress/i18n';
import { useState } from '@wordpress/element';
import {
	Button, Cell, ConfirmAction, DataTable, Empty, Facts, Field, Filter, Input, Link, Load, Notice,
	Page, Section, SettingsForm, Status, Tabs, Time, Toolbar, api, fmt, go, invalidate, toast, useAction, useApi, useRoute,
} from '../../kit';
import './style.scss';

const refresh = () => invalidate( '/spam', '/settings/spam', '/overview' );

const KINDS = () => ( {
	comment: __( 'Comment', 'alastor' ), review: __( 'Review', 'alastor' ), pingback: __( 'Pingback', 'alastor' ),
	register: __( 'Registration', 'alastor' ), form: __( 'Form of another plugin', 'alastor' ),
	cf7: __( 'Contact Form 7', 'alastor' ), wpforms: __( 'WPForms', 'alastor' ), woo: __( 'WooCommerce registration', 'alastor' ),
} );
const VERDICTS = () => ( {
	hold: [ __( 'Held', 'alastor' ), __( 'Would be held', 'alastor' ) ],
	spam: [ __( 'Marked as spam', 'alastor' ), __( 'Would be marked as spam', 'alastor' ) ],
	refuse: [ __( 'Refused', 'alastor' ), __( 'Would be refused', 'alastor' ) ],
	wordpress: [ __( 'Set aside by WordPress', 'alastor' ), '' ],
	note: [ __( 'Noted and passed on', 'alastor' ), __( 'Noted and passed on', 'alastor' ) ],
} );
const COMMENT = () => ( {
	approved: __( 'Published', 'alastor' ), unapproved: __( 'Waiting for you', 'alastor' ), spam: __( 'In the spam folder', 'alastor' ), trash: __( 'In the trash', 'alastor' ),
} );

function Mode( { d } ) {
	const change = useAction( ( mode ) => api.post( '/spam/mode', { mode } ) );
	const to = ( mode ) => change.run( mode ).then( refresh, toast.error );
	const { mode } = d.settings;
	return (
		<Section
			title={ __( 'Protection', 'alastor' ) }
			actions={ <>
				{ mode === 'off' && <Button variant="primary" busy={ change.busy } onClick={ () => to( 'watch' ) }>{ __( 'Start watching', 'alastor' ) }</Button> }
				{ mode === 'watch' && <ConfirmAction path="/spam/on" variant="primary" label={ __( 'Switch on', 'alastor' ) } title={ __( 'Switch the spam check on?', 'alastor' ) } onDone={ refresh } /> }
				{ mode === 'on' && <Button busy={ change.busy } onClick={ () => to( 'watch' ) }>{ __( 'Only watch', 'alastor' ) }</Button> }
				{ mode !== 'off' && <Button busy={ change.busy } onClick={ () => to( 'off' ) }>{ __( 'Switch off', 'alastor' ) }</Button> }
			</> }
		>
			<Status value={ { off: 'off', watch: 'monitor', on: 'on' }[ mode ] }>{ { off: __( 'Off', 'alastor' ), watch: __( 'Watching', 'alastor' ), on: __( 'On', 'alastor' ) }[ mode ] }</Status>
			<p>{ {
				off: __( 'Nothing is checked, and no field is added to forms.', 'alastor' ),
				watch: __( 'The log shows what would happen; ALASTOR holds and refuses nothing.', 'alastor' ),
				on: __( 'Comments that look like spam are held or marked as spam, registrations are refused.', 'alastor' ),
			}[ mode ] }</p>
			{ d.disabled && <Notice tone="warning" title={ __( 'Nothing is checked at the moment', 'alastor' ) }><p>{ __( 'ALASTOR_DISABLE is set in wp-config.php.', 'alastor' ) }</p></Notice> }
		</Section>
	);
}

function Reasons( { row } ) {
	return (
		<div className="al-stack al-stack--tight al-spam-detail">
			{ row.comment && <blockquote className="al-spam-text">{ row.comment.text || __( 'The comment has no text.', 'alastor' ) }</blockquote> }
			<ul className="al-spam-reasons">
				{ row.reasons.map( ( r ) => <li key={ r.id }><span className="al-spam-points">{ sprintf( /* translators: %s: number of points. */ __( '+%s', 'alastor' ), fmt.number( r.points ) ) }</span> { r.text }</li> ) }
			</ul>
			{ row.comment && <p><Link to={ row.comment.edit }>{ __( 'Open the comment in WordPress', 'alastor' ) }</Link></p> }
		</div>
	);
}

function Actions( { row } ) {
	if ( row.comment_id && ! row.comment ) {
		return <span className="al-dim">{ __( 'Comment is gone', 'alastor' ) }</span>;
	}
	if ( ! row.comment ) {
		return row.domain && row.state !== 'not_spam'
			? <ConfirmAction size="sm" path={ `/spam/log/${ row.id }/allow` } label={ __( 'Allow this domain', 'alastor' ) } about={ row.domain } title={ sprintf( /* translators: %s: domain name. */ __( 'Allow %s?', 'alastor' ), row.domain ) } onDone={ refresh } />
			: null;
	}
	return (
		<div className="al-row">
			{ row.state !== 'not_spam' && <ConfirmAction size="sm" path={ `/spam/log/${ row.id }/allow` } label={ __( 'Not spam', 'alastor' ) } about={ row.comment.author || __( 'No name', 'alastor' ) } title={ __( 'This was not spam?', 'alastor' ) } onDone={ refresh } /> }
			{ row.state !== 'spam' && ( row.comment.status !== 'spam' || row.state === 'not_spam' ) && <ConfirmAction size="sm" path={ `/spam/log/${ row.id }/spam` } label={ __( 'Spam', 'alastor' ) } about={ row.comment.author || __( 'No name', 'alastor' ) } title={ __( 'Mark this comment as spam?', 'alastor' ) } onDone={ refresh } /> }
		</div>
	);
}

function Log() {
	const { query } = useRoute();
	const state = useApi( '/spam' );
	const kinds = KINDS();
	const verdicts = VERDICTS();
	const params = { kind: query.kind, verdict: query.verdict };
	const set = ( part ) => go( part, { replace: true } );
	return (
		<Load state={ state }>
			{ ( d ) => (
				<>
					<Mode d={ d } />
					{ ( d.settings.mode !== 'off' || d.week.acted + d.week.watched + d.week.wrong > 0 ) && <Facts
						lead={ d.week.acted ? sprintf( /* translators: %s: number */ __( 'Held, marked or refused in 7 days: %s.', 'alastor' ), fmt.number( d.week.acted ) ) : __( 'Nothing was held, marked or refused in 7 days.', 'alastor' ) }
						more={ [ d.week.watched > 0 && sprintf( /* translators: %s: number */ __( 'Only recorded: %s.', 'alastor' ), fmt.number( d.week.watched ) ), d.week.wrong > 0 && sprintf( /* translators: %s: number */ __( 'You called %s of them "not spam".', 'alastor' ), fmt.number( d.week.wrong ) ) ].filter( Boolean ).join( ' ' ) || undefined }
					/> }
					<Section title={ __( 'Log', 'alastor' ) } description={ sprintf( /* translators: 1, 2: numbers of points. */ __( 'Every reason adds points. From %1$d points a comment waits for you, from %2$d it goes to the spam folder of WordPress. ALASTOR deletes no comment.', 'alastor' ), d.hold, d.spam ) }>
						<div>
							<Toolbar>
								<Filter label={ __( 'Kind', 'alastor' ) } multiple value={ query.kind } onChange={ ( kind ) => set( { kind } ) } options={ Object.keys( kinds ).map( ( v ) => ( { value: v, label: kinds[ v ] } ) ) } />
								<Filter label={ __( 'Result', 'alastor' ) } multiple value={ query.verdict } onChange={ ( verdict ) => set( { verdict } ) } options={ Object.keys( verdicts ).map( ( v ) => ( { value: v, label: verdicts[ v ][ 0 ] } ) ) } />
							</Toolbar>
							<DataTable
								label={ __( 'Possible spam', 'alastor' ) } path="/spam/log" params={ params } syncUrl sort={ { by: 'at', dir: 'desc' } }
								filtered={ !! ( query.kind?.length || query.verdict?.length ) } onClearFilters={ () => set( { kind: '', verdict: '' } ) }
								empty={ <Empty art="book" title={ d.settings.mode === 'off' ? __( 'The check is off', 'alastor' ) : __( 'Nothing looked like spam yet', 'alastor' ) }><p>{ d.settings.mode === 'off' ? __( 'Start watching to see what it would find.', 'alastor' ) : __( 'Comments, registrations and forms that reach enough points appear here with every reason. Others are not listed.', 'alastor' ) }</p></Empty> }
								rowLabel={ ( r ) => r.comment?.author || kinds[ r.kind ] }
								detail={ ( r ) => <Reasons row={ r } /> }
								columns={ [
									{ id: 'who', label: __( 'Message', 'alastor' ), lines: 2, render: ( r ) => <Cell
										title={ r.comment ? ( r.comment.author || __( 'No name', 'alastor' ) ) : kinds[ r.kind ] }
										detail={ r.comment ? sprintf( /* translators: 1: kind of message, 2: title of a post. */ __( '%1$s on "%2$s"', 'alastor' ), kinds[ r.kind ], r.comment.post ) : sprintf( /* translators: %s: number. */ _n( '%s attempt that day', '%s attempts that day', r.hits, 'alastor' ), fmt.number( r.hits ) ) } /> },
									{ id: 'verdict', label: __( 'Result', 'alastor' ), priority: 2, lines: 2, render: ( r ) => <Cell
										title={ <Status value={ r.acted ? 'blocked' : 'monitor' }>{ verdicts[ r.verdict ]?.[ r.acted ? 0 : 1 ] }</Status> }
										detail={ r.comment && sprintf( /* translators: %s: state of a comment. */ __( 'Now: %s', 'alastor' ), COMMENT()[ r.comment.status ] || r.comment.status ) } /> },
									{ id: 'score', label: __( 'Points', 'alastor' ), sortable: true, align: 'end', priority: 2, render: ( r ) => fmt.number( r.score ) },
									{ id: 'at', label: __( 'When', 'alastor' ), sortable: true, priority: 3, nowrap: true, render: ( r ) => <Time value={ r.at } /> },
									{ id: 'do', label: __( 'Decide', 'alastor' ), hideLabel: true, render: ( r ) => <Actions row={ r } /> },
								] }
							/>
						</div>
					</Section>
				</>
			) }
		</Load>
	);
}

function AllowedList() {
	const [ value, setValue ] = useState( '' );
	const add = useAction( () => api.post( '/spam/allowed', { value } ) );
	const remove = useAction( ( id ) => api.delete( `/spam/allowed/${ id }` ) );
	const submit = ( e ) => {
		e.preventDefault();
		add.run().then( () => {
			setValue( '' );
			toast.ok( __( 'Added to the allowed list', 'alastor' ) );
			refresh();
		}, () => {} );
	};
	const sources = { owner: __( 'You entered it', 'alastor' ), comment: __( 'From a comment', 'alastor' ), register: __( 'From a registration', 'alastor' ), form: __( 'From a form', 'alastor' ) };
	return (
		<>
			<Section title={ __( 'Add an entry', 'alastor' ) } description={ __( 'Comments with an allowed email address pass without a check. An allowed domain only stops counting as short-lived; everything else is still checked. Anyone can type any email address into a comment form, so allow only people you know.', 'alastor' ) }>
				<form className="al-stack al-spam-form" onSubmit={ submit }>
					<Field label={ __( 'Email address or domain', 'alastor' ) } error={ add.error?.fields?.value || add.error?.message }><Input value={ value } onChange={ setValue } placeholder="anna@example.org" /></Field>
					<div><Button type="submit" variant="primary" icon="plus" busy={ add.busy } disabled={ ! value.trim() }>{ __( 'Allow', 'alastor' ) }</Button></div>
				</form>
			</Section>
			<Section title={ __( 'Allowed', 'alastor' ) } description={ __( 'Email addresses are stored as a keyed hash and shown shortened. People with a published comment that is at least a day old pass as well, without being listed here.', 'alastor' ) }>
				<DataTable
					label={ __( 'Allowed list', 'alastor' ) } path="/spam/allowed" syncUrl rowLabel={ ( r ) => r.label }
					empty={ <Empty art="book" title={ __( 'No entry yet', 'alastor' ) }><p>{ __( 'Entries come from "Not spam" in the log, from approving a held comment in WordPress, or from the form above.', 'alastor' ) }</p></Empty> }
					columns={ [
						{ id: 'label', label: __( 'Entry', 'alastor' ), render: ( r ) => r.label },
						{ id: 'source', label: __( 'Where from', 'alastor' ), priority: 2, render: ( r ) => sources[ r.source ] || r.source },
						{ id: 'added_at', label: __( 'Added', 'alastor' ), priority: 3, nowrap: true, render: ( r ) => <Time value={ r.added_at } /> },
						{ id: 'do', label: __( 'Remove', 'alastor' ), hideLabel: true, align: 'end', render: ( r ) => <Button size="sm" variant="quiet" icon="trash" disabled={ remove.busy } label={ sprintf( /* translators: %s: entry. */ __( 'Remove %s', 'alastor' ), r.label ) } onClick={ () => remove.run( r.id ).then( refresh, toast.error ) } /> },
					] }
				/>
			</Section>
		</>
	);
}

function Options() {
	const state = useApi( '/spam' );
	const plugin = ( id, kind, label, help, active ) => ( {
		id, group: __( 'Forms of known plugins', 'alastor' ), type: 'select', label,
		groupHelp: __( 'A form is refused only when "Refuse" is chosen here and the whole check is on. The visitor is then told what to do. Suspicious text alone never refuses an enquiry; the log shows it as "Noted and passed on".', 'alastor' ),
		help: active.includes( kind ) ? help : `${ help } ${ __( 'This plugin is not active at the moment.', 'alastor' ) }`,
		options: [ { value: 'off', label: __( 'Do not check', 'alastor' ) }, { value: 'watch', label: __( 'Only watch', 'alastor' ) }, { value: 'on', label: __( 'Refuse', 'alastor' ) } ],
	} );
	const range = ( min, max ) => ( v ) => ( v >= min && v <= max ? '' : sprintf( /* translators: 1, 2: numbers. */ __( 'Enter %1$d to %2$d.', 'alastor' ), min, max ) );
	return (
		<Load state={ state }>
			{ ( d ) => (
				<>
					{ d.multisite && <Notice tone="info" title={ __( 'Registration in a network', 'alastor' ) }><p>{ __( 'The sign-up page of a WordPress network is not checked. Comments are.', 'alastor' ) }</p></Notice> }
					<SettingsForm module="spam" onSaved={ refresh } fields={ [
						{ id: 'comments', group: __( 'What is checked', 'alastor' ), type: 'switch', label: __( 'Comments', 'alastor' ), help: __( 'The comment form, the REST API and pingbacks. Shop reviews too, when they use the comment form of WordPress.', 'alastor' ) },
						{ id: 'registration', group: __( 'What is checked', 'alastor' ), type: 'switch', label: __( 'Registration', 'alastor' ), help: d.registration ? __( 'The registration page of WordPress. For WooCommerce, see below.', 'alastor' ) : __( 'Registration is closed in the general settings of WordPress, so there is nothing to check at the moment.', 'alastor' ) },
						{ id: 'forms', group: __( 'What is checked', 'alastor' ), type: 'list', mono: true, max: 20, label: __( 'Forms of other plugins', 'alastor' ), placeholder: 'my_contact_form', help: __( 'Names of the actions that forms send to admin-ajax.php or admin-post.php. The developer of the form knows them. ALASTOR lists messages that look like spam in the log. It never stops one, because it cannot tell the sender.', 'alastor' ) },
						plugin( 'form_cf7', 'cf7', __( 'Contact Form 7', 'alastor' ), __( 'All contact forms of this plugin.', 'alastor' ), d.plugins ),
						plugin( 'form_wpforms', 'wpforms', __( 'WPForms', 'alastor' ), __( 'All forms without a payment. Forms with a payment are left out, so that no order is lost.', 'alastor' ), d.plugins ),
						plugin( 'form_woo', 'woo', __( 'WooCommerce registration', 'alastor' ), __( 'The registration on the account page. Accounts made during checkout are not checked, so that no order is lost.', 'alastor' ), d.plugins ),
						{ id: 'min_seconds', group: __( 'Time', 'alastor' ), type: 'number', label: __( 'Shortest time to fill in a form', 'alastor' ), unit: __( 'seconds', 'alastor' ), min: 1, max: 30, validate: range( 1, 30 ), help: __( 'On a page from a page cache the time counts from when the copy was made, so there this reason seldom applies.', 'alastor' ) },
						{ id: 'max_days', group: __( 'Time', 'alastor' ), type: 'number', label: __( 'A form is old after', 'alastor' ), unit: __( 'days', 'alastor' ), min: 7, max: 365, validate: range( 7, 365 ), help: __( 'An old form adds 20 points. That alone never holds a comment, so cached pages keep working.', 'alastor' ) },
						{ id: 'keep_days', group: __( 'Log', 'alastor' ), type: 'number', label: __( 'Keep entries for', 'alastor' ), unit: __( 'days', 'alastor' ), min: 7, max: 365, validate: range( 7, 365 ), help: __( 'Also the time for which repeated texts are recognised.', 'alastor' ) },
					] } />
				</>
			) }
		</Load>
	);
}

function SpamScreen() {
	const tab = useRoute().parts[ 0 ] || 'log';
	const View = { log: Log, allowed: AllowedList, settings: Options }[ tab ] || Log;
	const label = __( 'Spam check', 'alastor' );
	return (
		<Page title={ label } intro={ __( 'Finds spam in comments, registrations and common forms on this server. No outside service, no puzzle, no cookie.', 'alastor' ) } tabs={ <Tabs label={ label } value={ tab } items={ [
			{ id: 'log', label: __( 'Log', 'alastor' ), to: '/spam' },
			{ id: 'allowed', label: __( 'Allowed', 'alastor' ), to: '/spam/allowed' },
			{ id: 'settings', label: __( 'Settings', 'alastor' ), to: '/spam/settings' },
		] } /> }>
			<View />
		</Page>
	);
}

export default {
	id: 'spam', group: 'protection', order: 55, label: __( 'Spam check', 'alastor' ), icon: 'mail', component: SpamScreen,
	keywords: 'spam comments registration reviews honeypot disposable email links contact form 7 wpforms woocommerce',
	pages: [ { to: '/spam/allowed', label: __( 'Allowed people for comments', 'alastor' ) }, { to: '/spam/settings', label: __( 'Settings of the spam check', 'alastor' ) } ],
};
