/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { Button, ConfirmAction, Dialog, Field, Load, Page, Radios, Skeleton, Tabs, Tag, Textarea, useApi, useRoute } from '../../kit';
import Checks from './Checks';
import Helper from './Helper';
import Records, { Hold } from './Records';
import Work, { History } from './Work';
import { Priority, TicketStatus, refresh, useChange } from './parts';

function Close( { t, info } ) {
	const [ asking, setAsking ] = useState( false );
	const [ confirm, setConfirm ] = useState( false );
	const [ outcome, setOutcome ] = useState( 'solved' );
	const [ text, setText ] = useState( '' );
	return (
		<>
			<Button onClick={ () => setAsking( true ) }>{ __( 'Close ticket', 'alastor' ) }</Button>
			<Dialog open={ asking } onClose={ () => setAsking( false ) } title={ __( 'How did it end?', 'alastor' ) } onSubmit={ () => {
				setAsking( false );
				setConfirm( true );
			} } footer={
				<>
					<Button onClick={ () => setAsking( false ) }>{ __( 'Cancel', 'alastor' ) }</Button>
					<Button type="submit" variant="primary">{ __( 'Continue', 'alastor' ) }</Button>
				</>
			}>
				<div className="al-stack">
					<Field group label={ __( 'Result', 'alastor' ) }><Radios value={ outcome } onChange={ setOutcome } options={ info.outcomes } /></Field>
					<Field label={ __( 'Last note', 'alastor' ) } optional><Textarea rows={ 3 } value={ text } onChange={ setText } maxLength={ 8000 } /></Field>
				</div>
			</Dialog>
			<ConfirmAction open={ confirm } onClose={ () => setConfirm( false ) } path={ `/desk/tickets/${ t.id }/close` } args={ { outcome, text } } label={ __( 'Close ticket', 'alastor' ) } title={ __( 'Close this ticket?', 'alastor' ) } onDone={ refresh } />
		</>
	);
}

export default function Ticket( { id, info } ) {
	const state = useApi( `/desk/tickets/${ id }` );
	const { query, go } = useRoute();
	const t = state.data;
	const change = useChange( id, state.setData );
	const tab = [ 'helper', 'records', 'checks', 'history' ].includes( query.tab ) ? query.tab : 'work';
	const closed = t?.status === 'closed';
	const show = ( next ) => go( { tab: next === 'work' ? '' : next } );
	const View = { work: Work, helper: Helper, records: Records, checks: Checks, history: History }[ tab ];
	return (
		<Page
			title={ t?.title || __( 'Ticket', 'alastor' ) }
			back={ { to: '/desk', label: __( 'All tickets', 'alastor' ) } }
			meta={ t && <><TicketStatus ticket={ t } /><Priority level={ t.priority } label={ t.priority_label } />{ t.late && <Tag plain tone="high" shape="high">{ __( 'Overdue', 'alastor' ) }</Tag> }<span className="al-dim">{ t.kind_label }, { t.assignee || __( 'nobody in charge', 'alastor' ) }</span></> }
			actions={ t && ( closed ? (
				<>
					<Button busy={ change.busy === 'reopen' } onClick={ () => change.run( 'reopen', 'reopen', {}, __( 'The ticket is open again', 'alastor' ) ) }>{ __( 'Open again', 'alastor' ) }</Button>
					<ConfirmAction danger path={ `/desk/tickets/${ id }/delete` } label={ __( 'Delete', 'alastor' ) } title={ __( 'Delete this ticket?', 'alastor' ) } onDone={ () => {
						go( '/desk' );
						refresh();
					} } />
				</>
			) : <Close t={ t } info={ info } /> ) }
			tabs={ t && <Tabs label={ __( 'Ticket', 'alastor' ) } value={ tab } onChange={ show } items={ [
				{ id: 'work', label: __( 'Work', 'alastor' ) },
				{ id: 'helper', label: __( 'Help from outside', 'alastor' ) },
				{ id: 'records', label: __( 'Records', 'alastor' ) },
				{ id: 'checks', label: __( 'Final checks', 'alastor' ) },
				{ id: 'history', label: __( 'History', 'alastor' ), count: t.history_total },
			] } /> }
		>
			<Load state={ state } skeleton={ <Skeleton lines={ 8 } /> }>{ ( d ) => (
				<div className="al-stack al-stack--loose">
					{ ! closed && <Hold t={ d } change={ change } onRecord={ () => show( 'records' ) } /> }
					<View t={ d } info={ info } change={ change } closed={ closed } />
				</div>
			) }</Load>
		</Page>
	);
}
