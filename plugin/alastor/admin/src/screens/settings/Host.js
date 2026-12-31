/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __, sprintf } from '@wordpress/i18n';
import { KeyValue, Notice, Section, useApi } from '../../kit';

/** What the hosting company does already and what ALASTOR leaves out because of it. Nothing on a normal server. */
export function HostFacts() {
	const { data } = useApi( '/tools/host' );
	if ( ! data || ( ! data.host && ! data.left.length && ! data.cache ) ) {
		return null;
	}
	const rows = ( list ) => <KeyValue items={ list.map( ( r ) => ( { label: r.job, value: r.text } ) ) } />;
	return (
		<Section title={ data.host ? sprintf( /* translators: %s: name of the hosting company, or "a managed host" */ __( 'This site runs on %s', 'alastor' ), data.host.name ) : __( 'This server', 'alastor' ) }>
			<div className="al-stack">
				{ data.jobs.length > 0 && <div className="al-stack al-stack--tight"><h3>{ __( 'Done by your host', 'alastor' ) }</h3>{ rows( data.jobs ) }</div> }
				{ data.left.length > 0 && <div className="al-stack al-stack--tight"><h3>{ __( 'Left out by ALASTOR here', 'alastor' ) }</h3>{ rows( data.left ) }</div> }
				{ data.cache && <Notice tone="info" title={ __( 'Cached pages', 'alastor' ) }>{ data.cache }</Notice> }
				{ data.profile && <p className="al-dim">{ __( 'ALASTOR started here with careful settings: the firewall only watches, automatic bans are off, and scans run once a week. You can change each of them.', 'alastor' ) }</p> }
			</div>
		</Section>
	);
}
