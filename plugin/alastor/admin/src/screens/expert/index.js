/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __ } from '@wordpress/i18n';
import { Page, Tabs, useRoute } from '../../kit';
import Guide from './Guide';
import CaseFile from './CaseFile';
import Specialist from './Specialist';
import './style.scss';

function ExpertScreen() {
	const { parts } = useRoute();
	const tab = [ 'case', 'specialist' ].includes( parts[ 0 ] ) ? parts[ 0 ] : 'guide';
	const View = { guide: Guide, case: CaseFile, specialist: Specialist }[ tab ];
	return (
		<Page
			title={ __( 'Hacked site help', 'alastor' ) }
			intro={ __( 'What to do when your site was hacked, step by step, and a file you can hand to a specialist. ALASTOR is a program without staff: nobody reads along, and no tool can promise a clean site.', 'alastor' ) }
			tabs={ <Tabs label={ __( 'Hacked site help', 'alastor' ) } value={ tab } items={ [
				{ id: 'guide', label: __( 'Guide', 'alastor' ), to: '/expert' },
				{ id: 'case', label: __( 'Case file', 'alastor' ), to: '/expert/case' },
				{ id: 'specialist', label: __( 'Finding a specialist', 'alastor' ), to: '/expert/specialist' },
			] } /> }
		>
			<View />
		</Page>
	);
}

export default {
	id: 'expert',
	group: 'operations',
	order: 15,
	label: __( 'Hacked site help', 'alastor' ),
	icon: 'help',
	keywords: __( 'hacked malware infected expert specialist help guide case file host law customers', 'alastor' ),
	pages: [
		{ to: '/expert/case', label: __( 'Case file for a specialist', 'alastor' ), icon: 'file' },
		{ to: '/expert/specialist', label: __( 'Finding a specialist', 'alastor' ), icon: 'user' },
	],
	component: ExpertScreen,
};
