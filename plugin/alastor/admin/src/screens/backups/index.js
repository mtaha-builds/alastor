/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __ } from '@wordpress/i18n';
import { useRoute } from '../../kit';
import { BackupList } from './List';
import { BackupDetail } from './Detail';
import { Restores } from './Restores';
import { AfterPage } from './After';
import { BackPage } from './Back';
import { BackupSettings } from './Settings';
import './style.scss';

function BackupsScreen() {
	const { parts } = useRoute();
	if ( /^\d+$/.test( parts[ 0 ] || '' ) ) {
		return <BackupDetail key={ parts[ 0 ] } id={ parts[ 0 ] } tab={ parts[ 1 ] || 'overview' } />;
	}
	if ( parts[ 0 ] === 'settings' ) {
		return <BackupSettings />;
	}
	if ( parts[ 0 ] === 'back' ) {
		return <BackPage />;
	}
	if ( parts[ 0 ] === 'restores' && /^\d+$/.test( parts[ 1 ] || '' ) ) {
		return <AfterPage key={ parts[ 1 ] } id={ +parts[ 1 ] } />;
	}
	return parts[ 0 ] === 'restores' ? <Restores /> : <BackupList />;
}

export default { id: 'backups', group: 'operations', order: 20, label: __( 'Backups', 'alastor' ), icon: 'backups', component: BackupsScreen };
