/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __, sprintf } from '@wordpress/i18n';
import { Code, Copy, KeyValue, Link, Page, Section, boot } from '../../kit';
import { Mark } from '../../app/Logo';
import './style.scss';

const COMMANDS = () => [
	[ 'wp alastor status', __( 'State of every part and the open findings', 'alastor' ) ],
	[ 'wp alastor findings --status=open', __( 'List of findings', 'alastor' ) ],
	[ 'wp alastor scan --fail-on=high', __( 'Scan for malware. Ends with 1 when something is found, 2 when not everything was read', 'alastor' ) ],
	[ 'wp alastor settings export > settings.json', __( 'Save all settings, without passwords and keys', 'alastor' ) ],
	[ 'wp alastor jobs', __( 'Newest scans and other jobs', 'alastor' ) ],
	[ 'wp alastor run', __( 'Continue waiting jobs until they end', 'alastor' ) ],
	[ 'wp alastor unlock', __( 'Lift all lockouts and automatic blocks', 'alastor' ) ],
	[ 'wp alastor recovery-link <user>', __( 'One-time link that lets an administrator past a block', 'alastor' ) ],
	[ 'wp alastor activity-check', __( 'Check the seal of the activity log', 'alastor' ) ],
	[ 'wp alastor report --days=30 --format=html > report.html', __( 'Create a report', 'alastor' ) ],
	[ 'wp alastor diagnostics', __( 'Facts for support, without secrets', 'alastor' ) ],
];

const AboutScreen = () => (
	<Page title={ __( 'About and help', 'alastor' ) }>
		<div className="al-about-head">
			<Mark size={ 72 } />
			<div>
				<p className="al-about-lead">{ __( 'In Greek myth, Alastor is the one who pursues wrongdoers. This plugin looks for the traces an attack leaves on your site, and shows where someone could still get in.', 'alastor' ) }</p>
				<p className="al-dim">{ sprintf( /* translators: %s: version */ __( 'Version %s. Created by Muhammad Taha.', 'alastor' ), boot.version || '1.0.0' ) }</p>
			</div>
		</div>
		<div className="al-columns">
			<Section title={ __( 'How it works', 'alastor' ) }>
				<ul className="al-bullets">
					<li>{ __( 'Everything runs on your own server. Files, settings and logs stay there, unless you send them elsewhere yourself, for example with a backup or a message.', 'alastor' ) }</li>
					<li>{ __( 'Checks read files and database entries and compare them with rules and with official checksums. They never run what they find.', 'alastor' ) }</li>
					<li>{ __( 'A match becomes a finding, with the reason, the evidence, how sure the rule is, and what to do.', 'alastor' ) }</li>
					<li>{ __( 'Before a file is changed or removed, an encrypted copy goes to the vault, so you can take the step back.', 'alastor' ) }</li>
					<li>{ __( 'Work runs in short steps, so it also works on shared hosting. You can close the browser.', 'alastor' ) }</li>
				</ul>
			</Section>
			<Section title={ __( 'What it cannot do', 'alastor' ) }>
				<ul className="al-bullets">
					<li>{ __( 'It finds what its rules describe. New or well-hidden malware can go unnoticed.', 'alastor' ) }</li>
					<li>{ __( 'It runs inside WordPress. Requests that never reach PHP, and other sites on the same server, are out of its sight.', 'alastor' ) }</li>
					<li>{ __( 'It cannot absorb a flood of traffic. That needs your host or a CDN.', 'alastor' ) }</li>
					<li>{ __( 'Someone with full access to the server can switch off any plugin, this one included.', 'alastor' ) }</li>
					<li>{ __( 'It does not replace updates, good passwords and a backup in another place.', 'alastor' ) }</li>
				</ul>
			</Section>
		</div>
		<Section title={ __( 'If ALASTOR locks you out', 'alastor' ) } description={ __( 'Try these in order. Save this page or print it, because you will not see it when you are locked out.', 'alastor' ) }>
			<ol className="al-about-steps">
				<li><strong>{ __( 'Ask for a recovery link.', 'alastor' ) }</strong> { __( 'Open this address, enter the email address of your administrator account, and use the link in the email within 30 minutes. It lifts blocks, but you still need your password and your second step.', 'alastor' ) }{ boot.recovery_url && <span className="al-row"><code className="al-about-url">{ boot.recovery_url }</code><Copy value={ boot.recovery_url } label={ __( 'Copy address', 'alastor' ) } /></span> }</li>
				<li><strong>{ __( 'Use the command line.', 'alastor' ) }</strong> <code>wp alastor unlock</code></li>
				<li><strong>{ __( 'Switch ALASTOR off for a moment.', 'alastor' ) }</strong> { __( 'Add this line to wp-config.php, above "That\'s all, stop editing". Remove it afterwards, because nothing is protected while it is there.', 'alastor' ) }<Code block label={ __( 'wp-config.php: everything off', 'alastor' ) }>{ "define( 'ALASTOR_DISABLE', true );" }</Code></li>
				<li><strong>{ __( 'Only the firewall gets in the way?', 'alastor' ) }</strong> { __( 'This line stops the firewall and keeps the rest.', 'alastor' ) }<Code block label={ __( 'wp-config.php: only the firewall off', 'alastor' ) }>{ "define( 'ALASTOR_FIREWALL_DISABLE', true );" }</Code></li>
			</ol>
		</Section>
		<Section title={ __( 'Commands', 'alastor' ) } description={ __( 'For the command line, with WP-CLI installed.', 'alastor' ) }>
			<ul className="al-about-commands">{ COMMANDS().map( ( [ c, text ] ) => <li key={ c }><span className="al-row"><code>{ c }</code><Copy value={ c } label={ __( 'Copy command', 'alastor' ) } /></span><span className="al-dim">{ text }</span></li> ) }</ul>
		</Section>
		<Section title={ __( 'Free and open source', 'alastor' ) }>
			<div className="al-stack al-about-text">
				<p>{ __( 'ALASTOR is free. There is no paid version, no license key, no account and no advertising. Every feature is open to everyone.', 'alastor' ) }</p>
				<p>{ __( 'You may use, study, change and share it under the GNU General Public License, version 2 or later. It comes without any warranty, as far as the law allows.', 'alastor' ) } <Link to="https://www.gnu.org/licenses/old-licenses/gpl-2.0.html">{ __( 'Read the license', 'alastor' ) }</Link></p>
				<KeyValue items={ [
					{ label: __( 'Copyright', 'alastor' ), value: '\u00a9 2026 Muhammad Taha' },
					{ label: __( 'License', 'alastor' ), value: 'GPL-2.0-or-later' },
					{ label: __( 'Fonts', 'alastor' ), value: __( 'Instrument Sans and JetBrains Mono, SIL Open Font License 1.1, included in the plugin', 'alastor' ) },
					{ label: __( 'Independent', 'alastor' ), value: __( 'ALASTOR is not made or approved by the WordPress project or by any service it can work with. Their names belong to their owners.', 'alastor' ) },
				] } />
				<p><Link to="/privacy">{ __( 'What ALASTOR stores and whom it contacts', 'alastor' ) }</Link></p>
			</div>
		</Section>
	</Page>
);

export default { id: 'about', group: 'configuration', order: 90, label: __( 'About and help', 'alastor' ), icon: 'about', component: AboutScreen, keywords: 'help version licence gpl recovery locked out wp-cli commands limits' };
