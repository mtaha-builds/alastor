/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __ } from '@wordpress/i18n';
import { Button, Link, Section } from '../../kit';

const List = ( { items } ) => <ul className="al-bullets">{ items.map( ( i ) => <li key={ i }>{ i }</li> ) }</ul>;

export default function Specialist() {
	return (
		<>
			<p className="al-expert-measure">{ __( 'Some cases need a person who knows servers and code. ALASTOR has no such people, recommends nobody and earns nothing from your choice. These points help you choose for yourself.', 'alastor' ) }</p>
			<Section title={ __( 'When to ask for one', 'alastor' ) }>
				<List items={ [
					__( 'The same findings come back after a repair.', 'alastor' ),
					__( 'Payments, health data or other sensitive data may be affected.', 'alastor' ),
					__( 'You cannot sign in, or the host has switched the site off.', 'alastor' ),
					__( 'An authority, an insurer or a client needs a written report.', 'alastor' ),
				] } />
			</Section>
			<Section title={ __( 'Where to look', 'alastor' ) }>
				<List items={ [
					__( 'Your host may help or have a security team. Ask what it costs first.', 'alastor' ),
					__( 'The person who built or looks after your site knows it best.', 'alastor' ),
					__( 'Some countries have a public office for computer security that answers questions from small businesses.', 'alastor' ),
				] } />
				<p className="al-expert-measure">{ __( 'In the WordPress support forums, volunteers answer free of charge. Everything there is public, so never post your case file.', 'alastor' ) } <Link to="https://wordpress.org/support/forums/">{ __( 'WordPress support forums', 'alastor' ) }</Link></p>
			</Section>
			<Section title={ __( 'What to ask before you agree', 'alastor' ) }>
				<List items={ [
					__( 'What exactly will you do, what does it cost, and what happens if the problem comes back?', 'alastor' ),
					__( 'Will you look for the way in, or only remove what is visible?', 'alastor' ),
					__( 'Will I get a written report with every changed file?', 'alastor' ),
					__( 'Who will have access, and what happens to copies of my data when you are finished?', 'alastor' ),
					__( 'Can I speak to somebody you have helped before?', 'alastor' ),
				] } />
				<p className="al-expert-measure">{ __( 'Be careful with anybody who contacts you first, guarantees a clean site for ever, or asks for your password by email.', 'alastor' ) }</p>
			</Section>
			<Section title={ __( 'How to give access safely', 'alastor' ) }>
				<List items={ [
					__( 'Make a backup first.', 'alastor' ),
					__( 'Create a new account for this person. Do not share your own.', 'alastor' ),
					__( 'Send the name and the password on two different ways, for example mail and phone.', 'alastor' ),
					__( 'If they can see personal data of your customers, ask which contract you need for that. Your data protection authority or a lawyer can tell you.', 'alastor' ),
					__( 'Delete the account when the work is done, and change what they have seen.', 'alastor' ),
				] } />
				<div className="al-row"><Button href="/expert/case" icon="file">{ __( 'Make a case file', 'alastor' ) }</Button></div>
			</Section>
		</>
	);
}
