/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __ } from '@wordpress/i18n';

// What a piece of code does, in one plain sentence. Used only where the check stored no words of its own.
const SAYS = () => [
	[ /\$_(GET|POST|REQUEST|COOKIE)\b|php:\/\/input/, __( 'Takes a text from any visitor.', 'alastor' ) ],
	[ /base64_decode|gzinflate|str_rot13|hex2bin|strrev|gzuncompress/, __( 'Turns hidden text into readable code.', 'alastor' ) ],
	[ /\b(eval|assert|create_function)\s*\(/, __( 'Runs a text as a program.', 'alastor' ) ],
	[ /\b(system|exec|shell_exec|passthru|proc_open|popen)\s*\(/, __( 'Runs a command on the server.', 'alastor' ) ],
	[ /file_put_contents|fwrite|move_uploaded_file/, __( 'Writes a file on the server.', 'alastor' ) ],
	[ /wp_create_user|wp_insert_user|set_role/, __( 'Creates or changes an account.', 'alastor' ) ],
];

/** Notes beside the lines of an excerpt: { [line]: [ text ] }. The words of the check come first. */
export function lineNotes( f ) {
	const { excerpt, evidence } = f;
	const notes = {};
	if ( ! excerpt ) {
		return notes;
	}
	const last = excerpt.start + excerpt.text.split( '\n' ).length;
	( evidence?.signs || [] ).forEach( ( s ) => {
		if ( s.sign && s.line >= excerpt.start && s.line < last ) {
			( notes[ s.line ] = notes[ s.line ] || [] ).push( s.sign );
		}
	} );
	if ( Object.keys( notes ).length ) {
		return notes;
	}
	const marked = [].concat( excerpt.mark || [] ).map( Number );
	excerpt.text.split( '\n' ).forEach( ( line, i ) => {
		const no = excerpt.start + i;
		const found = marked.includes( no ) ? SAYS().filter( ( [ test ] ) => test.test( line ) ).map( ( x ) => x[ 1 ] ) : [];
		if ( found.length ) {
			notes[ no ] = found;
		}
	} );
	return notes;
}

/** What nobody can tell from this finding. A gap is written down, so that it is not taken for a "no". */
export function unknowns( f ) {
	const out = [];
	if ( f.object_type === 'file' ) {
		out.push( __( 'Who put the file there. File dates can be forged, so the time is a hint only.', 'alastor' ) );
	}
	if ( f.confidence !== 'confirmed' ) {
		out.push( __( 'Whether it was used. The check reads what is there and does not run it.', 'alastor' ) );
	}
	if ( f.state && ! f.state.known ) {
		out.push( __( 'Whether it is still there. ALASTOR cannot look this up by itself.', 'alastor' ) );
	}
	return out;
}
