/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
const path = require( 'path' );
const webpack = require( 'webpack' );
const DependencyExtractionWebpackPlugin = require( '@wordpress/dependency-extraction-webpack-plugin' );
const base = require( '@wordpress/scripts/config/webpack.config' );

const config = Array.isArray( base ) ? base[ 0 ] : base;
const jsx = /^react\/jsx-(dev-)?runtime$/;

// WordPress 6.5 has no "react-jsx-runtime" script, so JSX is compiled against a small local one:
// an empty answer keeps the request inside the bundle, and the replacement points it at our file.
const plugins = config.plugins.filter( ( p ) => p.constructor.name !== 'DependencyExtractionWebpackPlugin' );
plugins.push(
	new DependencyExtractionWebpackPlugin( { requestToExternal: ( request ) => ( jsx.test( request ) ? '' : undefined ) } ),
	new webpack.NormalModuleReplacementPlugin( jsx, path.resolve( __dirname, 'admin/src/app/jsx-runtime.js' ) )
);

// ALASTOR_SCREENS=scanner,firewall builds only those screens. For development: a broken
// screen elsewhere in the tree then does not stop your own build.
const only = ( process.env.ALASTOR_SCREENS || '' ).split( ',' ).map( ( s ) => s.trim() ).filter( Boolean );
if ( only.length ) {
	const names = only.map( ( s ) => s.replace( /[^\w-]/g, '' ) ).join( '|' );
	plugins.push(
		new webpack.ContextReplacementPlugin( /admin[\\/]src$/, ( context ) => {
			context.regExp = new RegExp( `^\\./screens/(${ names })/index\\.js$` );
		} )
	);
}

// wp-scripts moves every file named style.scss to a second stylesheet. One stylesheet is enough here.
const { splitChunks, ...optimization } = config.optimization;

module.exports = {
	...config,
	plugins,
	optimization: { ...optimization, splitChunks: { ...splitChunks, cacheGroups: { default: false } } },
	performance: { hints: false },
};
