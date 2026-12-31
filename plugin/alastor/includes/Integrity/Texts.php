<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Integrity;

defined( 'ABSPATH' ) || exit;

/**
 * Turns differences into findings: how serious, and what they do and do not say.
 */
final class Texts {

	public static function finding( array $def, array $item, int $run ): array {
		$local  = 'local' === $item['origin'];
		$watch  = 'area:watch' === $def['key'];
		$name   = basename( $item['path'] );
		$state  = $item['state'];
		$titles = $local ? [
			/* translators: %s: file name. */
			'modified'   => __( '%s changed since the baseline', 'alastor' ),
			/* translators: %s: file name. */
			'missing'    => __( '%s was removed since the baseline', 'alastor' ),
			/* translators: %s: file name. */
			'unexpected' => 'area:uploads' === $def['key'] ? __( 'Code in the uploads folder: %s', 'alastor' ) : __( '%s is new since the baseline', 'alastor' ),
			/* translators: %s: file name. */
			'unreadable' => __( '%s could not be read', 'alastor' ),
		] : [
			/* translators: %s: file name. */
			'modified'   => __( '%s differs from the official version', 'alastor' ),
			/* translators: %s: file name. */
			'missing'    => __( '%s is missing', 'alastor' ),
			/* translators: %s: file name. */
			'unexpected' => __( '%s is not part of the official release', 'alastor' ),
			/* translators: %s: file name. */
			'unreadable' => __( '%s could not be read', 'alastor' ),
		];
		$why = 'unexpected' === $state ? $item['why'] : '';
		if ( in_array( $why, [ 'first', 'known', 'keys' ], true ) ) {
			/* translators: %s: file name. */
			$titles['unexpected'] = __( '%s does not belong to WordPress', 'alastor' );
		}
		$label = $def['name'] . ( '' !== $def['version'] ? ' ' . $def['version'] : '' );
		$actions = [];
		if ( ! $local && in_array( $state, [ 'modified', 'missing' ], true ) ) {
			$actions[] = Restorer::ACTION;
		} elseif ( $local && 'unreadable' !== $state ) {
			$actions[] = Restorer::ACCEPT;
			if ( $watch && 'unexpected' !== $state && 'wp-config.php' !== $name ) {
				$actions[] = Restorer::ACTION;
			}
		}
		return [
			'module'         => 'integrity',
			'type'           => 'integrity.' . $state,
			'rule_id'        => 'integrity.' . $state . ( $local ? '.local' : '' ),
			'rule_version'   => '1',
			'title'          => sprintf( $titles[ $state ], $name ),
			'severity'       => self::severity( $def, $item ),
			'confidence'     => $local ? 'high' : 'confirmed',
			'method'         => 'integrity',
			'object_type'    => 'file',
			'object'         => $item['path'],
			'reason'         => match ( $state ) {
				'modified'   => $local
					? __( 'The SHA-256 hash of this file is not the one in the baseline.', 'alastor' )
					/* translators: %s: plugin, theme or WordPress with version. */
					: sprintf( __( 'The content of this file is not the one published for %s.', 'alastor' ), $label ),
				'missing'    => $local
					? __( 'The file is in the baseline and no longer on the site.', 'alastor' )
					/* translators: %s: plugin, theme or WordPress with version. */
					: sprintf( __( 'The official release of %s contains this file. It is not on the site.', 'alastor' ), $label ),
				'unexpected' => match ( true ) {
					'first' === $why               => __( 'It lies in the main folder and was there at the first check. WordPress has no such file. Your host, a plugin or somebody who worked on the site may have put it there.', 'alastor' ),
					'known' === $why               => __( 'It lies in the main folder. A security plugin on this site puts a file with this name there. This check does not know its original content.', 'alastor' ),
					'keys' === $why                => __( 'It lies in the main folder and only sets secret keys. Some hosts keep the keys of WordPress in a file of their own.', 'alastor' ),
					'comments' === $why            => ( $local
						? __( 'It lies in the main folder, and WordPress has no such file.', 'alastor' )
						/* translators: %s: plugin, theme or WordPress with version. */
						: sprintf( __( 'The official release of %s has no such file.', 'alastor' ), $label ) ) . ' ' . __( 'It holds only comments, so it does nothing by itself. If code is added, the next check reports it with a higher level.', 'alastor' ),
					'area:uploads' === $def['key'] => __( 'WordPress stores media here. A file that the server can run does not belong here, unless a plugin put it there on purpose.', 'alastor' ),
					$local                         => __( 'The file was not there when the baseline was made.', 'alastor' ),
					/* translators: %s: plugin, theme or WordPress with version. */
					default                        => sprintf( __( 'The official release of %s has no such file.', 'alastor' ), $label ),
				},
				default      => __( 'The server did not let ALASTOR open this file or folder, so nothing is known about its content.', 'alastor' ),
			},
			'evidence'       => array_filter( [
				'part'       => $label,
				'compared_with' => in_array( $why, [ 'first', 'known' ], true ) ? '' : self::compared( $item['origin'] ),
				'expected'   => $item['expected'],
				'found'      => $item['hash'],
				'size'       => $item['size'],
				'changed_on_disk' => $item['mtime'] ? gmdate( 'Y-m-d H:i:s', $item['mtime'] ) . ' UTC' : '',
				'permissions' => $item['perms'],
			] ),
			'recommendation' => match ( true ) {
				'unreadable' === $state => __( 'Check the owner and the permissions of the file, then check again.', 'alastor' ),
				'first' === $why => __( 'If you know what the file is for, accept it. If not, ask your host or whoever built the site before you move it away.', 'alastor' ),
				'known' === $why => __( 'You need to do nothing while you use that plugin.', 'alastor' ),
				'keys' === $why  => __( 'You need to do nothing. Do not delete the file, because wp-config.php may need it.', 'alastor' ),
				! $local && 'unexpected' === $state => __( 'Find out where the file comes from. If nobody put it there on purpose, move it to quarantine.', 'alastor' ),
				! $local => __( 'Look at the comparison. If the change is not yours, put the official version back.', 'alastor' ),
				$watch   => __( 'Look at the comparison. If you, WordPress or a plugin made the change, accept it.', 'alastor' ),
				default  => __( 'If you or an update made the change, accept it. Otherwise look at the file, and install the plugin or theme again from its original package.', 'alastor' ),
			},
			'limitation'     => $local
				? __( 'The baseline is a record of an earlier state of this site. It does not prove that the earlier state was safe, and a change is not always harmful.', 'alastor' )
				: __( 'A difference is a fact, not proof of an attack. Edits by hand, translations and some hosts change files too.', 'alastor' ),
			'scan_id'        => $run < 1000000000 ? $run : 0,
			'actions'        => $actions,
		];
	}

	public static function part( array $def, string $kind, array $at, int $count ): array {
		$name = $def['name'];
		$php  = $at['php'] ?? [];
		$more = count( $php ) - 10;
		$list = implode( ', ', array_slice( $php, 0, 10 ) );
		$base = [
			'module'      => 'integrity',
			'type'        => 'integrity.' . $kind,
			'rule_id'     => 'integrity.' . $kind,
			'rule_version' => '1',
			'confidence'  => 'confirmed',
			'method'      => 'integrity',
			'object_type' => 'area' === $def['type'] ? 'setting' : $def['type'],
			'object'      => 'plugin' === $def['type'] && '' !== $def['main'] ? ( $def['dirs'] ? $def['slug'] . '/' . $def['main'] : $def['main'] ) : ( 'area' === $def['type'] ? $def['name'] : $def['slug'] ),
			'evidence'    => array_filter( [ 'part' => $name, 'version' => $def['version'], 'differences' => $count, 'files' => array_slice( $php, 0, 50 ) ] ),
			'scan_id'     => $at['run'] < 1000000000 ? $at['run'] : 0,
			'actions'     => 'local' === $at['origin'] ? [ Restorer::ACCEPT ] : [],
		];
		return $base + match ( $kind ) {
			'version'      => [
				'severity'       => 'low',
				/* translators: 1: plugin or theme name, 2: old version, 3: new version. */
				'title'          => sprintf( __( '%1$s changed from version %2$s to %3$s', 'alastor' ), $name, $at['moved'], $def['version'] ?: '?' ),
				/* translators: %d: number of files. */
				'reason'         => sprintf( _n( '%d file differs from the baseline of the old version, as after an update.', '%d files differ from the baseline of the old version, as after an update.', $count, 'alastor' ), $count ),
				'recommendation' => __( 'If you updated it, accept the new version as the baseline. If nobody did, treat it as an unknown change.', 'alastor' ),
				'limitation'     => __( 'WordPress.org has no checksums for it, so ALASTOR cannot tell whether the new files are the ones its author published.', 'alastor' ),
			],
			'many'         => [
				'severity'       => 'high',
				/* translators: %s: plugin or theme name. */
				'title'          => sprintf( __( '%s has too many differences to list each as a finding', 'alastor' ), $name ),
				/* translators: %d: number of files. */
				'reason'         => sprintf( __( '%d files differ. The first 200 have their own findings; all of them are listed under File integrity.', 'alastor' ), $count ),
				'recommendation' => __( 'Install the same version again from its original source, then check again.', 'alastor' ),
				'limitation'     => __( 'A wrong version number in the plugin or theme has the same effect.', 'alastor' ),
			],
			'unverifiable' => [
				'severity'       => 'medium',
				/* translators: %s: plugin or theme name. */
				'title'          => sprintf( __( '%s can no longer be compared with an official version', 'alastor' ), $name ),
				'reason'         => __( 'An earlier check had official data for it. Now its version number, its name or its update address points to something WordPress.org does not know.', 'alastor' ),
				'recommendation' => __( 'Find out what changed. If you replaced it with another edition, accept the baseline.', 'alastor' ),
				'limitation'     => __( 'Its author may have withdrawn the version, which is harmless.', 'alastor' ),
			],
			default        => [
				'severity'       => 'low',
				/* translators: %s: plugin or theme name. */
				'title'          => sprintf( __( '%s is new and has no official checksums', 'alastor' ), $name ),
				'reason'         => __( 'It appeared since the last check. ALASTOR recorded a baseline of its files, which shows later changes only.', 'alastor' ) . match ( true ) {
					! $php    => '',
					/* translators: 1: list of file names, 2: number of files. */
					$more > 0 => ' ' . sprintf( _n( 'PHP files in it: %1$s and %2$s more.', 'PHP files in it: %1$s and %2$s more.', $more, 'alastor' ), $list, number_format_i18n( $more ) ),
					/* translators: %s: list of file names. */
					default   => ' ' . sprintf( __( 'PHP files in it: %s.', 'alastor' ), $list ),
				},
				'recommendation' => __( 'Make sure that you installed it and that it came from its author. Then accept the baseline.', 'alastor' ),
				'limitation'     => __( 'ALASTOR cannot tell whether these files are the ones its author published.', 'alastor' ),
			],
		};
	}

	public static function compared( string $origin ): string {
		return match ( $origin ) {
			'official' => __( 'published checksums', 'alastor' ),
			'package'  => __( 'official package', 'alastor' ),
			default    => __( 'local baseline', 'alastor' ),
		};
	}

	private static function severity( array $def, array $item ): string {
		$name   = basename( $item['path'] );
		$code   = (bool) preg_match( Targets::CODE, $name );
		$script = (bool) preg_match( Targets::SCRIPT, $name );
		$state  = $item['state'];
		if ( 'unreadable' === $state ) {
			return 'low';
		}
		if ( 'unexpected' === $state && '' !== $item['why'] ) {
			return in_array( $item['why'], [ 'known', 'keys' ], true ) ? 'info' : 'low';
		}
		if ( 'local' !== $item['origin'] ) {
			if ( 'missing' === $state ) {
				return $code ? 'medium' : 'low';
			}
			return $code ? ( 'theme' === $def['type'] ? 'medium' : 'high' ) : ( $script ? 'medium' : 'low' );
		}
		if ( 'missing' === $state ) {
			return 'low';
		}
		if ( 'unexpected' === $state && in_array( $def['key'], [ 'area:uploads', 'area:mu-plugins', 'area:languages' ], true ) && $code ) {
			return 'high';
		}
		if ( $code && 'core' === $def['type'] && preg_match( '~^(?:wp-(?:admin|includes)/|index\.php$|xmlrpc\.php$|wp-(?!config)[a-z-]+\.php$)~', $item['path'] ) ) {
			return 'high'; // Only an update changes WordPress itself, and an update brings a new record.
		}
		return $code || 'area:watch' === $def['key'] ? 'medium' : 'low';
	}
}
