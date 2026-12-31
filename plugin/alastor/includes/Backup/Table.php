<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

defined( 'ABSPATH' ) || exit;

/**
 * Reads one table in pages and writes it as SQL. The same reader is used to
 * check a restored table, so both sides are compared by content and not by
 * what the database server says about itself.
 */
final class Table {

	private const NUMBER  = [ 'tinyint', 'smallint', 'mediumint', 'int', 'integer', 'bigint', 'decimal', 'numeric', 'dec', 'fixed', 'year', 'bit' ];
	private const FLOAT   = [ 'float', 'double', 'real' ];
	private const BINARY  = [ 'binary', 'varbinary', 'tinyblob', 'blob', 'mediumblob', 'longblob', 'geometry', 'point', 'linestring', 'polygon', 'multipoint', 'multilinestring', 'multipolygon', 'geometrycollection', 'geomcollection', 'vector' ];
	/** Types whose order in an index is the order of their comparison with a literal. */
	private const ORDERED = [ 'tinyint', 'smallint', 'mediumint', 'int', 'integer', 'bigint', 'decimal', 'numeric', 'char', 'varchar', 'binary', 'varbinary', 'date', 'datetime', 'timestamp' ];

	/** @var array<int,array{name:string,kind:string,charset:string}> */
	private array $columns = [];
	/** @var int[] Positions of the key columns in $columns. */
	private array $key = [];

	public function __construct( private Link $db, public readonly string $name ) {
		$charsets = [];
		foreach ( $db->rows( 'SHOW FULL COLUMNS FROM ' . Link::id( $name ) ) as $c ) {
			$extra = strtoupper( (string) $c['Extra'] );
			if ( str_contains( $extra, 'VIRTUAL' ) || str_contains( $extra, 'STORED' ) || str_contains( $extra, 'PERSISTENT' ) || preg_match( '/(?<!DEFAULT_)GENERATED/', $extra ) ) {
				continue; // The server fills these in.
			}
			$type            = strtolower( (string) preg_replace( '/[^a-z].*$/is', '', strtolower( $c['Type'] ) ) );
			$charsets[]      = $charset = null === $c['Collation'] ? '' : explode( '_', (string) $c['Collation'] )[0];
			$this->columns[] = [
				'name'    => (string) $c['Field'],
				'type'    => $type,
				'charset' => $charset,
				'kind'    => in_array( $type, self::NUMBER, true ) ? 'number' : ( in_array( $type, self::FLOAT, true ) ? 'float' : ( in_array( $type, self::BINARY, true ) ? 'binary' : 'text' ) ),
			];
		}
		$this->find_key();
	}

	private function find_key(): void {
		$keys = [];
		foreach ( $this->db->rows( 'SHOW INDEX FROM ' . Link::id( $this->name ) ) as $i ) {
			if ( ! (int) $i['Non_unique'] ) {
				$keys[ $i['Key_name'] ][ (int) $i['Seq_in_index'] ] = $i;
			}
		}
		uksort( $keys, static fn( $a, $b ) => ( 'PRIMARY' === $b ) <=> ( 'PRIMARY' === $a ) );
		$at = array_flip( array_column( $this->columns, 'name' ) );
		foreach ( $keys as $parts ) {
			ksort( $parts );
			$key = [];
			foreach ( $parts as $p ) {
				$pos = $at[ (string) ( $p['Column_name'] ?? '' ) ] ?? null;
				if ( null === $pos || 'YES' === strtoupper( (string) $p['Null'] ) || ! empty( $p['Sub_part'] ) || ! in_array( $this->columns[ $pos ]['type'], self::ORDERED, true ) ) {
					continue 2;
				}
				$key[] = $pos;
			}
			$this->key = $key;
			return;
		}
	}

	public function has_key(): bool {
		return (bool) $this->key;
	}

	/** Rows after a position. $at is null at the start, a list of key values, or a number of rows for tables without a key. */
	public function read( array|int|null $at, int $limit ): \Generator {
		$list = [];
		foreach ( $this->columns as $c ) {
			// Adding a double makes the server print a float with all its digits.
			$list[] = 'float' === $c['kind'] ? '(' . Link::id( $c['name'] ) . ' + 0e0)' : Link::id( $c['name'] );
		}
		$sql = 'SELECT ' . implode( ', ', $list ) . ' FROM ' . Link::id( $this->name );
		if ( $this->key ) {
			if ( is_array( $at ) ) {
				$or = [];
				foreach ( $this->key as $i => $pos ) {
					$and = [];
					for ( $j = 0; $j < $i; $j++ ) {
						$and[] = Link::id( $this->columns[ $this->key[ $j ] ]['name'] ) . ' = ' . $this->literal( $at[ $j ], $this->key[ $j ] );
					}
					$and[] = Link::id( $this->columns[ $pos ]['name'] ) . ' > ' . $this->literal( $at[ $i ], $pos );
					$or[]  = '(' . implode( ' AND ', $and ) . ')';
				}
				$sql .= ' WHERE ' . implode( ' OR ', $or );
			}
			$sql .= ' ORDER BY ' . implode( ', ', array_map( fn( $p ) => Link::id( $this->columns[ $p ]['name'] ), $this->key ) ) . " LIMIT $limit";
		} else {
			$sql .= " LIMIT $limit OFFSET " . (int) $at;
		}
		return $this->db->stream( $sql );
	}

	public function position( array $row, array|int|null $at ): array|int {
		return $this->key ? array_map( static fn( $p ) => $row[ $p ], $this->key ) : (int) $at + 1;
	}

	/** Four counters that add up the MD5 of every row. Independent of the order. */
	public static function add( array $sum, array $row ): array {
		$text = '';
		foreach ( $row as $v ) {
			$text .= null === $v ? 'N;' : strlen( $v ) . ':' . $v . ';';
		}
		$m = unpack( 'N4', md5( $text, true ) );
		return [ ( $sum[0] + $m[1] ) & 0xffffffff, ( $sum[1] + $m[2] ) & 0xffffffff, ( $sum[2] + $m[3] ) & 0xffffffff, ( $sum[3] + $m[4] ) & 0xffffffff ];
	}

	public static function sum( array $sum ): string {
		return vsprintf( '%08x%08x%08x%08x', $sum );
	}

	public function insert(): string {
		return 'INSERT INTO ' . Link::id( $this->name ) . ' (' . implode( ', ', array_map( static fn( $c ) => Link::id( $c['name'] ), $this->columns ) ) . ') VALUES ';
	}

	/**
	 * One row as SQL. When it is longer than the server accepts in one
	 * statement, long cells are left empty and filled by the returned updates.
	 *
	 * @return array{0:string,1:string[],2:bool} Values, extra statements, and whether the row is too long and has no key.
	 */
	public function values( array $row, int $max ): array {
		$cells = [];
		$total = 0;
		foreach ( $row as $i => $v ) {
			$cells[ $i ] = $this->literal( $v, $i );
			$total      += strlen( $cells[ $i ] ) + 2;
		}
		$more = [];
		$big  = false;
		if ( $total > $max ) {
			if ( ! $this->key ) {
				$big = true;
			} else {
				$where = implode( ' AND ', array_map( fn( $p ) => Link::id( $this->columns[ $p ]['name'] ) . ' = ' . $this->literal( $row[ $p ], $p ), $this->key ) );
				$step  = max( 1024, intdiv( $max, 4 ) );
				foreach ( $row as $i => $v ) {
					if ( null === $v || strlen( $cells[ $i ] ) < $step || in_array( $i, $this->key, true ) || ! in_array( $this->columns[ $i ]['kind'], [ 'text', 'binary' ], true ) || in_array( $this->columns[ $i ]['type'], [ 'json', 'geometry', 'vector' ], true ) ) {
						continue;
					}
					$cells[ $i ] = "''";
					$col         = Link::id( $this->columns[ $i ]['name'] );
					for ( $o = 0, $n = strlen( $v ); $o < $n; $o += $len ) {
						$len = min( $step, $n - $o );
						if ( 'text' === $this->columns[ $i ]['kind'] && $o + $len < $n && str_starts_with( $this->columns[ $i ]['charset'], 'utf8' ) ) {
							while ( $len > 1 && 0x80 === ( ord( $v[ $o + $len ] ) & 0xC0 ) ) {
								--$len; // Not in the middle of a character.
							}
						}
						$more[] = 'UPDATE ' . Link::id( $this->name ) . " SET $col = CONCAT($col, " . $this->literal( substr( $v, $o, $len ), $i ) . ") WHERE $where;\n";
					}
				}
			}
		}
		return [ '(' . implode( ', ', $cells ) . ')', $more, $big ];
	}

	private function literal( ?string $v, int $i ): string {
		if ( null === $v ) {
			return 'NULL';
		}
		$c = $this->columns[ $i ];
		if ( 'number' === $c['kind'] || 'float' === $c['kind'] ) {
			return is_numeric( $v ) ? $v : Link::text( $v );
		}
		if ( 'binary' === $c['kind'] ) {
			return '' === $v ? "''" : '0x' . bin2hex( $v );
		}
		if ( '' === $c['charset'] || str_starts_with( $c['charset'], 'utf8' ) ) {
			return mb_check_encoding( $v, 'UTF-8' ) ? Link::text( $v ) : '0x' . bin2hex( $v );
		}
		// Another character set: the stored bytes, labelled with that set, so nothing is converted.
		if ( '' === $v ) {
			return "''";
		}
		return in_array( $c['charset'], [ 'ascii', 'latin1', 'latin2' ], true ) && ! preg_match( '/[^\x00-\x7f]/', $v ) ? Link::text( $v ) : '_' . $c['charset'] . ' 0x' . bin2hex( $v );
	}

	/** CREATE TABLE text and its foreign keys, which are added after all tables exist. @return array{0:string,1:string[]} */
	public function create(): array {
		$row   = $this->db->rows( 'SHOW CREATE TABLE ' . Link::id( $this->name ), MYSQLI_NUM )[0];
		$lines = explode( "\n", (string) $row[1] );
		$keys  = [];
		foreach ( $lines as $n => $line ) {
			if ( preg_match( '/^\s*(CONSTRAINT `(?:[^`]|``)+` FOREIGN KEY .*?),?$/', $line, $m ) ) {
				$keys[] = $m[1];
				unset( $lines[ $n ] );
			}
		}
		$sql = implode( "\n", $lines );
		return [ $keys ? (string) preg_replace( '/,\n\)/', "\n)", $sql, 1 ) : $sql, $keys ];
	}

	/** @return array<string,string> name => statement without the DEFINER. */
	public function triggers(): array {
		$out = [];
		foreach ( $this->db->rows( 'SHOW TRIGGERS WHERE `Table` = ' . Link::text( $this->name ) ) as $t ) {
			$row                  = $this->db->rows( 'SHOW CREATE TRIGGER ' . Link::id( $t['Trigger'] ), MYSQLI_NUM )[0];
			$out[ $t['Trigger'] ] = (string) preg_replace( '/^CREATE\s+DEFINER\s*=\s*(?:`(?:[^`]|``)*`|\S+?)@(?:`(?:[^`]|``)*`|\S+)\s+/i', 'CREATE ', (string) $row[2] );
		}
		return $out;
	}

	/** Reads on from a position and adds to the sum. @return array{0:array|int|null,1:array,2:int,3:bool} position, sum, rows, end */
	public function check( array|int|null $at, array $sum, int $rows, callable $ok ): array {
		do {
			$n = 0;
			foreach ( $this->read( $at, 1000 ) as $row ) {
				$at  = $this->position( $row, $at );
				$sum = self::add( $sum, $row );
				++$n;
			}
			$rows += $n;
			if ( $n < 1000 ) {
				return [ $at, $sum, $rows, true ];
			}
		} while ( $ok() );
		return [ $at, $sum, $rows, false ];
	}
}
