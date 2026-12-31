<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

defined( 'ABSPATH' ) || exit;

/**
 * One row of the jobs table, read-only for modules.
 */
final class Job {

	public int $id;
	public string $type;
	public string $state;
	public array $scope;
	public string $source;
	public int $actor_id;
	public string $phase;
	public int $done;
	public ?int $total;
	public array $summary;
	/** @var string[] */
	public array $warnings;
	public string $error;
	public int $attempts;
	public int $created_at;
	public int $started_at;
	public int $finished_at;
	public int $heartbeat_at;
	/** Null until start() has run. */
	public ?array $checkpoint;

	public static function from_row( array $row ): self {
		$j = new self();
		foreach ( [ 'id', 'actor_id', 'done', 'attempts', 'created_at', 'started_at', 'finished_at', 'heartbeat_at' ] as $k ) {
			$j->$k = (int) $row[ $k ];
		}
		foreach ( [ 'type', 'state', 'source', 'phase', 'error' ] as $k ) {
			$j->$k = (string) $row[ $k ];
		}
		$j->total      = null === $row['total'] ? null : (int) $row['total'];
		$j->scope      = Db::decode( $row['scope'] ) ?? [];
		$j->summary    = Db::decode( $row['summary'] ) ?? [];
		$j->warnings   = Db::decode( $row['warnings'] ) ?? [];
		$j->checkpoint = Db::decode( $row['checkpoint'] );
		return $j;
	}

	public function active(): bool {
		return in_array( $this->state, Jobs::ACTIVE, true );
	}

	/** Shape sent to the browser. The checkpoint stays on the server. */
	public function to_array(): array {
		$end = $this->finished_at ?: time();
		return [
			'id'           => $this->id,
			'type'         => $this->type,
			'label'        => Jobs::label( $this->type ),
			'state'        => $this->state,
			'active'       => $this->active(),
			'phase'        => $this->phase,
			'done'         => $this->done,
			'total'        => $this->total,
			'percent'      => $this->total ? min( 100, (int) floor( $this->done * 100 / $this->total ) ) : null,
			'elapsed'      => $this->started_at ? max( 0, $end - $this->started_at ) : 0,
			'scope'        => (object) Redact::data( $this->scope ),
			'source'       => $this->source,
			'actor'        => $this->actor_id ? ( get_userdata( $this->actor_id )->display_name ?? '' ) : '',
			'summary'      => (object) $this->summary,
			'warnings'     => $this->warnings,
			'error'        => $this->error,
			'created_at'   => $this->created_at,
			'started_at'   => $this->started_at ?: null,
			'finished_at'  => $this->finished_at ?: null,
			'heartbeat_at' => $this->heartbeat_at ?: null,
			'can'          => [
				'pause'  => in_array( $this->state, [ 'queued', 'running' ], true ),
				'resume' => in_array( $this->state, [ 'paused', 'stale', 'failed' ], true ),
				'cancel' => in_array( $this->state, [ 'queued', 'running', 'paused', 'stale' ], true ),
			],
		];
	}
}
