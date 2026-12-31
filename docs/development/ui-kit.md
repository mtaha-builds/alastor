# Interface kit

Everything an ALASTOR screen is made of. Import only from the kit:

```js
import { Page, DataTable, useApi } from '../../kit';
```

Kit source: `admin/src/kit/`. Tokens: `admin/src/styles/_tokens.scss`. App shell: `admin/src/app/`.

## Contents

1. [Start a screen](#1-start-a-screen)
2. [Build and check](#2-build-and-check)
3. [Addresses](#3-addresses)
4. [Data and actions](#4-data-and-actions)
5. [Page structure](#5-page-structure)
6. [Tables and filters](#6-tables-and-filters)
7. [States and messages](#7-states-and-messages)
8. [Buttons, labels and values](#8-buttons-labels-and-values)
9. [Forms and settings](#9-forms-and-settings)
10. [Dialogs and confirmed actions](#10-dialogs-and-confirmed-actions)
11. [Jobs and progress](#11-jobs-and-progress)
12. [Evidence, timeline and charts](#12-evidence-timeline-and-charts)
13. [Styles and tokens](#13-styles-and-tokens)
14. [Rules](#14-rules)
15. [What the shell expects from PHP](#15-what-the-shell-expects-from-php)

## 1. Start a screen

`admin/src/screens/scanner/index.js`:

```js
/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __ } from '@wordpress/i18n';
import { Page, Load, useApi, useRoute } from '../../kit';
import './style.scss'; // optional

function ScannerScreen() {
	const { parts, query, go } = useRoute();
	const state = useApi( '/scanner/history' );
	return (
		<Page title={ __( 'Malware scanner', 'alastor' ) } intro={ __( 'What it checks.', 'alastor' ) }>
			<Load state={ state }>{ ( data ) => <p>{ data.items.length }</p> }</Load>
		</Page>
	);
}

export default {
	id: 'scanner', group: 'protection', order: 10, label: __( 'Malware scanner', 'alastor' ), icon: 'scan', component: ScannerScreen,
};
```

The shell finds the file by itself. Fields of the default export:

| Field | Needed | Meaning |
|---|---|---|
| `id` | yes | First part of the address, `#/scanner`. Same as the folder name. |
| `group` | yes | `overview`, `protection`, `operations`, `configuration` |
| `order` | no | Position in the group, 50 by default |
| `label`, `icon`, `component` | yes | |
| `hidden` | no | `true`: has an address but no menu entry |
| `part` | no | Only in the group `protection`: the heading in the menu, `site` (What is on the site), `people` (Who gets in) or `outside` (Seen from outside). Without it the list in `app/registry.js` decides, and `site` is the fallback |
| `keywords` | no | More words for the command palette, one string |
| `pages` | no | Sub-pages for the palette: `[ { to: '/scanner/history', label, icon?, keywords? } ]` |
| `actions` | no | Palette actions: `[ { id, label, icon?, keywords?, to } ]` or with `run( { go, toast, api } )` in place of `to` |
| `badge` | no | Count in the menu: `{ path: '/overview', read: ( data ) => number, label: 'open' }`. Refreshed every minute; 0 shows nothing. |

`overview` is the start screen. A screen that throws shows an error page of its own; the rest keeps working.

## 2. Build and check

Run from `plugin/alastor`. Do not write to `admin/build` while others are working.

```bash
# Only your own screens, so a mistake in another screen does not stop you (Git Bash):
ALASTOR_SCREENS=scanner,findings npx wp-scripts build admin/src/index.js --output-path="<scratch>/build-scanner"

# All components on one page, for development only:
npx wp-scripts build admin/src/kit/dev/index.js --output-path="<scratch>/build-kit"
```

In a limited build the start screen is the first one it contains. The build writes one script and one stylesheet, `index.js` and `index.css`, and `index-rtl.css` for right-to-left languages.

## 3. Addresses

- `useRoute()` returns `{ screen, parts, query, go, href }`. `#/findings/12?tab=log` gives `screen: 'findings'`, `parts: [ '12' ]`, `query: { tab: 'log' }`. A key that ends in `[]` is an array.
- `go( '/findings/12' )` opens an address. `go( '/findings', { query: { severity: [ 'high' ] } } )` adds a query.
- `go( { status: 'new' }, { replace: true } )` changes only the query of the current address. An empty value removes the key. `replace` adds no history entry; use it for filters.
- `href( path, query )` returns the text for a link. `go` and `href` can also be imported directly.
- `useUnsaved( dirty, ask )` calls `ask( proceed )` when the user leaves with unsaved changes. `SettingsForm` already does this.

The shell moves focus to the page title and scrolls up when the address changes. Tabs that are links keep the focus.

## 4. Data and actions

Paths are relative to `/wp-json/alastor/v1`.

### useApi( path, options )

```js
const s = useApi( '/findings', { params: { status: [ 'new' ] }, poll: 0, staleAfter: 0, cache: true } );
```

Returns `{ data, error, loading, refreshing, previous, stale, updatedAt, reload(), setData( next ) }`.

- `loading`: nothing to show yet. `refreshing`: data is shown and a request is running.
- `previous`: the data still belongs to the earlier `params`.
- `stale`: the last refresh failed, or the data is older than `staleAfter` milliseconds.
- A falsy `path` waits. `poll` is in milliseconds and pauses while the tab is hidden.
- `invalidate( '/findings', '/overview' )` reloads every mounted `useApi` whose path starts with one of these. Call it after an action.

### api

`api.get( path, params )`, `api.post( path, body )`, `api.put`, `api.delete`, `api.download( path, params, filename? )`. A `FormData` body is sent as an upload. `saveBlob( blob, filename )` saves a file made in the browser.

Every failure is an `Error` with `kind` (`offline, timeout, permission, missing, conflict, rate, invalid, server`), `title`, `message`, `hint`, `code`, `status`, and `fields` (messages by field name, from `data.fields` or `data.params` of the `WP_Error`).

### useAction( fn )

```js
const save = useAction( ( body ) => api.post( '/firewall/lists', body ) );
<Button busy={ save.busy } onClick={ () => save.run( body ).then( reload, toast.error ) }>Add</Button>
```

Returns `{ run, busy, error, reset }`. `run` throws, so handle the failure: show `save.error`, or pass it to `toast.error`.

### useToast()

`const toast = useToast()`, or import `toast`. `toast.ok( title, { detail, action: { label, run }, duration } )`, `toast.info( … )`, `toast.error( errorOrText )`. Errors stay until dismissed.

Other hooks: `useDebounced( value, ms )`, `useWidth()` returns `[ ref, width ]`, `useNow( ms )` renders again at an interval, `useAlive()`.

### fmt

`fmt.number( n, digits )`, `compact`, `percent( ratio )` (0.25 is 25%), `bytes`, `date`, `day`, `shortDay`, `time`, `datetime`, `exact`, `relative`, `duration( seconds )`, `shortPath( path, max )`, `toDate`. `named( text, name )` joins a button text and the name of its row, "Remove: Anna's phone", for labels that only screen readers hear. Times may be Unix seconds, ISO text or a MySQL UTC datetime, and are shown in the site's time zone.

## 5. Page structure

| Component | Props |
|---|---|
| `Page` | `title`, `intro`, `actions`, `back: { to, label }`, `meta` (a row under the intro), `tabs` (a `<Tabs>`), `narrow` (760 px, for forms), `lead` (a larger title, only for the start screen), `children` |
| `Section` | `title`, `description`, `actions`, `id`, `level` (2), `children` |
| `Panel` | `title`, `actions`, `footer`, `flush` (no padding, for tables), `children` |
| `Diptych` | `left`, `right`: two halves with the seam between them |
| `Facts` | Numbers with their meaning: `lead` (one full sentence), `more` (a dim line), `rows: [ { id, value, tone, shape, title, text, action } ]` (only what somebody can act on; leave out what is 0), `share: [ { n, tone } ]` (parts of one whole) |
| `Folds`, `Fold` | A list of parts that open. `Fold`: `title`, `now` (one line that says how it stands), `tone` and `shape` (mark that line), `about`, `level`, `start` (open at first), `force` (opens it each time this changes to something true; the reader may close it again) |
| `Figures`, `Figure` | A row of numbers, only when they are compared with each other. Use `Facts` otherwise. `Figure`: `value`, `label`, `detail`, `to`, `tone` |
| `Tabs` | `items: [ { id, label, count?, to? } ]`, `value`, `onChange( id )`, `label`, `children?( id )` |

One `Page` per screen, and it holds the only `h1`. Direct children of `Page` get 48 px between them, so group a toolbar and its table in one element. With `to`, tabs are links and `value` comes from the route:

```jsx
<Page title="Firewall" tabs={ <Tabs label="Firewall" value={ parts[ 0 ] || 'log' } items={ [
	{ id: 'log', label: 'Requests', to: '/firewall' },
	{ id: 'rules', label: 'Rules', to: '/firewall/rules', count: 24 },
] } /> }>
```

Put content on the page itself. Use `Panel` when several things belong together, not around everything. Classes for simple layout: `al-stack` (`--tight`, `--loose`), `al-row` (`--between`), `al-columns` (set `--al-column` for the least width), `al-dim`, `al-mono`, `al-sr`, `al-bullets`.

## 6. Tables and filters

### DataTable

```jsx
<div>
	<Toolbar actions={ <Button icon="download" onClick={ … }>Export</Button> }>
		<Search value={ query.search } onChange={ ( search ) => go( { search }, { replace: true } ) } placeholder="Search findings" />
		<Filter label="Severity" multiple value={ query.severity } onChange={ ( severity ) => go( { severity }, { replace: true } ) }
			options={ SEVERITIES.map( ( v ) => ( { value: v, label: severityLabel( v ), mark: <Severity level={ v } />, count: counts[ v ] } ) ) } />
	</Toolbar>
	<DataTable
		label="Findings" path="/findings" params={ { search: query.search, severity: query.severity } } syncUrl
		sort={ { by: 'severity', dir: 'desc' } }
		filtered={ !! ( query.search || query.severity ) } onClearFilters={ () => go( { search: '', severity: '' }, { replace: true } ) }
		empty={ <Empty title="No findings" /> }
		rowLabel={ ( r ) => r.title } onRow={ ( r ) => go( `/findings/${ r.id }` ) }
		selectable bulk={ ( rows, clear ) => <Button size="sm" onClick={ … }>Acknowledge</Button> }
		columns={ [
			{ id: 'severity', label: 'Severity', sortable: true, width: 108, render: ( r ) => <Severity level={ r.severity } /> },
			{ id: 'title', label: 'Finding', lines: 2, render: ( r ) => <Cell title={ r.title } detail={ <Path value={ r.object } short /> } /> },
			{ id: 'last_seen', label: 'Last seen', sortable: true, priority: 3, nowrap: true, render: ( r ) => <Time value={ r.last_seen } /> },
		] } />
</div>
```

| Prop | Meaning |
|---|---|
| `columns` | See below |
| `path`, `params` | Server data. It sends `page, per_page, orderby, order` and `params`, and expects `{ items, total }`. A change of `params` returns to page 1. |
| `rows` | Data you already have, in place of `path`. Sorted and paged in the browser. `undefined` shows the loading rows. |
| `label` | Required. Read out by screen readers. |
| `rowKey` | Field name or function, `id` by default |
| `perPage`, `sort` | Start values: 25, `{ by, dir }` |
| `syncUrl` | Keeps page and sorting in the address. For the main table of a screen only. |
| `poll` | Refresh interval in milliseconds |
| `onRow( row )`, `rowLabel( row )` | Opens a row by click or Enter. `rowLabel` names the row. |
| `detail( row )` | Extra content under a row, opened by the arrow |
| `selectable` | `true`, or a function of the row |
| `bulk( rows, clear )` | Buttons shown while rows are selected. The selection holds across pages. |
| `empty`, `filtered`, `onClearFilters` | Empty state; with `filtered`, "nothing matches" and a Clear button |
| `reloadRef` | A ref that receives the reload function |
| `onData( answer )` | Called with every server answer, e.g. for counts |
| `dense`, `skeletonRows` | Tighter rows; number of loading rows (8) |

Column: `id` (also the `orderby` value), `label`, `render( row )`, `sortable`, `firstDir` (`desc`), `sortValue( row )` (only with `rows`), `width`, `align: 'end'`, `mono`, `nowrap`, `hideLabel`, `lines: 2` and `skeleton` (loading shape), `phone`, and `priority`:

| priority | Shown when the table is at least |
|---|---|
| 1 (default) | always |
| 2 | 560 px wide |
| 3 | 800 px wide |
| 4 | 1000 px wide |

On a phone a row becomes a short block: one main column on its own line and the others in one line below it. The main column is the first with two `lines`, or `title` or `name`. `phone` changes that for a column: `'main'` makes it the main one, `'detail'` puts it into the row's detail, and any other text, such as `'line'`, keeps it in the line below.

Columns that do not fit move into the row's detail. Keep one or two at priority 1. Keyboard: arrows, Home and End move between rows, Enter opens, Space selects, left and right close and open the detail.

### Around a table

| Component | Props |
|---|---|
| `Toolbar` | `children` (search and filters), `actions`, `label` |
| `Search` | `value`, `onChange( text )` after 250 ms, `placeholder`, `label`, `wait` |
| `Filter` | `label`, `options: [ { value, label, count?, mark? } ]`, `value`, `onChange`, `multiple` (value is an array) |

## 7. States and messages

`Load` turns a `useApi` result into the right state, so none is forgotten:

```jsx
<Load state={ s } skeleton={ <Skeleton lines={ 5 } /> } isEmpty={ ( d ) => ! d.items.length } empty={ <Empty title="No backups" /> }>
	{ ( data ) => … }
</Load>
```

| Component | Props |
|---|---|
| `Notice` | `tone` (`info, ok, warning, danger`), `title`, `children`, `actions`, `onDismiss`, `live` (announce it) |
| `Empty` | `title`, `children` (why, and what to do), `action`, `compact`, `noMatch`, `onClear`, `art` (a drawing, only for a page that is empty as a whole), `level` (of its heading; without it the kit takes the level that follows from where it stands) |
| `Art` | `name` (`still`, `unread`, `read`, `copies`, `vault`, `wire`, `paths`, `book`, `sites`), `title` (only when no text says the same), `className` |
| `ErrorState` | `error`, `title?`, `onRetry`, `compact`, `children` |
| `StaleNote` | `state` (a `useApi` result). `Load` and `DataTable` show it by themselves. |
| `Waiting` | `rows`: ruled lines where rows will be. `Load` shows it by itself. |
| `Skeleton` | `lines`, or `width` and `height` |
| `Progress` | `value`, `total` (leave out if unknown), `label`, `active`, `showValue`, `estimated`, `end` (`done` or `stopped` for the short moment in which work ends on screen, from `useEnding`) |
| `Meter` | `value`, `max`, `label`, `detail`, `warn` (0.8), `limit` (0.95). How full something is, not progress. |

An empty state must not hide "never checked" or "could not be read". Say which one it is.

## 8. Buttons, labels and values

| Component | Props |
|---|---|
| `Button` | `variant` (`default, primary, danger, quiet, link`), `size` (`md, sm`), `icon`, `iconEnd`, `busy`, `disabled`, `href` (a screen address or URL), `full`, `label`, `onClick`, and any button attribute. An icon alone needs `label`. |
| `Menu` | `items: [ { label, icon?, detail?, onSelect or href, danger?, disabled? }, '-' ]`, `label`, `trigger` (text; without it a "more" icon), `align` |
| `Link` | `to`, `quiet` (underline on hover only). Outside addresses open in a new tab. |
| `Severity` | `level`, `count`, `plain` (`true`; `false` adds a background) |
| `Confidence` | `level` (`confirmed, high, medium, low`), `long` ("High confidence") |
| `Status` | `value`, `plain`, `children` (another word with the same mark) |
| `Tag` | `tone` (`neutral, critical, high, medium, low, info, ok`), `shape`, `plain`, `children` |
| `Time` | `value`, `exact`, `prefix` |
| `Path` | `value`, `copy`, `short`, `max` (60), `to` |
| `Hash` | `value`, `length` (12), `full`, `copy` (`true`) |
| `Cell` | `title`, `detail`, `to`: the main column of a table |
| `KeyValue` | `items: [ { label, value, help? } ]`, `columns`, `showEmpty` |
| `Copy` | `value`, `label`, or `children` for a text button |
| `Tooltip` | `text`, one element as `children`. Never put needed information only in a tooltip. |
| `Icon` | `name`, `size` (16), `label` (only when it carries meaning) |

`Status` values: `new, acknowledged, investigating, resolved, dismissed, reopened`; `queued, running, paused, cancelling, cancelled, completed, completed_with_warnings, failed, stale`; `ok, attention, problem, unknown`; `on, off, monitor`; `open, closed, success, blocked, allowed, outdated`. Labels as text: `severityLabel`, `confidenceLabel`, `statusLabel`; all levels in order: `SEVERITIES`.

Icons: `overview target findings incidents scan integrity persistence vulnerabilities firewall login hardening database backups reports activity notifications settings rules integrations privacy diagnostics about search close check chevron-down chevron-up chevron-right chevron-left arrow-right arrow-left arrow-up arrow-down external copy refresh play pause stop trash download upload plus minus more filter sort warning error info ok sun moon system menu eye eye-off lock unlock key user users file folder globe clock calendar mail link plugin theme code undo edit ban quarantine server bolt list phone shield send compare wrap`. An unknown name draws `info`.

## 9. Forms and settings

### SettingsForm

Loads and saves `/settings/{module}`. Shows a save bar while something is changed, sends only what changed, shows field errors from the server, and asks before leaving with unsaved changes.

```jsx
<SettingsForm module="scanner" fields={ [
	{ id: 'schedule', group: 'Schedule', type: 'select', label: 'Scan', options: [ { value: 'daily', label: 'Every day' } ] },
	{ id: 'max_mb', group: 'Limits', type: 'number', label: 'Largest file', unit: 'MB', min: 1, max: 64,
		validate: ( v ) => ( v >= 1 && v <= 64 ? '' : 'Enter 1 to 64.' ) },
	{ id: 'skip', group: 'Limits', type: 'list', label: 'Folders to skip', placeholder: 'wp-content/cache' },
] } />
```

Props: `module`, `fields`, `path` (another address), `onSaved( values )`, `children( { values, set } )`.

Field: `id`, `type`, `label`, `help`, `group`, `groupHelp`, `groupNow( values )`, `when( values )` (hide it otherwise), `warning( values )` (text or nothing), `validate( value, values )` (message or nothing), `disabled` (value or function), `required`, `optional`, `placeholder`, `mono`, `width`.

Types: `switch`; `select`, `radio`, `checks` (value is an array) with `options: [ { value, label, help? } ]`; `number` with `min, max, step, unit`; `text`, `email`, `url`, `time`; `textarea` with `rows`; `list` with `validate( entry )` and `max`; `secret` (the server answers `{ set: true }`, an empty text removes it); `custom` with `render( { value, onChange, set, values, error } )`, where `set( id, value )` changes another field of the same form.

A server error for a field: `new WP_Error( 'alastor_invalid', $message, [ 'status' => 400, 'fields' => [ 'max_mb' => $text ] ] )`.

Folding: `groupNow` on the first field of a group returns one sentence that says how the group is set now. When a form has three groups or more and each has such a sentence, its groups fold, and only the first is open. A group with an error or an unsaved change opens by itself and says so.

One setting: the address of the page with `?field=max_mb` opens the group, scrolls to that setting and focuses it, then drops `field` from the address. While that setting is hidden by `when`, the first visible one of its group takes its place. The search of the app uses this; a part whose settings are not at `/<id>` needs its page in `HOME`, in `screens/settings/fields.js`.

### Single controls

Put text controls in a `Field`; it connects label, help and error. `onChange` receives the value.

```jsx
<Field label="Folder" help="Relative to the WordPress folder." error={ error }><Input mono value={ v } onChange={ setV } /></Field>
<Field group label="Mode"><Radios value={ mode } onChange={ setMode } options={ [ { value: 'monitor', label: 'Monitor', help: 'Records only.' } ] } /></Field>
```

| Component | Props |
|---|---|
| `Field` | `label`, `help`, `error`, `required`, `optional`, `hideLabel`, `aside`, `group` (for several controls) |
| `Input` | `value`, `onChange`, `type`, `mono`, `unit`, `width`, and input attributes. `password` has a show button. |
| `Textarea` | `value`, `onChange`, `rows`, `mono` |
| `Select` | `value`, `onChange`, `options` (or `[ { label, options } ]`), `placeholder`, `width`, `size`, `label` (outside a `Field`) |
| `Switch` | `checked`, `onChange`, `label`, `help`, `disabled`, `busy`, `hideLabel` |
| `Checkbox` | `checked`, `indeterminate`, `onChange`, `label`, `help`, `disabled`, `hideLabel` |
| `Choices` | Check boxes in named groups: `groups: [ { title, options } ]`, `value` (array), `onChange`. Values that no group knows are kept. |
| `Radios` | `value`, `onChange`, `options`, `disabled` |
| `ListInput` | `value` (array), `onChange`, `validate( entry )`, `placeholder`, `mono`, `max`, `addLabel` |

## 10. Dialogs and confirmed actions

### ConfirmAction

For every disruptive action. It talks to a `$r->confirmed()` route: asks for the preview, shows summary, changes, warnings and whether it can be undone, and runs only after the user agrees.

```jsx
<ConfirmAction path={ `/findings/${ id }/actions/quarantine` } label="Quarantine" title="Quarantine this file?" icon="quarantine" danger
	onDone={ () => invalidate( '/findings' ) } />
```

| Prop | Meaning |
|---|---|
| `path`, `args` | The confirmed route and its arguments. The preview and the run get the same `args`. |
| `preview()`, `run( { reason } )` | Functions in place of `path`, for an action without a confirmed route |
| `label`, `title`, `confirmLabel` | Button, dialog title, final button |
| `icon`, `variant`, `size`, `disabled` | The button |
| `about` | Name of the row the button belongs to. Screen readers hear "Remove: Anna's phone"; nothing changes on the screen. Always give it in tables and lists. |
| `wide` | For a preview that compares lines: the largest dialog (`xl`) and a matching loading shape |
| `dialogSize` | `sm`, `md` (standard), `lg` or `xl`. It wins over `wide` |
| `undoText` | Replaces "This cannot be undone." and "You can undo this later.". A text `undo` in the server's preview wins. |
| `danger` | Red final button |
| `reason` | Asks for a reason, sent as `reason`. A text changes the label. |
| `requireText` | The user must type this text first |
| `done` | Success message, or a function of the answer. The answer's `message` is used otherwise. |
| `onDone( answer )`, `onError( error )` | |
| `open`, `onClose` | Control it yourself, e.g. from a `Menu`. No button is drawn then. |
| `children` | Extra content under the preview |

`changes` may be texts or `{ label, path?, from?, to?, detail?, code? }`; `code` is shown as a code block. `Preview` (`preview`) draws the same block elsewhere.

When there is nothing to do, for example because a file already matches, the server's preview may say `nothing: true` with an optional `next: { label, link }`. The dialog then shows the `summary`, offers that link and has no button that runs the action. The run must refuse in the same case.

### Other layers

| Component | Props |
|---|---|
| `Dialog` | `open`, `onClose`, `title`, `description`, `size` (`sm` 420, `md` 560, `lg` 820, `xl` 980 px), `footer`, `locked` (cannot close while busy), `onSubmit` (makes it a form; the browser's own submit is already cancelled), `children` |
| `Drawer` | As `Dialog`, `onSubmit` too, from the side; `size` (`md` 480, `lg` 720 px) |
| `Ask` | A plain question: `open`, `title`, `children`, `confirmLabel`, `cancelLabel`, `danger`, `onConfirm`, `onClose` |
| `Popover`, `useAnchor` | `const p = useAnchor( 'dialog' )`; `<Button { ...p.trigger }>`; `{ p.open && <Popover anchor={ p.anchor } onClose={ p.close } label="…">…</Popover> }` |

Focus, Escape, scrolling and the inert page behind are handled. `data-autofocus` on an element gives it the first focus.

## 11. Jobs and progress

```jsx
const run = useJob( { type: 'scan' }, { startPath: '/scanner/start', onFinish: () => invalidate( '/findings' ) } );
<Button variant="primary" icon="scan" busy={ run.busy === 'start' } disabled={ run.open } onClick={ () => run.start( { depth: 'full' } ) }>Start scan</Button>
<JobProgress run={ run } unit="files">{ ( job ) => <p>{ job.summary.files } files read</p> }</JobProgress>
```

`useJob( target, options )`: `target` is a job id or `{ type }`, which follows the newest job of that type. Returns `{ job, loading, error, active, open, busy, start( body ), pause(), resume(), cancel(), reload() }`. `open` includes paused jobs. Without `startPath`, `start( scope )` posts to `/jobs`. A start route returns the job, `{ job }`, `{ job_id }` or `{ id }`. Failures of these calls are shown as toasts.

While a job runs, one follower on the page calls its tick route and shares the answer, and the top bar follows it on every screen.

`JobProgress`: `run`, `unit`, `hideFinished`, `bare` (without the line, for a screen that draws it itself), `children` (shown when the job has ended, given the job). It draws the phase, counts, time, the horizon, warnings, failure, and Pause, Resume and Stop.

## 12. Evidence, timeline and charts

| Component | Props |
|---|---|
| `Code` | Inline: `<Code>text</Code>`. Block: `block`, `label`, `start` (first line number), `mark` (line or lines), `copy`, `wrap`, `maxHeight` |
| `Diff` | `text` (unified diff), `path`, `from`, `to`, `truncated` (the server cut it), `maxHeight`, `maxRows` |
| `Timeline` | `items: [ { id, time, title, detail?, tone?, shape?, actor?, to?, body? } ]`, newest first, `empty` |
| `BarChart` | Counts per period. Several series are stacked. |
| `LineChart` | A measure over time |

```jsx
<BarChart title="Blocked requests per day" data={ days.map( ( d ) => ( { label: fmt.shortDay( d.time ), tip: fmt.day( d.time ), value: d.blocked } ) ) } />
<LineChart title="Findings per day" series={ [ { label: 'Found' }, { label: 'Resolved' } ] } data={ days.map( ( d ) => ( { label: d.day, values: [ d.found, d.resolved ] } ) ) } />
```

Chart props: `title` (what is counted, and per what), `data`, `series` (at most three; the first is neutral grey, `color` changes one), `height` (180), `format`, `empty`, `summary` (text for screen readers; made from the data otherwise), `loading` (keeps the place of the chart until the numbers arrive, so that nothing below it jumps). With `empty`, a period of only zeros shows it. Every chart can be read with the arrow keys and shown as a table.

## 13. Styles and tokens

A screen's own rules go in `admin/src/screens/<id>/style.scss`, with classes that start with `al-<id>-`. Use tokens only, never a colour value.

| Group | Tokens |
|---|---|
| Surfaces | `--al-bg`, `--al-surface`, `--al-raised`, `--al-sunken`, `--al-hover`, `--al-active` |
| Lines | `--al-line`, `--al-line-strong`, `--al-control` (3:1, edges of controls) |
| Text | `--al-text`, `--al-dim`, `--al-metal` |
| Severity | `--al-critical`, `--al-high`, `--al-medium`, `--al-low`, `--al-info`, `--al-ok`, each with `-bg` |
| Charts | `--al-series-0` (neutral, first series), `--al-series-1` to `-3` |
| Space | `--al-1` 4, `-2` 8, `-3` 12, `-4` 16, `-5` 24, `-6` 32, `-7` 48, `-8` 72 px |
| Type | `--al-sans`, `--al-mono`, `--al-fs-12`, `-13`, `-14`, `-16`, `-20`, `-28`, `-36` |
| Shape and motion | `--al-r` 6, `--al-r-panel` 10, `--al-out` 100 ms (leaves), `--al-fast` 120 ms, `--al-slow` 200 ms, `--al-sheet` 240 ms (panels of full height), `--al-ease` (enters or leaves), `--al-ease-move` (stays and changes place), `--al-rise` 6 px and `--al-side` 24 px (distances) |

### Movement

Movement explains a change and never holds it back: the page is in its new state before a movement starts. Dialogs, drawers, menus, messages and tables already move by themselves. For your own screen the kit gives:

| Export | Use |
|---|---|
| `Live` | A number that can change while the page is open: `<Live value={ n } />`. One short fade, no counting up |
| `play( node, frames, options )` | `element.animate()` with the kit's easing. Keeps only the fades when the visitor asked for less motion |
| `calm()` | `true` when the visitor asked for less motion. Ask at the moment of use |
| `carried()` | The title of the row that led to this page, for the moment before the page has its own data |
| `usePace( ratio )`, `useEnding( job, open )` | For a screen that draws the light of a running job itself |

In styles, use `--al-rise` and `--al-side` for distances. They become 0 with reduced motion, so a movement turns into a fade by itself.

`--al-amber` belongs to the horizon: scan progress, the active menu entry, the empty state and the one lit line in a drawing. Do not use it elsewhere.

The drawings are made by `node tools/art.cjs` in the root of the project. It writes `assets/art/*.svg` and `admin/src/kit/art.js`; change the tool, not these files. Below an element with the class `is-arriving` a drawing moves once.

WordPress styles bare elements. The base undoes that at the weight of one class, so a single class of yours wins. For form controls and buttons write `.al .al-scanner-x`.

Breakpoints: 1100 px (the menu becomes a drawer), 782 px, 600 px. Prefer `useWidth` or `repeat( auto-fit, … )`, because the WordPress menu also takes space.

## 14. Rules

- Every text through `__()` with the domain `alastor`.
- Labels are short and say what happens: "Start scan", not "Submit". An error says what to do next.
- Severity and status never by colour alone: use `Severity`, `Status`, `Tag`.
- One primary button per view.
- A button that repeats in every row needs the name of its row: `about` on `ConfirmAction`, `label={ named( … ) }` on `Button`.
- Test at 375 px and 1440 px, light and dark, with the keyboard only.
- No numbers that the server did not send.

## 15. What the shell expects from PHP

- `<div id="alastor-root" class="al"></div>` on the admin page.
- `window.alastorBoot` before the script. Used: `site.name`, `site.url`, `site.locale`, `site.timezone`, `user.id`, `version`, and optionally `theme`. Everything in it is available as `boot` from the kit.
- The theme (`light`, `dark`, `system`) is stored per user in WordPress's own interface preferences (`persisted_preferences`, key `alastor.theme`), and copied to the browser so the right theme is used as soon as the script runs. To have it before the script runs as well, PHP can print `data-al-theme` on `#alastor-root` and `theme` in `alastorBoot`.
- Routes: `/jobs`, `/jobs/{id}`, `/jobs/{id}/tick|pause|resume|cancel`, `/settings/{module}`, `/findings`.
- The menu shows Overview without a heading, then: If the site was hacked, What is on the site, Who gets in, Seen from outside, Backups and records, Configuration. Groups are folded at first, except the one of the open page. The browser of the user remembers the choice.
