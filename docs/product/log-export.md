# Log copies

Someone who breaks into a site often deletes the traces. **ALASTOR, Log copies** sends each entry of the activity log to a place outside the site, soon after it is written. The copy makes the log tamper-evident: a comparison shows entries that were changed, deleted or added later.

Nothing leaves the site before you turn a copy on. Before that, ALASTOR shows the exact text it would send.

## Choose a place

These three are free and belong to you:

| Place | Good for | Needs |
|---|---|---|
| Your hub site | Complete copy, automatic comparison | A hub under "Many sites" |
| Second WordPress site of yours | Complete copy, automatic comparison | ALASTOR and https on that site |
| Daily seal by email | Proof that a day was not changed later | A mailbox, best not on the same server |

Use a second site on another hosting account. Someone who breaks into a shared account reaches both sites.

If you have one of these already, you can use it too: a webhook, a syslog server or SIEM, Slack, Discord, Microsoft Teams, or object storage with the S3 interface. Messages in a chat can be deleted by the people who manage it, and ALASTOR cannot read them back. With a retention lock in the bucket, nobody can delete a stored file before the time you set. Your storage provider may charge for it.

## Set up a second site

1. On the other site, open **Log copies, Other sites** and choose **Connect a site**. Copy the code. It is shown once.
2. On this site, open **Log copies**, choose **Second WordPress site of yours** and paste the code.
3. Look at the text under **Exactly this is sent**.
4. Choose **Send a test**, then **Turn on the copy**.

This site can add entries at the other one and read its own entries back. It cannot change or delete them there. If it sends another text under a used number, the other site keeps both and tells you.

## What is sent

Each entry holds its time, action, object, result and details, a checksum, and its place in the chain if the seal of the log is on. The names of the fields follow the Elastic Common Schema 8.17 where it has a fitting one. Everything else is under `alastor`.

- Passwords, tokens and keys are replaced by `[redacted]`, always.
- **Leave names out** (the default): no user names or email addresses, and shortened IP addresses. The number of the user account stays. A name can remain if someone wrote it into other text, for example the title of a page. The checksum covers the complete entry, so a comparison notices every change anyway.
- **Include names and IP addresses**: shows after a break-in who did what. These are personal data. Choose a place that only you can read, and mention the copy in your privacy policy if the law where you live asks for it. If you erase a person on this site with the privacy tools of WordPress, erase the copies yourself.

You can send all entries, or only some areas and levels. Changes of the copy itself are always sent.

## When it is sent

Visitors do not wait for it. On servers with PHP-FPM or LiteSpeed, entries leave right after the page was delivered. On others, the scheduled tasks of WordPress send them, usually within a few minutes. If nobody visits the site, a scheduled task can be late; a real cron job on the server avoids that.

If a place does not answer, entries wait in their order. ALASTOR tries again after 1, 2, 5, 15 and 30 minutes, then 1, 3 and 6 hours. After the third failure in a row you get a message. At most 20,000 entries wait in the queue for one place. The rest stays in the log and follows.

An entry that a place refuses as wrong or too large is set aside after three attempts, so that the others can go. The same happens when a filter at the place blocks the text of one entry: after the third failure ALASTOR sends a test entry, and if that arrives, it sets aside only what is blocked. You see it under **Delivery** and can send it again.

Only an answer from 200 to 299 counts as received. ALASTOR does not follow redirects.

An entry can arrive twice if the connection breaks at the wrong moment. `event.id` is the same then.

## When someone turns it off

An intruder with an administrator account can turn the copy off. ALASTOR first sends the entries that still wait, then the entry about the change with the number of the account, then a note that the copy ends, and only then stops. This also happens when the place is changed or removed, when this site disconnects from its hub, and when the plugin is deactivated (there without the extra note). If the place cannot be reached, the copy still ends, and ALASTOR says that the place could not be told.

A second site or hub that receives this writes a critical entry into its own log, so its owner gets a message.

The stored value of an Authorization header is not sent to another server: if you change the address to one, enter it again.

## Compare

- **Second site or hub:** ALASTOR compares every week, or when you choose **Compare now**. A difference becomes a finding, and the first different entry is shown side by side.
- **Email or file:** paste the line that starts with `ALASTOR-SEAL/1`, or choose the attached file or an export from your log server (JSON, syslog or CEF, up to 10 MB). Without the attached file, ALASTOR can only tell that something changed on that day, not which entry.
- **Without any setup:** choose **Download the seal** and keep the file. Do this before someone works on your site.

Entries that ALASTOR removed because of their age are not reported. Entries that someone deleted with ALASTOR before that time are reported with the date and user. If that was you, dismiss the finding.

After a database was restored from a backup, the comparison shows differences too.

## What it cannot do

- It cannot show an entry that was never written, or one that was changed before it was sent. An intruder with full access can switch ALASTOR off. A connected site or hub then warns you when nothing arrives for 48 hours. With email, a missing daily message is the sign.
- The daily seal covers a day only after the message was sent.
- Syslog has no receipt. ALASTOR knows only that the connection took the text.
- A copy does not stop an attack. It helps you to see afterwards what happened.

## For developers

### Webhook

`POST` with these headers:

| Header | Content |
|---|---|
| `X-Alastor-Id` | Unique for each attempt |
| `X-Alastor-Timestamp` | Unix time |
| `X-Alastor-Signature` | `v1=` and the hex HMAC-SHA-256 of `id.timestamp.body` with your signing secret |

Check the signature over the raw body, refuse messages older than five minutes, and answer with a status from 200 to 299. 400, 413 and 422 mean "this content is wrong"; 403, 406, 500 and 501 mean the same if a test entry is accepted; every other status means "try again later". `Retry-After` in seconds is respected.

```php
$body = file_get_contents( 'php://input' );
$good = 'v1=' . hash_hmac( 'sha256', $_SERVER['HTTP_X_ALASTOR_ID'] . '.' . $_SERVER['HTTP_X_ALASTOR_TIMESTAMP'] . '.' . $body, $secret );
if ( ! hash_equals( $good, $_SERVER['HTTP_X_ALASTOR_SIGNATURE'] ?? '' ) || abs( time() - (int) $_SERVER['HTTP_X_ALASTOR_TIMESTAMP'] ) > 300 ) {
	http_response_code( 401 );
	exit;
}
```

JSON body (the other formats are one entry in each line, as JSON or CEF):

```json
{
  "version": 1,
  "kind": "alastor.log",
  "site": "https://example.org/",
  "sent_at": "2026-12-28T18:04:06+00:00",
  "count": 1,
  "events": [ {
    "@timestamp": "2026-12-28T18:04:05Z",
    "ecs": { "version": "8.17.0" },
    "message": "Plugin updated: Contact form",
    "event": {
      "id": "example.org:231", "sequence": 231, "kind": "event", "module": "alastor", "dataset": "alastor.activity", "provider": "alastor",
      "action": "plugin.updated", "category": [ "package" ], "type": [ "change" ], "outcome": "success", "severity": 4
    },
    "log": { "level": "notice" },
    "host": { "name": "example.org" },
    "observer": { "vendor": "ALASTOR", "product": "ALASTOR", "version": "1.0.0" },
    "user": { "id": "1" },
    "source": { "ip": "203.0.113.0" },
    "alastor": {
      "site": "https://example.org/", "object": "Contact form", "outcome": "success", "source": "web", "people": "masked",
      "details": { "from": "1.0", "to": "1.1" },
      "entry": { "id": 231, "fingerprint": "64 hex characters", "key_id": "12 hex characters" },
      "seal": { "state": "sealed", "number": 228, "hash": "64 hex characters" }
    }
  } ]
}
```

Entries that ALASTOR makes only for the copy have no `alastor.entry`: `log.test`, `log.summary` (the daily seal), `log.entry_missing` (an entry was gone before it could be sent) and `log.copy_stopped`.

### Syslog

RFC 5424 messages over TLS 1.2 or newer, each with its length in front (RFC 5425). Port 6514 by default, facility 13 (log audit). The certificate is always checked. For a server with your own certificate authority, paste the public certificate. A server in a private network has to be listed in `wp-config.php`:

```php
define( 'ALASTOR_LOG_PRIVATE_HOSTS', 'siem.lan' );
```

### Hooks and commands

- `wp alastor log-send` sends everything that waits, for a real cron job.
- Filter `alastor_log_export_max_waiting`: size of the queue for one place (20,000).
- Filter `alastor_log_sink`: another way to a hub. Return `[ 'id' => string, 'label' => string, 'send' => fn( array $docs ): true|WP_Error, 'fetch' => fn( int $after ): array|WP_Error ]`. `fetch` is optional and returns `[ 'docs' => array, 'next' => int, 'days' => int ]`; `next` is passed as `$after` the next time, `days` is how long entries are kept.

## Stored data

| Data | Where | How long |
|---|---|---|
| Places, with encrypted addresses and keys | Database of this site | Until you remove them |
| Which entry was sent when, without its text | Database of this site | Sent 7 days, refused 30 days |
| Logs of your other sites | Database of the site that keeps them | 365 days, can be changed. At most 200,000 entries and about 400 MB for one site |
| Copies | At the place you chose | Set by that place |
