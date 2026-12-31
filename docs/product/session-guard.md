# Session guard and networks

After you sign in, your browser holds a login cookie. Whoever copies that cookie is signed in as you, without your password and without your second step. Malware on a computer and bad browser extensions steal such cookies. The session guard makes a stolen cookie much less useful.

Open **ALASTOR > Session guard**. It has two parts, each with its own switch. Both only watch at first: they record what they would have done and ask nobody.

## Sudden changes

ALASTOR remembers for each session the browser, the operating system and the places it was used from. When a request looks different, every difference gives points, and the record names each reason.

| Difference | Points |
|---|---|
| The cookie that marks the browser is missing or a different one | 50 |
| Another browser | 40 |
| Another operating system | 30 |
| Another country | 25 |
| Used in two countries in turn, several times within ten minutes | 25 |
| Another network | 15 |
| Another range of addresses, when the network is not known | 10 |

Smaller signs add 10 to 25 points. A marked browser in its usual network takes 20 off.

With **Balanced**, 60 points lead to a question. A VPN, a journey, a mobile network, a change between IPv4 and IPv6 or a browser update stays below that on its own. A copied login cookie without the marking cookie reaches it as soon as it is used from another network or range of addresses.

When the guard is on and the limit is reached, only this one session is paused. The person confirms with the password or the second step and goes on. Other sessions stay signed in. After five wrong answers the session ends. A thief and the owner of the cookie share one session, so both are asked. After the right answer the old cookie no longer works.

## Important actions

An intruder wants to stay. ALASTOR can ask for a confirmation before somebody

- gives administrator rights,
- changes or deletes an account,
- installs or activates a plugin, or installs or changes the theme,
- changes code in the file editor,
- creates an application password,
- downloads a backup, because it holds everything on the site,
- changes the address, email or registration settings of the site,
- uses the page of all options (`options.php`), which can write every setting,
- weakens ALASTOR: deactivating it, importing or resetting settings (also from another security plugin), changing the firewall, the sign-in, the detection rules, the approval of new accounts, the rules for countries and networks, the tripwires, the alerts, the copies of the activity log or this guard, undoing a hardening step, going back to the version before an update, changing the backup settings (they hold the place that copies are sent to), removing somebody's second step or passkey, or connecting the site to another one.

A sign-in or confirmation counts for 15 minutes; you can choose 5 to 120. It counts for the browser in which it was given. After the question WordPress carries on with what you were doing. Files that you wanted to upload must be chosen again.

Programs that use an application password have no session and are not asked.

## How to start

1. Leave both parts on watch for a week or two.
2. Look at **Record**. "Would have been paused" should not name your own team on ordinary days.
3. Select **Start asking**. ALASTOR shows first what would have happened in the last days.

**Only watch** turns it back at any time and ends every pause.

The guard knows more when country data (**Countries**) and network data (**Networks**) are on. Both are free, off at first, and looked up on your own server. Without them it compares only the range of the address and is weaker.

## Networks

Every internet address belongs to a network with a number, such as AS24940 for a hosting company. Open **ALASTOR > Networks** and switch the data on. Your site then downloads a public list from iptoasn.com about every two weeks. That service sees the address of your server and nothing about your visitors.

You see which networks your sign-ins come from, and you can search by name, number or address. A network that you add is only watched. Then you can choose:

- **Ask for a code.** People from this network confirm the sign-in with a code.
- **Refuse sign-in.** Nobody signs in from there. Pages stay open.
- **Refuse all pages.** The whole site is closed to this network. Visits by search engines are let through.

Hosting companies are rarely used by people. Internet and mobile providers are, with millions of customers. Do not block those.

When the list is more than 180 days old, ALASTOR no longer enforces a rule with it.

## If you are locked out

- Confirm with your password or second step on the page that asks for it.
- Use the link by email, `wp alastor unlock` or `ALASTOR_DISABLE` as described in [recovery.md](recovery.md). They work here too.
- With WP-CLI: `wp alastor session-guard release` ends all pauses, `wp alastor session-guard watch` stops the questions.

## What is stored

- For each watched session: browser, operating system, last address, country and network, and a keyed hash of the marking cookie. Until the session ends.
- The record: user name, address, browser, country, network, reasons and time. For 30 days, or as you choose.
- In the browser: a cookie `alastor_browser_…` with a random value, for one year.

Pages that somebody visits are not stored, and nothing about a session leaves your site. At first the guard covers people who can edit content or manage the site. If you include customers, mention it in your privacy policy.

## What it cannot do

- A thief in your own network who copies all cookies and imitates your browser stays below the usual limit. The question before important actions still stands in the way.
- It cannot clean a computer. If a cookie was stolen by malware, clean the computer first, then change the password and end all sessions.
- It does not see code that already runs on your server. Use the malware scanner for that.
- Pages from a page cache do not reach ALASTOR, so rules for all pages do not apply to them.
- The list of networks has gaps and errors, and a VPN hides the real network.
- It does not replace two-step login or passkeys.
