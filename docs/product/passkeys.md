# Passkeys

A passkey lets you sign in without typing a password. You confirm with your fingerprint, your face, the PIN of your device, or a security key. The site stores only a public key. Your fingerprint or face never leaves your device.

Your password and two-step login keep working. If you lose the device, sign in the usual way.

## What you need

- A site address that starts with `https://` and has a host name. For tests on your own computer, `http://localhost` works too.
- A current browser, and a device with a screen lock or a security key that has a PIN.

## Add a passkey

1. Open **Users, Profile** and go to **Passkeys**.
2. Enter a name, for example "Work laptop", and your current password.
3. Choose **Add a passkey** and follow the browser.

You can have up to 10. Add a second one on another device, so you have a spare. Everybody adds their own passkeys; an administrator cannot add one for somebody else.

## Sign in

Choose **Sign in with a passkey** on the login page. The button appears once the site has at least one passkey. You do not type a user name, and no code is asked for, because the device has already checked that it is you.

Lockouts, blocked addresses, country rules and locked accounts apply to passkeys as well. When too many wrong passwords have paused an account, its owner can still sign in on a device or from an address used before. Where a country rule blocks signing in, a passkey is refused too. Where it asks for a code by email, a passkey needs no code. Every sign-in and every refusal is recorded under **Activity**.

## Remove a passkey

- Your own: on your profile page, choose **Remove** next to it.
- Of any user: **ALASTOR, Passkeys, Remove**.

Removing a passkey does not end open sessions. If a device was lost or stolen, also end the sessions of that user under **Login security**. The device may still offer the old passkey; delete it in the settings of the device or browser.

Changing your password does not remove passkeys. After a break-in, check the list and remove every passkey you do not know.

## If something does not work

| What you see | What to do |
|---|---|
| "This passkey was not accepted" | Sign in with your password. Check on your profile whether the passkey is still there. |
| "This sign-in took too long" | Start again. A request is valid for five minutes and works once. |
| No button on the login page | No passkey exists yet, passkeys are switched off, the browser does not support them, the site does not use HTTPS, or PHP on the server has no OpenSSL extension. **ALASTOR, Passkeys** names the cause. |
| A finding about an old counter value | A security key sent a lower number than last time. That can mean a copy. Ask the user; if in doubt, remove the passkey and add a new one. |
| The site moved to another host name | Passkeys belong to one host name and stop working after a move. Sign in with your password and add new ones. |

`define( 'ALASTOR_DISABLE', true );` in `wp-config.php` switches passkeys off together with the rest of ALASTOR. The password works then.

## What ALASTOR does not know

ALASTOR does not check which company made a device or which model it is. Passkeys that are synced between devices usually do not count sign-ins, so a copy of such a passkey cannot be noticed by the counter.
