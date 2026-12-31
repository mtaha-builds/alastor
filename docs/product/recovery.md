# Locked out? Every way back in

ALASTOR can block an address or ask for a second login step. Sometimes that hits the owner. This page lists every way back in, the easiest first.

You need one of two things: access to the email address of your administrator account, or access to the files of your site through your host.

| What happened | Go to |
|---|---|
| You see an ALASTOR block page, or "too many attempts" | [1. The link by email](#1-the-link-by-email) |
| You lost the phone with your login codes | [2. A recovery code](#2-a-recovery-code) |
| The code by email does not arrive | [2. A recovery code](#2-a-recovery-code) |
| The site does not open after you switched on the start before WordPress | [Switch off the start before WordPress](#switch-off-the-start-before-wordpress) |
| The email does not arrive | [3. WP-CLI](#3-wp-cli) or [4. Switch ALASTOR off](#4-switch-alastor-off) |
| Customers are blocked, you are not | [5. Switch off the firewall only](#5-switch-off-the-firewall-only) |
| Nothing works, or the site shows an error | [4. Switch ALASTOR off](#4-switch-alastor-off), then [6. Remove the plugin by hand](#6-remove-the-plugin-by-hand) |
| The site shows an error since an update | [An update broke the site](#an-update-broke-the-site) |
| You forgot your password | [Forgotten password](#forgotten-password) |

## 1. The link by email

Use this when you know your password but ALASTOR blocks you.

1. Open this address, with your own domain: `https://example.com/wp-login.php?alastor_recovery=1`
2. Enter the email address of your administrator account.
3. Open the link in the email. It works once and for 30 minutes.
4. Select **Unlock and go to login**, and log in as usual.

The link lifts the block for your browser and your current IP address for 30 minutes. It does not replace your password or your second login step.

If no email arrives:

- Look in the spam folder.
- Check that the address belongs to an administrator. For safety, the page shows the same message for every address.
- You can use any link that is less than 30 minutes old. The newest five work side by side, and each works once.
- Wait an hour. ALASTOR sends at most three links an hour to the same visitor and ten in total.
- Some servers cannot send email at all. Then use way 3 or 4.

If you get such an email and did not ask for it, ignore it. Nothing changes until the link is used.

## 2. A recovery code

<!-- feature: two-factor -->
Use this when you lost your phone or your authenticator app.

1. Log in with your username and password.
2. When ALASTOR asks for the code, choose to use a recovery code.
3. Enter one of the codes you saved when you switched on two-factor login. Each code works once.
4. Set up your new phone, and make new recovery codes.

No codes left? Another administrator can reset the second step for you. If you are the only administrator, use [way 4](#4-switch-alastor-off).

The same works when you get your code by email and the message does not arrive. Look in the spam folder first, and select **Send a new code** after one minute. No codes left: another administrator can reset your second step, or run `wp alastor 2fa-reset name`, or use way 4.
<!-- /feature: two-factor -->

<!-- feature: passkeys -->
Lost the device with your passkey? Log in with your password instead, then remove the old passkey.
<!-- /feature: passkeys -->

## 3. WP-CLI

Use this when you or your host can run commands on the server.

```
wp alastor unlock
```

This lifts all ALASTOR lockouts and automatic blocks. To lift only those of one address, add it: `wp alastor unlock 203.0.113.7`.

If the email with the link does not arrive, this command prints a link that works once and for 30 minutes:

```
wp alastor recovery-link
```

Treat the link like a password. Do not send it through a public chat.

## 4. Switch ALASTOR off

This works when nothing else does. You need access to the files of your site, through the file manager of your host or through SFTP.

1. Open `wp-config.php`. It is in the main folder of WordPress, or one folder above.
2. Make a copy of the file first.
3. Find the line that says "That's all, stop editing". Add this line **above** it:

   ```php
   define( 'ALASTOR_DISABLE', true );
   ```

4. Save the file and log in. ALASTOR now blocks nobody and asks for no second step.
5. Repair the cause. Remove a block, correct a rule, or set up your new phone.
6. **Remove the line again.** While it is there, ALASTOR does not protect the site.

Your settings, findings and logs stay as they are. You can still open ALASTOR and read them.

No access to the files? Send your host this sentence: "Please add `define( 'ALASTOR_DISABLE', true );` to the wp-config.php file of my site."

## 5. Switch off the firewall only

Use this when the firewall blocks customers, an app or a payment service.

If you can log in, set the firewall to monitor mode under **ALASTOR > Firewall**. If you cannot, add this line to `wp-config.php`, as in way 4:

```php
define( 'ALASTOR_FIREWALL_DISABLE', true );
```

Everything except the firewall keeps working. Then find the blocked request in the firewall log, make an exception for it, and remove the line.

### Switch off the start before WordPress

Only if you switched it on. The two lines for `wp-config.php` above also stop it. To remove it, delete `alastor-start.php` in the main folder of your site over FTP. The lines that stay in `.htaccess` do nothing without it. You can delete them too, from `BEGIN ALASTOR EARLY` to `END ALASTOR EARLY`.

Does your PHP run as FastCGI or FPM, and did you allow it with `ALASTOR_EARLY_FASTCGI`? Then delete these lines in `.user.ini` and `.htaccess` first, wait 5 minutes, and delete the file after that.

With WP-CLI: `wp alastor firewall early-off`.

## 6. Remove the plugin by hand

Use this when the site still shows an error after way 4.

1. Open `wp-content/plugins` through your host.
2. Rename the folder `alastor` to `alastor-off`.
3. Load your site and log in.

WordPress switches the plugin off because it no longer finds it. Your data stays in the database. To go back, rename the folder to `alastor` and activate the plugin again.

Does the error stay when ALASTOR is off? Then it has another cause. Ask your host for the PHP error log.

## Forgotten password

ALASTOR cannot help with a forgotten password. Use **Lost your password?** on the login page. If the email does not arrive, your host can help you to set a new one.

## A clean-up broke something

<!-- feature: cleanup -->
Before ALASTOR removes or changes a file, it saves an encrypted copy. After the change it opens your home page and login page, and puts the old file back if one of them stopped working. It does not check every page, so a problem can still show up later.

1. Log in. If the site shows an error, use the link in the email that WordPress sends to the site's admin address ("Your Site is Experiencing a Technical Issue").
2. Open **Quarantine** in ALASTOR, find the file, and choose **Restore**. ALASTOR checks that the copy is still exactly the same as the original.
3. If you cannot log in but can run commands on the server, use `wp alastor quarantine restore`.
4. If neither works, copy the missing file from a fresh download of the same version of WordPress, the plugin or the theme.

Files in the quarantine are encrypted. You cannot open or restore them without ALASTOR and the database of the site. Do not delete either while you still need a file.
<!-- /feature: cleanup -->

<!-- feature: backups -->
If more than one file is damaged, restore a backup. See [Backups](user-guide.md#backups) in the user guide.
<!-- /feature: backups -->

## An update broke the site

If you can still log in, open **Vulnerabilities > Updates** and choose **Go back to the version before**. An update with a copy goes back by itself when the login no longer opens.

If the admin area does not open, ALASTOR cannot help from the browser, because the broken plugin stops WordPress before any page is shown. Use one of these ways:

- WordPress sends the administrator an email with the title "Your Site is Experiencing a Technical Issue". Its link opens the admin area without the broken plugin. Then go back in ALASTOR.
- With WP-CLI: `wp alastor updates history --skip-plugins=<folder of the plugin>` shows the key, and `wp alastor updates undo <key> --yes --skip-plugins=<folder of the plugin>` goes back.
- With SFTP or the file manager of your host: rename the folder of the broken plugin in `wp-content/plugins`. Then log in and install the older version.

If an update was stopped in the middle, WordPress shows its maintenance page for up to ten minutes. After that open ALASTOR: it puts the version before back.

## Do this today

Five minutes now can save you hours later.

- Make sure your administrator account has an email address that you can open, on another domain than the site itself if possible.
- Send a test email from ALASTOR under **Notifications**.
- Print your recovery codes, or save them in a password manager. Do not keep them only on the phone.
- Check that you can log in to your hosting account and find `wp-config.php`.
- Have a second administrator you trust, or a sealed note with your access data in a safe place.

## Why there is no secret master key

Nobody else can open your site for you, the author of ALASTOR included. There is no central account and no hidden password. That protects you, and it means that you have to look after your own recovery codes and your hosting access.
