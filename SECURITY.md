# Report a security hole

Thank you for looking. A hole in a security plugin puts every site that uses it at risk, so please tell the project before you tell the public.

<!-- To switch on before publishing: repository Settings > Advanced Security > Private vulnerability reporting > Enable. -->

## How

1. Open [a private report](../../security/advisories/new) in this repository. You need a free GitHub account. Only the people who look after the repository can read it.
2. Send what you know, even if it is not complete.

If that page does not open, private reports are not switched on. Open a normal [issue](../../issues) that says only "I have a security report". Leave out every detail, and wait for a private way to send it.

There is no other official contact at the moment. Do not trust anyone who asks you for such details by email or chat in the name of ALASTOR.

## What helps

- the version of ALASTOR, WordPress and PHP
- what an attacker needs first: nothing, a customer account, an editor account
- what the attacker can then do
- the steps to see it, on a test site
- a suggestion for the fix, if you have one

Please leave out passwords, keys, customer data and live malware. If a sample is needed, describe it first.

## What happens next

1. The report is read and checked. ALASTOR is a free project, so no reply time is promised.
2. If it is a hole, a corrected version is made in private and then released.
3. After that, an advisory says which versions are affected, what could happen and what to do. It names you if you want that.

Please keep the details to yourself until the corrected version is out. If you hear nothing, write in the same report again before you publish anything. There is no payment for reports.

## Which versions are repaired

The newest version. Older versions do not get their own repairs, so please update.

## What counts

**Please report:** a way around the login, the second login step, the firewall or a permission; a way to read, change or run files; a way to read secrets, private data or the quarantine; a way to lock out the owner; a way for a hub, a connected site or an invited helper to do more than the owner allowed; code that runs in the browser of an administrator.

**Please use a normal issue for:** malware that ALASTOR did not find, a file or visitor that it wrongly reported or blocked, and holes in other plugins. Report those to their authors as well.

**Known and intended:** an administrator can switch ALASTOR off, and so can anyone who can edit `wp-config.php`. Somebody with full control of the server can get around any plugin.

## Test only what is yours

Try things out on your own copy of WordPress. Do not test on other people's sites without their permission.

## Was your site hacked?

This page is for holes in ALASTOR itself. For a hacked site, start with ["I was hacked"](docs/product/user-guide.md#i-was-hacked) in the user guide.
