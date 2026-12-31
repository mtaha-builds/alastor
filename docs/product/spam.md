# Spam check

The spam check looks at comments, registrations and some forms on your own server. It sends nothing to another service, shows no puzzle and sets no cookie.

## How it decides

Every reason adds points. ALASTOR shows each reason next to the message.

| Reason | Points |
|---|---|
| A field that people cannot see was filled in | 80 |
| The form was sent faster than the shortest time (3 seconds, can be changed) | 60 |
| The time stamp is missing, changed or from another page | 30, at registration 60 |
| The form is older than 60 days (can be changed) | 20 |
| Links to other sites: 1, 2, 3 to 4, 5 or more | 10, 25, 40, 60 |
| Forum code for links, a link to an IP address, a web address as the name | 40, 25, 40 |
| An email address for short-lived use | 40, at registration 60 |
| The same text was sent before: once, more often | 30, 60 |
| The same text was marked as spam before | 80 |
| The ALASTOR firewall has banned or blocked the IP address | 60 |
| It matches "Disallowed Comment Keys" in the discussion settings of WordPress | 100 |

- **50 points or more:** a comment waits for your decision. A registration is refused with a message that says what to do.
- **100 points or more:** a comment goes to the spam folder of WordPress.

ALASTOR deletes no comment. If your own list of disallowed words matches, WordPress itself moves the comment to its trash; ALASTOR only writes down the reason.


## Who is not checked

- People who are signed in.
- People with a published comment that is at least one day old, with the same name and email address.
- Email addresses on the allowed list.

Anyone can type any name and email address into a comment form. Someone who knows both can pass this way.

## First watch, then switch on

After installation the check only watches. Open **Spam check** and look through the log. "Would be held" shows what would have happened. When the log looks right, choose **Switch on**. You can go back at any time.

## When it was wrong

Choose **Not spam** in the log. The comment is published, the author passes from then on, and the text no longer counts as repeated. Approving a held comment in the comment list of WordPress does the same. **Spam** takes this back.

A refused registration is not stored, so there is nothing to approve. The person can send the form again. If the reason was the email domain, you can allow that domain.

## Page caches

The time stamp says when the page was made, not who opened it, so a cached page keeps working. On cached pages the shortest time seldom applies, and an old page alone never holds a comment.

## What is covered

- Comments of WordPress: the form, the REST API and pingbacks. The REST API has no form, so the hidden field and the time are not checked there.
- Shop reviews that use the comment form of WordPress, as WooCommerce does.
- The registration page of WordPress. Not covered: the sign-up page of a WordPress network, and registration pages of other plugins.
- Contact Form 7, WPForms, and the registration on the account page of WooCommerce. At first ALASTOR only watches them. Under **Settings** you can choose **Refuse** for each one. It works only while the whole check is on.
- A contact form is never refused because of its text alone. It is refused when a field that people cannot see was filled in, or when it was sent faster than the shortest time. A missing or changed time stamp counts only together with many other points. The visitor is told what to do. Everything else is sent on and listed as "Noted and passed on".
- Not checked: WPForms forms with a payment, and accounts made in the checkout of WooCommerce. A lost order is worse than spam.
- Other forms are not checked by themselves. Under **Settings**, you can name the action of a form that visitors send to `admin-ajax.php` or `admin-post.php`. ALASTOR then lists messages that look like spam in the log. It never stops one.
- To hold or refuse messages of a form, a developer can connect it:

```php
do_action( 'alastor_spam_fields', 'contact' );            // inside the form
$answer = apply_filters( 'alastor_spam_check', null, [    // when it was sent
	'form' => 'contact', 'text' => $text, 'name' => $name, 'email' => $email,
] );
// null: the check is off. Otherwise $answer['verdict'] is pass, hold or spam.
// While watching it is always pass; $answer['found'] has the real result.
```

## Limits

No check finds all spam. A person who writes spam by hand, or a program that opens the page, waits and leaves the hidden field empty, can pass. The text of a refused message is not stored by ALASTOR. It stays in the form until the visitor leaves the page. The list of short-lived email services is small and part of ALASTOR.

## Data

ALASTOR stores the number, the points and the reasons of a comment that looks like spam, a keyed hash of the text of comments and form messages, and for allowed people a keyed hash and a shortened form of the email address. Entries are removed after 60 days (can be changed); the allowed list stays until you remove entries. The tools of WordPress for exporting and erasing personal data include the results of the check and the allowed list. The hashes of texts are not linked to a person, so they are not part of an export; they expire with the entries.
