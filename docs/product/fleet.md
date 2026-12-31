# Many sites

Do you look after more than one site? Then one WordPress site of your own can show the state of all of them. That site is the **hub**. The others are **members**. Each needs ALASTOR, and nothing else: no account, no outside service, no cost.

Open **ALASTOR > Many sites**.

## Make a hub

Choose a site that you control well: few users, few plugins, two-step login, https. Select **Make this site the hub**. A hub can also be a member of another hub.

## Connect a site

1. On the hub, select **Connect a site**, choose what you ask for, and select **Make a code**. The code works once and for 30 minutes.
2. Send it to the owner of the site in a way that others cannot read.
3. On the site, open **Many sites** and enter the code. The page shows the name, address and key of the hub. Compare the key with the one that the hub shows. Up to here nothing has been sent.
4. Choose what the hub may do, and connect.

| Right | What it means |
|---|---|
| Read the state of this site | Always part of a connection. Open findings with title and place, versions, plugins and themes, known holes, times of checks and backup, protection settings. No user names, visitors or content |
| Start checks | Malware scan, file check, return paths, vulnerability check. They only read |
| Raise protection settings | Settings from a fixed list, only to a stricter value. Also rule packs signed with a key that the site trusts |
| Keep a file record | Once a day the names, sizes and checksums of code files. Never their content |
| Look whether this site answers | The hub opens the home page up to every 15 minutes, as a visitor does. It notes only the answer and the end of the certificate |

**See exactly what is sent** on the member shows a complete report before you connect and at any time after.

The owner of the site can change the rights or disconnect at any time. The site keeps the list itself and checks each task against it, so a change counts at once, also when the hub cannot be reached. The hub can remove a site at any time too.

## Who calls whom

The site always calls the hub, every 15 minutes. In the answer it gets the tasks that wait for it. The hub calls a site for one thing only, and only if both sides agree: it opens the home page to see whether the site answers.

So a site behind a firewall, a password or a home connection works too, as long as it can open web addresses. The hub must be reachable from the site over https on the usual port 443. It also means that a task is not carried out at once, but at the next contact.

Every message is signed with a key pair made for this one connection. The signature covers the method, path, content, time and a number that is used once. A copied, changed or late message is refused. ALASTOR requires https, except between sites on the same computer (localhost). The clocks of both servers may differ by at most 5 minutes.

## If somebody takes over the hub

They can read what the sites have reported, start checks, and make settings stricter on the sites that allow it. Stricter settings can be a nuisance, for example when XML-RPC is switched off and an app needs it.

They can also see whether the sites answer. They cannot sign in to a site, read or change its files, run code, switch protection off, add a key for rule packs, replace the rule pack in use with a different one or give themselves more rights. The hub has no such command, and a site refuses everything that is not on its short list.

Then disconnect on each site. That works without the hub.

## The list of sites

Sites that need attention come first. There is no score. Each state comes from reasons that you can read:

- **Problem:** the site does not answer (if the hub looks), critical findings, critical or high holes in the installed versions, or files that differ from the official ones.
- **Not known:** the site has not reported for 3 days, never reported, or has disconnected.
- **To look at:** for example high findings, an old scan, no verified backup, a firewall that is off, or settings below the template.
- **No reason to act:** none of these reasons applies. That is not proof that the site is clean.

You can search by name, address and label, filter, and start an action for several sites at once.

## Does the site answer?

This is off at the start. Two people have to agree: the owner of the hub switches it on under **This site**, and the owner of each site allows it there.

- Every 15 minutes the hub opens the home page of up to 20 sites and waits at most 8 seconds for each. With more sites each one waits longer for its turn, for example 30 minutes with 40 sites.
- One failure can be chance. After two in a row the hub tells you, through the channels under **Notifications**, and again when the site is back. If three or more sites fail in the same round, you get one message for all.
- A failure is: no connection, no answer in time, a certificate that is not valid, or an error page such as 404 or 500.
- If the server refuses the hub, for example with 403 or 429, the hub says that it cannot tell. Visitors may still get the page.
- The hub also tells you once when a certificate ends within 14 days. For certificates that are made for a few days only, it waits until a quarter of the time is left.

What it cannot do:

- The hub needs its own scheduled tasks. On a quiet hub, let the server call `wp-cron.php` every 5 minutes. If the hub is down, nobody is told.
- A page from a cache can answer although WordPress itself is broken.
- It opens only https addresses on the standard port. It does not follow a page to another address.
- It is not a minute-by-minute watch, and it does not measure speed.

The hub keeps the time, the kind of answer and the status number of each look for 30 days. They are deleted when the owner of the site takes the right back or disconnects, at the next contact of the site.

## Templates

A template is a list of minimum settings. Choose each one, or take the settings of the hub. When you send it, you first see for each site what changes. A site that is already stricter stays as it is. The result of each site appears under **Tasks**.

If a site later falls below its template, the hub says so in the list and in the activity log. It changes nothing by itself. Send the template again if you want that.

A template cannot hold addresses, keys, users, folders or exceptions.

## Rule packs

You can send a signed rule pack to several sites. The hub checks the signature, and each site checks it again with the keys that its own owner trusts under **Rule updates**. A site without that key refuses the pack. A site that already uses a pack with another name refuses it too: only its owner can change to a different pack.

## File record outside the site

Malware on a site can change what the site says about itself. It cannot change what the hub wrote down earlier. If the owner allows it, the site sends the checksums of its code files once a day. The hub compares them with the last record, and gets the official checksums of WordPress and of plugins from WordPress.org itself.

You see which files are new, changed or gone, and since when. Files that differ from the official ones are a problem, and the hub notifies you. For themes, paid plugins and your own code there are no official checksums, so the hub shows changes there until you mark them as seen.

What it cannot do:

- Malware that controls the site can send false checksums or stop sending. If it stops, the hub shows that. If it lies about the present, only the older entries can be relied on.
- If the site was already infected at the first record, only files with official checksums stand out.
- At most 200,000 files and 500,000 changes for each site. Files above 50 MB are left out.
- If the site stops sending the record, because the right was taken away there, the hub shows that as a point to look at.

## Report for a client

Open a site and select **Report for the client**. Choose the period, then print it or save it as a PDF file in the print window. Under **Look of reports** you set your name, logo, colour and a text for the end. The report shows the reasons for the state, open findings, known holes, checks, backup and the tasks that you sent.

## What is kept, and for how long

- **On the hub:** the last report, file record and tasks of each site, until you remove the site. File changes and daily numbers are deleted after 400 days, tasks after 180 days, looks after 30 days.
- **On the member:** address and keys of the hub and the last 100 tasks, until you disconnect.
- When you stop being a hub, what disconnected sites and unused codes left there is deleted. Templates stay.
- The hub counts wrong requests for 10 minutes, under a code made from the IP address of the sender.
- Secret keys are stored encrypted.
- When a member disconnects, its data stay on the hub until somebody removes the site there.

Nothing goes to the author of ALASTOR.

## If something does not work

- **The code is refused.** It was used already, is older than 30 minutes, or was not copied completely. Make a new one.
- **A site does not report.** WordPress runs scheduled tasks only when somebody visits. On a quiet site, let the server call `wp-cron.php`. **Send a report now** on the site shows the exact error.
- **The time is wrong.** Correct the clock of the server that is off.
- **A task stays in the list.** It waits up to 7 days for the site, then it expires.
- **You moved or copied a site.** Connect it again with a new code. Disconnect the copy.

A hub looks after at most 500 sites. It takes at most 120 reports and 20 new file records per hour from one site, so a site that was broken into cannot keep it busy.
