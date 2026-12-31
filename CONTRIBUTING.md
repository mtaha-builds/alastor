# Contribute to ALASTOR

You do not have to be a programmer. Clear bug reports, translations, tests on different hosts and simpler sentences all help.

Please read [how we treat each other](CODE_OF_CONDUCT.md) first. It is short.

## Report a problem

Open an [issue](../../issues) and say:

1. what you did, what you expected, and what happened;
2. the versions of ALASTOR, WordPress and PHP;
3. what **Diagnostics** in ALASTOR shows. You can export it. It leaves out passwords and keys, but read it before you post it.

Issues are public. Leave out passwords, keys, customer data and the address of a hacked site.

**A security hole in ALASTOR** does not belong in an issue. See [SECURITY.md](SECURITY.md).

**A wrong finding:** name the rule, the plugin or theme, and its version. Do not attach a paid plugin.

## Change something

1. For anything larger than a small correction, open an issue first. That saves you work if the idea does not fit.
2. Follow the [developer setup](docs/development/setup.md). The rules for modules are in the [build contract](docs/architecture/CONTRACT.md).
3. Keep each pull request to one subject.
4. Add a test for what you changed, and run the tests in [testing.md](docs/development/testing.md).
5. If a feature changes, change its text too: the user guide, the [feature matrix](docs/product/feature-matrix.md) and the changelog.
6. If ALASTOR stores something new or contacts somebody new, add it to [PRIVACY.md](PRIVACY.md) and `plugin/alastor/readme.txt`, and let the module declare it with `privacy()` and `Http::allow()`.

A change will not be accepted if it adds a paid feature, a licence key, tracking or advertising, sends data to the author, or can lock out the owner without a way back.

## Rights: please read this part

By sending a contribution you say that:

- you made it yourself, or you have the right to pass it on under the licence of ALASTOR;
- it may be used, changed and shared under **GPL-2.0-or-later**, like the rest of ALASTOR;
- it is not taken from a product, rule set, list, font or picture whose licence does not allow that.

You keep the copyright in your work. You sign nothing and give no rights away beyond the licence. Your name stays in the public history of the project, as Git records it. Git also records the email address you set, so choose one that may be public.

If you add something made by others, name the author, the licence and the source in the pull request, and add it to [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) and the [licence inventory](docs/security/licence-inventory.md). If the licence is unclear, leave it out.

If a tool writes code or text for you, you are still the one who says the points above. Read, understand and test the result before you send it.

## Malware rules

- Write rules yourself, from behaviour that you saw or from public descriptions. Do not copy the rules of another scanner unless its licence allows it.
- Never send live malware, not even in an archive. Tests build harmless samples while they run.
- A rule needs a reason that a site owner can understand, and a test with a normal file that it must not report.
