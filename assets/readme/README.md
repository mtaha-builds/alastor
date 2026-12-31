# README artwork

Diagrams for the project README. They explain ideas. They are not screenshots, and they show no measured results.

Each image has two files: `<name>.svg` on a dark ground and `<name>-light.svg` on a white one. Both carry their own background, so either stays readable on any page.

## Use

This shows the light file to readers in light mode and the dark file to everyone else. Paths are relative to the project root.

```html
<picture>
  <source media="(prefers-color-scheme: light)" srcset="assets/readme/alastor-readme-hero-light.svg">
  <img src="assets/readme/alastor-readme-hero.svg" width="830" alt="ALT TEXT FROM BELOW">
</picture>
```

The images are drawn for a width of 830 px. The smallest text is 25 px at that width, which is about 10 px on a phone 375 px wide.

## Images

### alastor-readme-hero

- **Purpose:** Introduces ALASTOR: it watches the site and stops attacks it recognises.
- **Suggested place:** Top of the README.
- **Size:** 830 x 480 px.
- **Alt text:** ALASTOR, a free, open source security plugin for WordPress. The ALASTOR mark: a sharp metal hood with one watching eye. The outline of the hood repeats on both sides of it, and dashed tracks that run in from the left and right stop at the outermost line. Below are the name, a thin line of amber light and the tagline: Finds, explains, repairs.
- **Origin:** Original drawing for ALASTOR. The mark and name come from `assets/brand/`.

### alastor-product-overview

- **Purpose:** Shows the two jobs ALASTOR does: it follows what got in, and it guards the site.
- **Suggested place:** Feature summary.
- **Size:** 830 x 580 px.
- **Alt text:** ALASTOR follows the trail and guards the site. Two columns with the ALASTOR mark between them. Follows the trail: findings, changes and ways back in. Guards the site: blocked requests, open doors and vulnerable parts. A line of light runs through both. On the left, solid marks form a trail that leads to the mark. On the right, outlined marks each stand behind a bar.
- **Origin:** Original drawing for ALASTOR. The mark comes from `assets/brand/`.

### alastor-security-workflow

- **Purpose:** Shows the order of work, and that approval separates reading from changing.
- **Suggested place:** How scanning works.
- **Size:** 830 x 600 px.
- **Alt text:** The ALASTOR security workflow. A loop with seven stops: scan, detect, investigate, approve, clean, verify and watch, then back to scan. A line of light crosses the loop at approve. Above it ALASTOR only reads. Below it ALASTOR makes the change you approved and keeps a copy first.
- **Origin:** Original drawing for ALASTOR.

### alastor-malware-detection

- **Purpose:** Shows the kinds of clue behind a finding.
- **Suggested place:** Malware scanner.
- **Size:** 830 x 590 px.
- **Alt text:** How ALASTOR detects malware. A code file is read line by line. Four clues point out of it: a known pattern, hidden code, a file in the wrong place, and a file that differs from the official copy. The code is read as text and never run.
- **Origin:** Original drawing for ALASTOR.

### alastor-file-integrity

- **Purpose:** Shows the possible results of a file comparison.
- **Suggested place:** File integrity.
- **Size:** 830 x 640 px.
- **Alt text:** How ALASTOR checks file integrity. Five files compared with their reference, drawn as bar patterns. The first matches: same. The second differs in part: changed. The third is gone from the site: missing. The fourth is not in the reference: added. The fifth has no reference at all and is marked not verified.
- **Origin:** Original drawing for ALASTOR.

### alastor-persistence

- **Purpose:** Shows the places malware can return from after a clean-up.
- **Suggested place:** Persistence.
- **Size:** 830 x 690 px.
- **Alt text:** The ways back in that ALASTOR checks. A removed file in the middle of a ring. Eight paths lead back to it: must-use plugins, drop-in files, scheduled tasks, stored options, admin accounts, app passwords, code in uploads and server rules. Each path stops at the ring, where ALASTOR checks it.
- **Origin:** Original drawing for ALASTOR.

### alastor-incident-response

- **Purpose:** Shows where a suspicious file goes, how it can come back and what is written down.
- **Suggested place:** Clean-up and incidents.
- **Size:** 830 x 620 px.
- **Alt text:** How ALASTOR handles an incident. Three places. On your site, a suspicious file leaves a gap and the official file is put back in it. The suspicious file goes to the vault, encrypted, where it cannot run, and it can be restored from there. A record keeps the evidence, approval, change and result.
- **Origin:** Original drawing for ALASTOR.

### alastor-architecture

- **Purpose:** Shows what stays on the server and what may leave it.
- **Suggested place:** Privacy and data.
- **Size:** 830 x 660 px.
- **Alt text:** What stays on your site and what may leave it. A closed boundary marks your server. Inside it ALASTOR reads files and the database, and keeps findings, the event log, recovery copies and settings. Three ways lead out: public sources, your inbox and your storage. There is no ALASTOR server.
- **Origin:** Original drawing for ALASTOR. The mark comes from `assets/brand/`.

### alastor-installation

- **Purpose:** Shows the installation steps.
- **Suggested place:** Installation.
- **Size:** 830 x 590 px.
- **Alt text:** Installing ALASTOR in four steps. Four steps going down a staircase. One: download the ZIP file. Two: upload it in WordPress from the Plugins screen. Three: activate it, with no account or licence key. Four: run the first scan.
- **Origin:** Original drawing for ALASTOR.

### alastor-free-open

- **Purpose:** States what free and open source mean here.
- **Suggested place:** Licence.
- **Size:** 830 x 630 px.
- **Alt text:** ALASTOR is free and open source. The word Free, next to three crossed-out things: a paid version, an account and tracking. Below a line of light, four linked rings stand for the freedoms of the licence, GPL 2.0 or later: use, study, change and share.
- **Origin:** Original drawing for ALASTOR.

## Origin and licence

Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later. The diagrams were drawn in code for this project. They contain no stock art, no web images and no other product's logo.

The lettering is Instrument Sans (SIL Open Font License 1.1), turned into outlines. The font and its licence text are in `plugin/alastor/assets/fonts/`. The files load no font, script or other outside resource.

WordPress is named only to say what ALASTOR works with.

## Change an image

Edit `source/build.mjs`, not the SVG files. Then run this in `source/`, and look at the result at 830 px and at 343 px wide:

```
npm install --no-save fontkit wawoff2
node build.mjs
```

The script reads the brand files from `../../brand/` and the fonts from `plugin/alastor/assets/fonts/`. If the fonts are somewhere else, set `FONTS` to that folder.

The script warns when text leaves the image or overlaps other text. If a feature changes, change its diagram and its alt text too.
