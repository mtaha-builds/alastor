# ALASTOR brand files

Author: Muhammad Taha. License: GPL-2.0-or-later. The mark is a sharp metal hood with one watching eye. The hood hangs over a lower plane; the cut between them falls outward, like cloth over shoulders. All letters are paths, so no font is needed.

## Files

| File | Use |
|---|---|
| `alastor-mark.svg` | The mark in light metal with the amber eye. Dark backgrounds only, 48 px and up |
| `alastor-mark-mono.svg` | One colour (`currentColor`), any background, 28 px and up |
| `alastor-mark-small.svg` | Simplified, one colour, wider gap, eye without a pupil, 18 to 27 px |
| `alastor-mark-16.svg` | Drawn on the pixel grid, one colour, 16 px only |
| `alastor-menu-icon.svg` | WordPress admin menu, drawn for 20 px, one fixed colour (`#a7aaad`) that WordPress can recolour |
| `alastor-wordmark.svg` | The name ALASTOR, one colour (`currentColor`) |
| `alastor-lockup-dark.svg` | Mark, name, tagline and horizon line for dark backgrounds. The file itself is transparent |
| `alastor-lockup-light.svg` | Mark, name, tagline and horizon line for light backgrounds. The file itself is transparent |
| `favicon.svg` | Browser tab, on its own dark tile |
| `icon-16.png`, `icon-32.png`, `icon-128.png`, `icon-256.png`, `icon-512.png` | App icons on a dark tile with rounded, transparent corners |
| `icon-128x128.png`, `icon-256x256.png` | WordPress.org plugin icon, square |
| `banner-772x250.png`, `banner-1544x500.png` | WordPress.org plugin banner |
| `alastor-logo.png` | Presentation picture, 1536 x 1024 |
| `source/` | The SVG sources of the store icon, the banner and the presentation picture |

Change the files here first, then copy them into the plugin.

## Minimum size

Each size below was rendered at its real pixel size and checked. The one-colour drawings were checked on `#0b0b0c` and on white.

- Metal mark: 48 px high on screen. For print, start at 12 mm; this has not been tested on paper.
- One-colour mark: 28 px high. Below that, use the small mark (checked at 18, 20, 24 and 27 px); at 16 px, use `alastor-mark-16.svg`.
- Wordmark: 80 px wide.
- Lockup with tagline: 320 px wide. If there is less room, use the mark alone.

Do not scale the large mark down to these small sizes. The gap and the eye close up.

## Clear space

Keep free space on every side of at least the thickness of the lower plane, measured at its bottom point. That is 66 units in the 512 drawing, about one seventh of the mark's height. For the lockup, keep the height of the letter T. The mark and lockup files include a small margin; it does not replace the clear space.

## Light and dark

| Background | Mark | Name | Tagline |
|---|---|---|---|
| Dark, `#0b0b0c` | `alastor-mark.svg`, or one colour in `#ece9e4` | `#ece9e4` | `#a19d96` |
| Light, `#ffffff` or `#f3f2f0` | One colour in `#17171a`, or the lockup for light backgrounds | `#17171a` | `#63605b` |

The light metal mark loses its left edge on white. Do not use it there.

The `currentColor` files take the text colour only when the SVG is placed inline or used as a CSS mask. In an `<img>` they are black.

## Amber

Amber (`#e8a552`, with a small touch of `#ffe2b4` beside the pupil) is allowed in two places only: the eye and the horizon line. Keep the horizon line thin and dimmer than the eye. In one colour, the eye takes the colour of the mark. The README diagrams may also use amber for one highlighted point, and use the darker `#a86413` on white so that it stays visible.

## Keep it as drawn

- Do not mirror, rotate, stretch or outline the mark. The light comes from the upper left.
- Do not recolour the metal gradient. For another colour, use the one-colour mark.
- Do not close the gap, make it level, or turn it so that the centre is lower than the ends.
- Do not add a glow, rays, lashes or a slit pupil to the eye.
- Do not give the A a crossbar, and do not put an eye in it. The two A's are identical.
- Brushed grain belongs to the large banner art only, not to the mark.
