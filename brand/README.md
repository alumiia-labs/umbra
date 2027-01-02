# UMBRA logo

The mark is a speech bubble in front of the sun. Only a thin rim of the sun
shows behind it. The bubble's square corner points away from the light, as
the umbra (the dark core of an eclipse shadow) does.

`scripts/logo.py` generates every file here from the construction. Change a
proportion or a color in that script and run it again. Do not edit a file here
by hand. `python scripts/logo.py --check` reports a file that is out of date.

| File | Use |
| --- | --- |
| `umbra-mark.svg`, `umbra-logo.svg`, `umbra-wordmark.svg` | Take the color of the text around them (`currentColor`) |
| `umbra-mark-light.svg`, `umbra-logo-light.svg` | On a light ground: forest `#285C43`, ink `#202B25` |
| `umbra-mark-dark.svg`, `umbra-logo-dark.svg` | On a dark ground: mint `#B5DDC4`, soft white `#E4EAE5` |
| `umbra-mark-auto.svg`, `umbra-logo-auto.svg` | Follow the viewer's light or dark color scheme |
| `umbra-logo-small.svg`, `umbra-logo-small-light.svg`, `umbra-logo-small-dark.svg`, `umbra-logo-small-auto.svg` | The logo at a height of 32 px and less: the small mark, in the four color forms |
| `umbra-favicon.svg` | Below 32 px: a heavier rim and a wider gap, follows the color scheme |
| `umbra-app-icon.svg` | Square tile on the 108-unit adaptive-icon canvas, inside the 66-unit safe zone. The center of the area of the mark is on the center of the tile |
| `umbra-app-icon-rounded.svg`, `umbra-app-icon-dark.svg` | Tiles with round corners, green and charcoal |
| `umbra-app-icon-tiny-ps.svg` | The square tile in SVG Tiny PS, the profile of a BIMI mail logo |

The script also writes the drawables of the Android app in
`android/app/src/main/res`: the layers of the launcher icon and of its themed
form, the splash icon, the notification icon (the small mark), the mark of
the views, and the color `brand_green`.

Keep the rim. Without it the mark is a plain chat bubble. Below 32 px, use the
favicon or the small logo, whose rim stays visible.

Each logo file and the wordmark file has a clear space of 0.25 cap heights on
each side, inside its `viewBox`. Keep other content out of that space.

Each file has a default size, its `viewBox` size in pixels. Set the size where
you use the file.

Put a `currentColor` file inline in the page. In an `<img>` it is black. A file
that follows the color scheme follows the system, not the ground of the page.

The wordmark is Jost 500 (SIL Open Font License 1.1), tracked 0.22 em and
converted to outlines. Each letter is one outline with no overlap, thus a
renderer shows it the same with each fill rule.
