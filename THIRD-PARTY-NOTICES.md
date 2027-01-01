# Third-party notices

The files in `bridge/service/vendor/` and `clavis/vendor/` (the two folders hold the same files) are copied unchanged
from the following open-source projects by Paul Miller (https://paulmillr.com). Each is released under the MIT licence.
The original copyright headers are kept in the files, and each folder holds the project's own `LICENSE`.

| Folder | Project | Source | Licence |
| --- | --- | --- | --- |
| `vendor/post-quantum/` | noble-post-quantum | https://github.com/paulmillr/noble-post-quantum | MIT |
| `vendor/hashes/` | noble-hashes | https://github.com/paulmillr/noble-hashes | MIT |
| `vendor/curves/` | noble-curves | https://github.com/paulmillr/noble-curves | MIT |

noble-curves is included because noble-post-quantum uses its number-theoretic transform and field helpers
(`abstract/fft.js`, `abstract/modular.js`, `utils.js`).

The npm packages `@noble/curves` and `@noble/hashes` (MIT, same author) are installed by `npm install` and are not
part of this repository.
