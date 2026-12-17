# ilai-lab-dist

The built, installable copy of **Ilai Lab** — the `lab` extension (testbeds, builds and runs) for Ilai.

Install it on a device with `ilai-agent ext install git:github.com/praveenfff/ilai-lab-dist` (or Settings › Devices › the device › Extensions › From GitHub: `git:github.com/praveenfff/ilai-lab-dist`).

The source is [praveenfff/ilai-lab](https://github.com/praveenfff/ilai-lab), private, in its `extension/` folder; this repository holds only what `extension/scripts/build-dist.mjs` builds from it (`main.mjs`, `lib.mjs`, the manifest, `chat/`, `runner-pin.json`, this README, `LICENSE` and `.gitignore`).

This build does not include `runner-bundle/`: `runner-pin.json` pins runner 31 (tag `runner-v31`), while the private source repository's `VERSION` and `PINS` at build time disagree (the repository's VERSION says 20). Lab therefore uses its remote pin path.

## Licence

Proprietary. Copyright (c) 2026 Praveen Manick. All rights reserved. No use, copy, modification or distribution except with written permission. See `LICENSE`.
