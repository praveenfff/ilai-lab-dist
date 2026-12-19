# ilai-lab-dist

The built, installable copy of **Ilai Lab** — the `lab` extension (testbeds, builds and runs) for Ilai.

Install it on a device with `ilai-agent ext install git:github.com/praveenfff/ilai-lab-dist` (or Settings › Devices › the device › Extensions › From GitHub: `git:github.com/praveenfff/ilai-lab-dist`).

The source is [praveenfff/ilai-lab](https://github.com/praveenfff/ilai-lab), private, in its `extension/` folder; this repository holds only what `extension/scripts/build-dist.mjs` builds from it (`main.mjs`, `lib.mjs`, `cli.mjs`, the manifest, `chat/`, `runner-bundle/`, `runner-pin.json`, this README, `LICENSE` and `.gitignore`).

This build bundles the pinned QE reproduction runner (runner 32, tag `runner-v32`) in `runner-bundle/`, taken from tag runner-v32 of the runner repository and verified file by file against `runner-pin.json`, `VERSION` and `PINS`.

## Direct gateway approval

Prefer a leased testbed. Outside a lease, `lab_deploy_ip` requires an attended parent chat, fresh approval every time (including Auto), and the operator's credential reference bound to the exact address and port. Never put SSH credentials in chat. The operator provisions `gateway-secrets.json` (mode 0600) and independently verified `known_hosts` in Lab's state folder as described in the source README. Unknown or changed keys are refused. No snapshot or rollback.

## Licence

Proprietary. Copyright (c) 2026 Praveen Manick. All rights reserved. No use, copy, modification or distribution except with written permission. See `LICENSE`.
