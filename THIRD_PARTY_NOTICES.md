# Third-party notices

This repository contains a mix of original code and code adapted from
open-source projects. The original project code (`src/uke-pogo-auth/`,
`scripts/`, `packaging/`, documentation) is released under the MIT License
(see `LICENSE`).

## Included source: Qualcomm minkipc RPMB service

- Path: `src/third_party/rpmb/`
- Origin: `qualcomm/minkipc` commit
  `5e3c6951d13162a262ea65ea8e8351228f092b58`, directory
  `listeners/librpmbservice/`
- Copyright: Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
- License: SPDX-License-Identifier: BSD-3-Clause-Clear (the upstream repository
  LICENSE.txt is included below as `LICENSES/BSD-3-Clause.txt`; see also
  `LICENSES/BSD-3-Clause-Clear.txt`).

## Included headers: Uke firmware image helpers

- Paths:
  - `src/uke-cdsp-pogo-firmware/src/auth-image.hpp`
  - `src/uke-cdsp-pogo-firmware/src/fat.hpp`
  - `src/uke-cdsp-pogo-firmware/src/local.hpp`
  - `src/uke-boot/src/oem-video.hpp`
- Origin: `MCC45TR/uke-linux-hardware-support` (uke-pogo-auth /
  uke-cdsp-pogo-firmware / uke-boot components; some files also note reuse from
  `UniXNU/uke` boot updater)
- License: SPDX-License-Identifier: MIT (per file headers)

## Build-time fetched dependencies (not vendored in this repository)

`scripts/fetch-deps.sh` downloads the following pinned upstream sources into
`vendor/` (ignored by git) when building:

| Project | Commit | License |
| --- | --- | --- |
| [qualcomm/minkipc](https://github.com/qualcomm/minkipc) | `5e3c6951d13162a262ea65ea8e8351228f092b58` | BSD-3-Clause (LICENSE.txt in upstream) |
| [qualcomm/quic-teec](https://github.com/qualcomm/quic-teec) | `736419e25a2036aac3292a10a93e394a90750ca3` | BSD-3-Clause |
| [laurencelundblade/QCBOR](https://github.com/laurencelundblade/QCBOR) | `d80c5c3f6ed0235993b7f4ca6528ee3c0c5d29d5` | BSD-3-Clause (and CAF variant; see upstream LICENSE) |

`patches/0001-qcomtee-refuse-credential-encoding-errors.patch` is a small fix
for quic-teec's `credentials_obj.c` (from Uke Linux contributors, originally
posted against the pinned quic-teec commit).

## Protocol references (no code copied)

- [UniXNU-uke](https://github.com/UniXNU/uke) keyboard auth / RPMB listener
  reference headers (`UkeDevauthProtocol.h`, `UkeQteeAuth.inc`) were used to
  understand the devauth TA wire format and QTEE object ABI. No code from that
  project is included here.
- [ianchb/sheng_devauth](https://github.com/ianchb/sheng_devauth) was used as
  protocol/functional reference for the devauth TA.
- [MCC45TR/uke-linux-hardware-support](https://github.com/MCC45TR/uke-linux-hardware-support)
  provided the `uke-pogo-auth` service architecture, `hid-nanosic-uke` kernel
  driver interface, and packaging conventions.

## Not included

- No OEM firmware images (`MCU_Upgrade.bin`, `devauth.mbn`/`DEVAUTH.*`), no
  kernel images, and no Qualcomm proprietary libraries/binaries are included in
  this repository. `scripts/pogo_auth_image.py` reconstructs the devauth TA
  image locally from the user's own tablet `modem_a` partition and verifies its
  SHA-256 before use.
