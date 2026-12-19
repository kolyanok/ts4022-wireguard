# Third-party components

The top-level MIT license applies to original project code and documentation. It does not replace third-party licenses.

- `wireguard.ko` and the WireGuard/Linux compatibility source in `module-source/wg-kernel-source.tar.gz`: see `licenses/WireGuard-COPYING` and the COPYING/SPDX notices within the source archive. The archive contains kernel build inputs, compatibility patches, upstream provenance and rebuild instructions.
- Linux SDK build inputs in that archive: see its `src/COPYING` and per-file notices. The archive README identifies the source revision and the limits of matching it to vendor firmware.
- TS-4022 guide patches in the archive: see `guide/LICENSE` and the provenance in the archive README.
- Go runtime, `golang.org/x/sys`, `github.com/vishvananda/netlink` and `github.com/vishvananda/netns`: license texts are preserved under `licenses/`; dependency versions are pinned in each Go module.
- `src/assets/0.6.1.gz` is the project's previous runtime used for rollback. Corresponding project source is included under `legacy/0.6.1/src`, with its own pinned Go module and the same third-party notices.

No vendor firmware image or device configuration backup is distributed. TS-4022, Ростелеком, WireGuard and UniFi names identify compatibility or integration and do not imply endorsement.
