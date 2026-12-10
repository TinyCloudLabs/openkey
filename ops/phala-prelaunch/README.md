# Phala pre-launch script

`prelaunch.sh` is Phala Cloud's official pre-launch script, copied byte for byte from
[Dstack-TEE/dstack-examples `phala-cloud-prelaunch-script/prelaunch.sh`](https://github.com/Dstack-TEE/dstack-examples/blob/3811c903/phala-cloud-prelaunch-script/prelaunch.sh)
(sha256 `c452d7122315255914858880fa3d7931f965f57d04631ead4b7164736bcd0765`, recorded in `prelaunch.sh.sha256`).
dstack runs it before `docker compose up`. This version works on dstack 0.6, which runs it under
`set -euo pipefail` and mounts the root filesystem read-only (it keeps the docker login config in
`/tmp/.docker`). It works on dstack 0.5 too.

Every `phala deploy` of openkey-api sends it with `--pre-launch-script`; without it the CVM keeps
the copy it was created with. The deploy and API tests check the sha256, so a change to the file
must also change `prelaunch.sh.sha256` in a reviewed PR. Update it only from upstream, never by
hand. The script is part of the measured app-compose, so a change also changes the compose hash.
