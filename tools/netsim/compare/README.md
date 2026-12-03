# Hikyaku transport smoke test

From the repository root on an arm64 Docker host:

```sh
docker build --build-arg HIKYAKU_ONLY=1 -f tools/netsim/Dockerfile -t hikyaku-netsim .
mkdir -p netsim-out
docker run --rm --privileged -v "$PWD/netsim-out:/tmp/netsim-out" hikyaku-netsim \
  --quick --profiles geo-congested,starlink-oceanic --systems direct \
  --hikyaku-variant raw=/usr/local/bin:raw \
  --hikyaku-variant ws=/usr/local/bin:ws \
  --hikyaku-variant lowmem-ws=/usr/local/hikyaku-lowmem:ws
```

Check `netsim-out/results.md` for zero failures and nonzero throughput on both WebSocket variants
in each profile. `netsim-out/results.json` should include `carrier_events` for every Hikyaku row.

`--hikyaku-variant NAME=DIR[:TRANSPORT]` adds a `hikyaku-NAME` row to the systems selected by
`--systems` (use `--systems ''` for variants only). The transport defaults to `raw`; `tls` and `ws`
verify a local CA-signed carrier certificate. The original `hikyaku` system still uses raw and takes
its binary directory from `--hikyaku`. See the [Dockerfile](../Dockerfile) for mounting binaries
from another checkout. Omit `HIKYAKU_ONLY=1` to install the other proxy systems.
