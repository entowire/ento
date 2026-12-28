# ento in a container

The image holds only the static `ento` binary: no shell, no distribution and no
entrypoint script. It needs `/dev/net/tun` and the `NET_ADMIN` capability, nothing else.

`compose.yaml` puts the services of a project on an ento network as one device:

```sh
docker load -i ento-container-VERSION-amd64.tar.gz
docker compose run --rm ento join --name my-project 'ento://...'
docker compose up -d
docker compose exec ento /ento status
```

- The device's identity is in the `ento-state` volume. Deleting the volume deletes the device's
  keys; the project must then join again with a new invite.
- The invite works once, so it is useless after the join.
- A small `net` container holds the network namespace. ento and the services can then restart
  independently of each other; only restarting `net` requires restarting all of them.
- Names of other devices are not set up inside the containers; services use ento addresses.
- To run a network node, publish its UDP port on the `net` service, for example
  `ports: ["7777:7777/udp"]`.
