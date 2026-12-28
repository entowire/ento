#!/bin/bash
# Builds the entolab:* test images used by distros.sh, two at a time.
mk() { printf 'FROM %s\nRUN %s\n' "$2" "$3" | docker build -q -t entolab:$1 - >/dev/null 2>/tmp/entolab-$1.log && echo "$1 ready" || { echo "$1 failed"; tail -2 /tmp/entolab-$1.log; }; }
APT='apt-get update -qq && apt-get install -y -qq --no-install-recommends iproute2 iputils-ping iperf3 >/dev/null'
DNF='dnf install -y -q --setopt=install_weak_deps=False iproute iputils iperf3 >/dev/null'
mk alpine alpine:3.20 'apk add -q iperf3' & mk debian12 debian:12-slim "$APT" & wait
mk ubuntu22 ubuntu:22.04 "$APT" & mk arch archlinux:latest 'pacman -Sy --noconfirm iproute2 iputils iperf3 >/dev/null' & wait
mk fedora fedora:41 "$DNF" & mk rocky9 rockylinux:9 "$DNF" & wait
