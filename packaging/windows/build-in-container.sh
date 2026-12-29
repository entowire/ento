# Called by build.sh inside rust:slim: OWNER VERSION MAINTAINER DESCRIPTION HOMEPAGE
set -e
T=x86_64-pc-windows-gnu
trap 'chown -R "$1" /msi /src/target' EXIT
apt-get update -qq; apt-get install -yqq --no-install-recommends gcc-mingw-w64-x86-64 g++-mingw-w64-x86-64 cmake make nasm perl wixl >/dev/null 2>&1
rustup -q target add $T
mkdir -p /src/android; cp -r /in/Cargo.toml /in/Cargo.lock /in/src /src/; cp -r /in/android/native /src/android/; cd /src
cargo build -q --release --locked --target $T --bin ento
cd /msi; cp /src/target/$T/release/ento.exe .
wixl -a x64 -D "Version=$2" -D "Maintainer=$3" -D "Description=$4" -D "Homepage=$5" -o ento.msi ento.wxs
