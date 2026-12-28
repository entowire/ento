# Called by build-static.sh inside rust:alpine: ARCH OWNER
set -e
A=$1; N=ento-$A; apk add -q --no-cache build-base cmake perl linux-headers
case $A in
x86_64) T=x86_64-unknown-linux-musl; N=ento;;
aarch64) T=aarch64-unknown-linux-musl; C=aarch64-linux-musl;;
armv7) T=armv7-unknown-linux-musleabihf; C="armv7-linux-musleabihf -mfpu=vfpv3-d16";;
*) echo "unknown architecture: $A" >&2; exit 1;; esac
if [ $A != x86_64 ]; then # clang and rust-lld with the C headers of that architecture
apk add -q --no-cache clang; S=/sys-$A
apk add -q --root $S --initdb --arch $A --no-scripts --no-cache --keys-dir /usr/share/apk/keys/$A --repositories-file /etc/apk/repositories musl-dev linux-headers
rustup -q target add $T; u=$(echo $T | tr - _); U=$(echo $u | tr a-z A-Z)
export CC_$u=clang AR_$u=ar "CFLAGS_$u=--target=${C%% *} --sysroot=$S $(echo "$C" | cut -s -d' ' -f2)"
export CARGO_TARGET_${U}_LINKER=rust-lld CARGO_TARGET_${U}_RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=yes -C linker-flavor=ld.lld"
export PATH=$PATH:$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-musl/bin
fi
mkdir -p /src/android; cp -r /in/Cargo.toml /in/Cargo.lock /in/src /src/; cp -r /in/android/native /src/android/; cd /src
cargo build -q --release --locked --target $T --bin ento
cp target/$T/release/ento /out/$N; chown $2 /out/$N; echo "built $N"
