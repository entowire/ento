# Called by build.sh inside rust:slim: ABI API_LEVEL OWNER
set -e
case $1 in arm64-v8a) T=aarch64-linux-android;; x86_64) T=x86_64-linux-android;; *) echo "unknown ABI: $1" >&2; exit 1;; esac
apt-get update -qq; apt-get install -y -qq --no-install-recommends cmake make perl >/dev/null 2>&1
rustup -q target add $T
u=$(echo $T | tr - _); U=$(echo $u | tr a-z A-Z); B=/ndk/toolchains/llvm/prebuilt/linux-x86_64/bin
export ANDROID_NDK_HOME=/ndk ANDROID_NDK_ROOT=/ndk
export CC_$u=$B/$T$2-clang CXX_$u=$B/$T$2-clang++ AR_$u=$B/llvm-ar CARGO_TARGET_${U}_LINKER=$B/$T$2-clang
mkdir -p /src/android; cp -r /in/Cargo.toml /in/Cargo.lock /in/src /src/; cp -r /in/android/native /src/android/; cd /src
cargo build -q --release --locked --target $T -p ento-android
mkdir -p /out/$1; cp target/$T/release/libento_android.so /out/$1/; chown -R $3 /out/$1; echo "built $1"
