#!/usr/bin/env bash
# publish-apk.sh: check an APK from EAS before the server offers it.
#
#   ./publish-apk.sh downloaded.apk
#   ./publish-apk.sh --trust-cert downloaded.apk    # first time only
#
# It refuses the APK unless it
#   - is Timewheel (com.joshwg.timewheel), and not a debug build;
#   - is the version in ../VERSION, not published before with other content;
#   - has a higher Android build number than the last one published;
#   - is signed with your key: the certificate in signing-cert.sha256.
# Then it adds a line to releases.txt (commit it: that is the record kept
# apart from the server), copies the APK to ../dist/timewheel-X.Y.Z.apk and
# prints what to do on the server. It uploads nothing.
#
# --trust-cert records the APK's certificate as yours. Compare it first with
# the SHA-256 fingerprint that `npx eas credentials` shows (Android, preview,
# Keystore).
#
# Needs the Android SDK build tools (aapt2, apksigner) and Java.
set -euo pipefail

die() { echo "REFUSED: $*" >&2; exit 1; }
usage() { sed -n '2,22p' "${BASH_SOURCE[0]}"; exit "$1"; }

trust=false
apk=""
for arg in "$@"; do
  case "$arg" in
    --trust-cert) trust=true ;;
    -h|--help) usage 0 ;;
    -*) echo "unknown option: $arg" >&2; exit 2 ;;
    *) [[ -z "$apk" ]] || { echo "give one APK" >&2; exit 2; }; apk=$arg ;;
  esac
done
[[ -n "$apk" ]] || usage 2
[[ -f "$apk" ]] || { echo "no such file: $apk" >&2; exit 2; }
apk=$(realpath -- "$apk")
cd "$(dirname "${BASH_SOURCE[0]}")"

package=com.joshwg.timewheel
cert_file=signing-cert.sha256
releases=releases.txt
version=$(tr -d '[:space:]' < ../VERSION)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "VERSION is \"$version\", not X.Y.Z"

# tool NAME: its path, from PATH or the newest SDK build tools.
tool() {
  local found sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}
  found=$(command -v "$1" || true)
  [[ -n "$found" ]] || found=$(find "$sdk/build-tools" -mindepth 2 -maxdepth 2 -name "$1" 2>/dev/null | sort -V | tail -1)
  [[ -n "$found" ]] || { echo "can't find $1: install the Android SDK build tools" >&2; return 1; }
  echo "$found"
}
aapt2=$(tool aapt2)
apksigner=$(tool apksigner)

# Check a private copy, so the file that is checked is the one published.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -- "$apk" "$work/app.apk"

badging=$("$aapt2" dump badging "$work/app.apk" 2>/dev/null) || die "that isn't a readable APK"
line=$(sed -n '/^package: /{p;q;}' <<< "$badging")
field() { sed -n "s/.* $1='\([^']*\)'.*/\1/p" <<< "$line"; }
name=$(field name)
apk_version=$(field versionName)
code=$(field versionCode)
[[ "$name" == "$package" ]] || die "it is $name, not $package"
if grep -q '^application-debuggable' <<< "$badging"; then die "it is a debug build"; fi
[[ "$apk_version" == "$version" ]] || die "it is version $apk_version, but VERSION is $version"
[[ "$code" =~ ^[0-9]+$ ]] || die "it has no build number"

certs=$("$apksigner" verify --print-certs "$work/app.apk" 2>/dev/null) || die "its signature isn't valid"
cert=$(sed -n 's/.*certificate SHA-256 digest: \([0-9a-f]\{64\}\).*/\1/p' <<< "$certs" | sort -u)
[[ "$cert" =~ ^[0-9a-f]{64}$ ]] || die "it isn't signed by exactly one certificate"
if [[ -s $cert_file ]]; then
  known=$(tr -d '[:space:]' < $cert_file)
  [[ "$cert" == "$known" ]] || die "it is signed with another key
  its certificate: $cert
  yours:           $known
  Phones would refuse it as an update."
elif ! $trust; then
  die "your signing certificate isn't recorded yet. This APK's is
  $(sed 's/../&:/g; s/:$//' <<< "${cert^^}")
Compare it with the SHA-256 fingerprint from \`npx eas credentials\`. If they
match, run this again with --trust-cert."
fi

sum=$(sha256sum "$work/app.apk" | cut -d' ' -f1)
again=false
if [[ -f $releases ]]; then
  while read -r r_version r_code r_sum _; do
    [[ -n "$r_version" && "$r_version" != \#* ]] || continue
    if [[ "$r_sum" == "$sum" ]]; then
      again=true
    elif [[ "$r_version" == "$version" ]]; then
      die "$version was already published with other content. Phones that have it wouldn't be told: raise VERSION and build again"
    elif (( code <= r_code )); then
      die "its build number is $code, but $r_version had $r_code: Android wouldn't install it over that"
    fi
  done < $releases
fi

# All good: record it.
[[ -s $cert_file ]] || echo "$cert" > $cert_file
[[ -f $releases ]] || echo "# Android releases checked by publish-apk.sh: version, build number, SHA-256, date" > $releases
$again || echo "$version $code $sum $(date +%F)" >> $releases
mkdir -p ../dist
out=timewheel-$version.apk
cp "$work/app.apk" "../dist/$out"
chmod 0644 "../dist/$out"

cat <<DONE
OK: Timewheel $version (build $code), signed with your key.
  dist/$out
  SHA-256 $sum

Commit app/$releases and app/$cert_file. Then copy the APK to the server, and there:

  sudo install -d -o root -g root -m 0755 /var/lib/timewheel/app
  sudo install -o root -g root -m 0644 $out /var/lib/timewheel/app/

set these in /etc/timewheel/timewheel.env:

  TIMEWHEEL_APP_DIR=/var/lib/timewheel/app
  TIMEWHEEL_APP_SHA256=$sum

and restart:  sudo systemctl restart timewheel
DONE
