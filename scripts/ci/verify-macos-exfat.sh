#!/usr/bin/env bash
# Real macOS ExFAT volume regression check for no-clobber packing, split archives,
# and overwrite-safe extraction on filesystems that reject hard links (ENOTSUP).
set -euo pipefail

dandi="${1:-./target/debug/dandi}"
if [[ ! -x "$dandi" ]]; then
  echo "error: dandi binary not found or not executable: $dandi" >&2
  exit 1
fi
dandi="$(cd "$(dirname "$dandi")" && pwd)/$(basename "$dandi")"

tmp_dir="$(cd "$(mktemp -d)" && pwd -P)"
dmg="$tmp_dir/dandi-exfat.dmg"
mnt="$tmp_dir/mnt"
mkdir -p "$mnt"

cleanup() {
  hdiutil detach "$mnt" >/dev/null 2>&1 || hdiutil detach "$mnt" -force >/dev/null 2>&1 || true
  rm -rf "$tmp_dir"
}
trap cleanup EXIT

hdiutil create -size 16m -fs ExFAT -volname DANDI_EXFAT "$dmg" >/dev/null
hdiutil attach -nobrowse -noautoopen -mountpoint "$mnt" "$dmg" >/dev/null

fs_line="$(mount | grep -F " on $mnt " || true)"
echo "Mounted volume: $fs_line"
if [[ "$fs_line" != *"(exfat"* ]]; then
  echo "error: expected an ExFAT mount at $mnt" >&2
  exit 1
fi

assert_no_temp_leaks() {
  local leaks
  leaks="$(find "$mnt" -maxdepth 1 \( -name '.dandi-tmp-*' -o -name '.dandi-split-*' -o -name '*.dandi-backup' \) -print)"
  if [[ -n "$leaks" ]]; then
    echo "error: leftover temp/backup files on ExFAT volume:" >&2
    echo "$leaks" >&2
    exit 1
  fi
}

mkdir -p "$mnt/src/sub"
# 2300 KiB of random bytes (~2.25 MiB) forces 3 volumes at --split 1M (.z01/.z02/.zip & .7z.001/.002/.003).
dd if=/dev/urandom of="$mnt/src/clip.jpg" bs=1024 count=2300 status=none
printf '단디 ExFAT 회귀 테스트\n' > "$mnt/src/sub/보고서_최종.txt"

echo "1. Verify single-file pack --no-overwrite succeeds and refuses duplicates without clobbering"
"$dandi" pack "$mnt/src" -o "$mnt/out.zip" --no-overwrite
orig_sha="$(shasum -a 256 "$mnt/out.zip" | awk '{print $1}')"

dup_err=""
if dup_err="$("$dandi" pack "$mnt/src" -o "$mnt/out.zip" --no-overwrite 2>&1)"; then
  echo "error: duplicate pack --no-overwrite unexpectedly succeeded" >&2
  exit 1
fi
echo "Duplicate refusal output: $dup_err"
echo "$dup_err" | grep -qi "already exists"
after_sha="$(shasum -a 256 "$mnt/out.zip" | awk '{print $1}')"
test "$orig_sha" = "$after_sha"
assert_no_temp_leaks
rm -f "$mnt/out.zip"

echo "2. Verify PKWARE split ZIP (--split 1M), middle-volume .z02 unpack, and split replacement"
"$dandi" pack "$mnt/src" -o "$mnt/split.zip" --split 1M
test -f "$mnt/split.z01"
test -f "$mnt/split.z02"
test -f "$mnt/split.zip"
assert_no_temp_leaks

"$dandi" unpack "$mnt/split.z02" -d "$mnt/out_zip" --mode direct
cmp -s "$mnt/src/clip.jpg" "$mnt/out_zip/src/clip.jpg"
cmp -s "$mnt/src/sub/보고서_최종.txt" "$mnt/out_zip/src/sub/보고서_최종.txt"

if split_dup_err="$("$dandi" pack "$mnt/src" -o "$mnt/split.zip" --split 1M --no-overwrite 2>&1)"; then
  echo "error: split pack --no-overwrite unexpectedly succeeded over existing set" >&2
  exit 1
fi
echo "Split duplicate refusal output: $split_dup_err"
echo "$split_dup_err" | grep -qi "already exists"

# Overwriting an existing split set exercises backup dir + rename + commit_temp_file(..., false) on ExFAT.
"$dandi" pack "$mnt/src" -o "$mnt/split.zip" --split 1M
test -f "$mnt/split.z01"
test -f "$mnt/split.z02"
test -f "$mnt/split.zip"
assert_no_temp_leaks

echo "3. Verify unpack refuses clobber without --overwrite and succeeds with --overwrite"
printf 'KEEP_ME_SENTINEL\n' > "$mnt/out_zip/src/sub/보고서_최종.txt"
if unpack_dup_err="$("$dandi" unpack "$mnt/split.z02" -d "$mnt/out_zip" --mode direct 2>&1)"; then
  echo "error: direct unpack without --overwrite unexpectedly succeeded over existing files" >&2
  exit 1
fi
echo "Unpack conflict refusal output: $unpack_dup_err"
echo "$unpack_dup_err" | grep -qi "already exists"
test "$(cat "$mnt/out_zip/src/sub/보고서_최종.txt")" = "KEEP_ME_SENTINEL"

"$dandi" unpack "$mnt/split.z02" -d "$mnt/out_zip" --mode direct --overwrite
cmp -s "$mnt/src/clip.jpg" "$mnt/out_zip/src/clip.jpg"
cmp -s "$mnt/src/sub/보고서_최종.txt" "$mnt/out_zip/src/sub/보고서_최종.txt"

# Free the large ZIP artifacts before 7z tests to keep ample headroom on the 16 MiB disk image.
rm -f "$mnt/out_zip/src/clip.jpg" "$mnt/split.z01" "$mnt/split.z02" "$mnt/split.zip"

echo "4. Verify 7z split (--format 7z --split 1M) and middle-volume .7z.002 unpack"
"$dandi" pack "$mnt/src" --format 7z -o "$mnt/split.7z" --split 1M
test -f "$mnt/split.7z.001"
test -f "$mnt/split.7z.002"
test -f "$mnt/split.7z.003"
assert_no_temp_leaks

"$dandi" unpack "$mnt/split.7z.002" -d "$mnt/out_7z" --mode direct
cmp -s "$mnt/src/clip.jpg" "$mnt/out_7z/src/clip.jpg"
cmp -s "$mnt/src/sub/보고서_최종.txt" "$mnt/out_7z/src/sub/보고서_최종.txt"
assert_no_temp_leaks

echo "All macOS ExFAT regression checks passed."
