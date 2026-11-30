#!/usr/bin/env bash
# Remove Dandi macOS Finder Quick Actions from ~/Library/Services/.

set -euo pipefail

DRY_RUN=0
REFRESH=1
DEFAULT_SERVICES_DIR="${HOME}/Library/Services"
SERVICES_DIR="$DEFAULT_SERVICES_DIR"

usage() {
  cat <<'EOF'
Usage: uninstall-quick-actions.sh [OPTIONS]

Remove every Dandi Finder Quick Action (Compress / Extract / Open, in any menu
language) from ~/Library/Services/.

Options:
  --services-dir <dir>   Target Services directory (default: ~/Library/Services)
  --no-refresh           Do not refresh the Finder Services cache afterwards
  --dry-run              Print planned removals without deleting files
  -h, --help             Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --services-dir)
      if [[ $# -lt 2 ]]; then
        echo "error: --services-dir requires a directory argument" >&2
        exit 1
      fi
      SERVICES_DIR="$2"
      shift 2
      ;;
    --no-refresh)
      REFRESH=0
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option '$1'" >&2
      usage >&2
      exit 1
      ;;
  esac
done

# Names written by install-quick-actions.sh in every supported language. Workflows from
# older installs carry no DandiQuickAction key, so they are matched by name only.
KNOWN_NAMES=(
  "Compress with Dandi"
  "Extract with Dandi"
  "Open with Dandi"
  "단디로 압축"
  "단디로 압축 풀기"
  "단디로 열기"
  "Dandiで圧縮"
  "Dandiで展開"
  "Dandiで開く"
)

is_dandi_workflow() {
  local plist="$1/Contents/Info.plist"
  [[ -f "$plist" ]] && grep -q '<key>DandiQuickAction</key>' "$plist"
}

shopt -s nullglob
targets=()
for name in "${KNOWN_NAMES[@]}"; do
  if [[ -e "${SERVICES_DIR}/${name}.workflow" ]]; then
    targets+=("${SERVICES_DIR}/${name}.workflow")
  fi
done
for wf in "${SERVICES_DIR}"/*.workflow; do
  if is_dandi_workflow "$wf"; then
    targets+=("$wf")
  fi
done
shopt -u nullglob

removed=0
for wf in ${targets[@]+"${targets[@]}"}; do
  [[ -e "$wf" ]] || continue
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] Would remove: ${wf}"
  else
    rm -rf "$wf"
    echo "Removed: ${wf}"
  fi
  removed=$((removed + 1))
done

if [[ "$removed" -eq 0 ]]; then
  echo "No Dandi Quick Actions found in ${SERVICES_DIR}"
fi

if [[ "$DRY_RUN" -eq 0 && "$REFRESH" -eq 1 && "$removed" -gt 0 \
  && "$SERVICES_DIR" == "$DEFAULT_SERVICES_DIR" && -x "/System/Library/CoreServices/pbs" ]]; then
  /System/Library/CoreServices/pbs -update >/dev/null 2>&1 || true
fi
