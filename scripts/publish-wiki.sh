#!/usr/bin/env bash
# Copy the public Wiki sources into the separate GitHub Wiki repository.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
case "${1:-}" in
  ""|--yes) ;;
  *) echo "Использование: scripts/publish-wiki.sh [--yes]" >&2; exit 2 ;;
esac

python3 scripts/check_wiki.py
python3 scripts/check_private_data.py
origin="$(git remote get-url origin)"
remote="${WIKI_REMOTE:-${origin%.git}.wiki.git}"
wiki="$(mktemp -d)"
trap 'rm -rf "$wiki"' EXIT

git clone --quiet "$remote" "$wiki"
cp wiki/*.md "$wiki/"
cp -r wiki/images "$wiki/"
git -C "$wiki" add -- .
git -C "$wiki" diff --cached --check
git -C "$wiki" diff --cached --stat
if git -C "$wiki" diff --cached --quiet; then
  echo "Wiki уже совпадает с исходниками."
elif [[ "${1:-}" == --yes ]]; then
  git -C "$wiki" -c user.name="$(git config user.name)" -c user.email="$(git config user.email)" \
    commit --quiet -m "Обновление Wiki KAV Checker $(cat VERSION)"
  git -C "$wiki" push origin HEAD
else
  echo "Это предпросмотр. Для публикации используйте --yes."
fi
