# Sourced by the other scripts: sets `python` to a Python 3.6 or later, or to
# nothing when the runner has none.
python=""
for candidate in python3 python; do
  if command -v "$candidate" >/dev/null 2>&1 &&
    "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 6))' 2>/dev/null; then
    python="$candidate"
    break
  fi
done
