#!/usr/bin/env bash
#
# End-to-end demo: redact a colour-coded pentest log, show it is safe to share,
# then reverse an "LLM result" back to the real values. No network needed
# (LLM fallback is disabled here with --no-llm).
#
set -euo pipefail
cd "$(dirname "$0")/.."

# Prefer the installed console script; fall back to running from source.
if command -v redactor >/dev/null 2>&1; then
  RUN() { redactor "$@"; }
else
  export PYTHONPATH="src:${PYTHONPATH:-}"
  RUN() { python3 -m redactator "$@"; }
fi

WORK="$(mktemp -d)"
VAULT="$WORK/vault.json"
echo "work dir: $WORK"
echo

echo "== 1. redact =="
RUN --redact examples/sample.log "$WORK/redacted.log" \
    --config examples/config.example.json --no-llm --vault "$VAULT" --stats
echo
echo "== 2. the redacted file (safe to paste into a cloud LLM) =="
cat "$WORK/redacted.log"
echo

# Pretend the cloud LLM replied, referring to the placeholders it was given.
# Those placeholders reverse back to the real values from the vault.
cat > "$WORK/llmresult.md" <<'MD'
# Analysis
Host host01.domain1.example (10.200.5.23) exposes SMB. The account user1
and the dumped hash for user2 should be rotated. Pivot risk via HOST03.
MD

echo "== 3. unredact the LLM's reply =="
RUN --unredact "$WORK/llmresult.md" "$WORK/restored.md" --vault "$VAULT" --no-llm
echo "-- restored (placeholders swapped back to real values) --"
cat "$WORK/restored.md"
echo

echo "== 4. prove the round-trip is byte-identical =="
RUN --unredact "$WORK/redacted.log" "$WORK/restored.log" --vault "$VAULT" --no-llm
if cmp -s examples/sample.log "$WORK/restored.log"; then
  echo "OK: original and restored log are byte-identical"
else
  echo "MISMATCH"; exit 1
fi
