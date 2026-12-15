#!/usr/bin/env bash
# Fails on British spellings in the code, its docs, its pages and the README, which are written in US English. The
# changelog keeps what earlier releases said; the list of common passwords is data; webauthn-rs names its feature
# `danger-allow-state-serialisation`, HTML its attribute `aria-labelledby`, the README the translation key
# `passkeys.cancelled` that 0.15 renamed, and the frontend's translation test looks for British spellings itself.
set -euo pipefail

root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
cd "$root"

british='recognis|normalis|capitalis|organis|initialis|serialis|authoris|customis|optimis|summaris|prioritis|'
british+='categoris|standardis|utilis|sanitis|tokenis|memoris|visualis|analys(e|es|ed|ing)\b|localis(e|ed|es|ing|ation)|'
british+='colour|behaviour|favour|honour|centre|cancell(ed|ing)|labell(ed|ing)|travell|modell|catalogue|licence|'
british+='misspelt|whilst'

# The names above are taken out of a line, not the line itself: whatever else stands on it is still checked.
excused='danger-allow-state-serialisation|aria-labelledby|passkeys\.cancelled'

if git grep -n -i -E "$british" -- src tests resources/js README.md Cargo.toml \
    ':!src/common_passwords.txt' ':!resources/js/tests/pages/i18n.test.ts' |
    sed -E "s/$excused//g" | grep -i -E "$british"; then
    echo "British spelling above: write it in US English." >&2
    exit 1
fi
