# shellcheck shell=bash
# Sourced by the backup and restore scripts. Backups may be read years from now, so they must be
# locked only with age's hybrid key type (ML-KEM-768 with X25519). Older age versions cannot use it.

QC_AGE_INSTALLED=/opt/queen-califia-tools/age-v1.4.0/age

# Sets QC_AGE to the age program to use: QC_AGE_BIN, the staged release, or the one on PATH.
qc_find_age() {
  QC_AGE="${QC_AGE_BIN:-}"
  if [[ -z "$QC_AGE" && -x "$QC_AGE_INSTALLED" ]]; then QC_AGE="$QC_AGE_INSTALLED"; fi
  QC_AGE="$(command -v -- "${QC_AGE:-age}")" || { echo "age is not installed, or QC_AGE_BIN is wrong" >&2; return 2; }
}

# Stops unless every key in the recipients file, and the age program, are quantum-safe.
qc_require_quantum_safe() {
  local recipients="$1" line version keys=0
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ -z "$line" || "$line" == \#* ]] && continue
    [[ "$line" =~ ^age1pq1[0-9a-z]+$ ]] || { echo "refusing backup: $recipients holds a key that is not quantum-safe (age1pq1...)" >&2; return 2; }
    keys=$((keys + 1))
  done < "$recipients"
  ((keys > 0)) || { echo "refusing backup: $recipients holds no key" >&2; return 2; }

  qc_find_age || return 2
  version="$("$QC_AGE" --version 2>/dev/null || true)"
  [[ "$version" =~ ^v?([0-9]+)\.([0-9]+)\. ]] || { echo "refusing backup: cannot read the version of $QC_AGE" >&2; return 2; }
  if ((BASH_REMATCH[1] < 1 || (BASH_REMATCH[1] == 1 && BASH_REMATCH[2] < 3))); then
    echo "refusing backup: $QC_AGE is $version, but quantum-safe keys need 1.3 or later; see docs/QUANTUM_SAFE_BACKUPS.md" >&2
    return 2
  fi
}

# Encrypts standard input to a file, then reads the file's own header to confirm how it is locked.
qc_encrypt_quantum_safe() {
  local recipients="$1" out="$2" kinds
  AGE_PQC_REQUIRED=YES "$QC_AGE" -R "$recipients" -o "$out" || return 1
  kinds="$(LC_ALL=C awk '/^---/ {exit} /^-> / {print $2}' "$out" | sort -u)"
  if [[ "$kinds" != "mlkem768x25519" ]]; then
    rm -f -- "$out"
    echo "refusing backup: the encrypted file is not quantum-safe" >&2
    return 1
  fi
}
