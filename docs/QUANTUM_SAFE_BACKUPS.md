# Quantum-safe backups

Someone could copy an encrypted backup today and open it later with a quantum computer. QC's server and database backup scripts therefore accept only age's hybrid keys, which combine ML-KEM-768 with X25519. Their public keys start with `age1pq1`.

`scripts/edge/backup-host-state.sh`, `scripts/edge/backup-postgres.sh` and `scripts/oci/backup-postgres.sh` stop before reading any data if:

- a key in `QC_BACKUP_AGE_RECIPIENTS_FILE` is of any other type, or the file holds no key
- `age` is older than 1.3

After encrypting, they read the new file's header and delete the file if it isn't locked with hybrid keys only.

## Install a suitable age

Ubuntu's own package can be too old. Use the official v1.4.0 release:

```bash
curl -fLO https://github.com/FiloSottile/age/releases/download/v1.4.0/age-v1.4.0-linux-amd64.tar.gz
echo "63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd  age-v1.4.0-linux-amd64.tar.gz" | sha256sum --check &&
  sudo install -d -o root -g root -m 0755 /opt/queen-califia-tools/age-v1.4.0 &&
  sudo tar -xzf age-v1.4.0-linux-amd64.tar.gz -C /opt/queen-califia-tools/age-v1.4.0 --strip-components=1 --no-same-owner
```

The scripts use `QC_AGE_BIN` if it is set, then that folder, then `age` on the `PATH`.

## Keys

Create the key on a trusted computer, and keep the private half off the server:

```bash
age-keygen -pq -o key.txt
age-keygen -y key.txt > recipients.txt
age -p -o qc-pq-identity.age key.txt
```

Test that `qc-pq-identity.age` opens a backup, then remove `key.txt`. Put only `recipients.txt` on the server.

## Older backups

The restore scripts still open backups made with an older key. Keep that key until every backup that needs it has been replaced and the replacement has been opened. Encrypting again can't protect a copy that someone has already taken.
