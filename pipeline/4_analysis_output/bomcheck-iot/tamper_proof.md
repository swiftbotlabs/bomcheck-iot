| tampering | expected finding | trusting the device DB | bomcheck --reference |
|---|---|---|---|
| SSH server left out of the SBOM, database edited to agree | SBOM-MISSING-COMPONENT dropbear | MISSED | found |
| Same omission, package database deleted | SBOM-MISSING-COMPONENT dropbear | MISSED | found |
| One byte of the SSH server binary changed | SBOM-INTEGRITY usr/sbin/dropbear | MISSED | found |
