# CBOM miss analysis (cbom2, 2026-12-07)

Scope: the 60 false negatives and 3 false positives of the v1 detector on the three held-out images
(gl-mt6000 25.12.6, x86-64 23.05.5, mi4ag 24.10.8), labels as of before this work.
Evidence was read in the files themselves (strings with neighbours, dynamic symbols, constants, script lines,
.modinfo). Classes: A = fixable by a general rule (mechanism named); B = present only as a name, implementation
or use cannot be verified from bytes; C = label error; D = other.

Result: A 49 misses + 3 FPs, B 8, C 0 (among the 63; one C on the tuning image, below), D 3.
After the fixes, all 49 A misses and all 3 FPs are resolved; the 11 remaining misses are exactly the B and D rows.

| # | image | pair (alg / file) | evidence read | class | mechanism / reason | v2 |
|---|---|---|---|---|---|---|
| 1 | gl-mt6000 | 3DES crypto_safexcel.ko | strings `authenc(hmac(sha1),cbc(des3_ede))`, `ecb(des3_ede)` | A | kernel crypto-API names (cra_name/template leaves) in a .ko | fixed |
| 2 | gl-mt6000 | 3DES des_generic.ko | `des3_ede`, `alias=crypto-des3_ede` | A | kernel crypto-API names / module alias | fixed |
| 3 | gl-mt6000 | 3DES libdes.ko | ksymtab `des3_ede_encrypt/decrypt/expand_key` | A | kernel crypto-library symbols | fixed |
| 4 | gl-mt6000 | DES bin/busybox | imports crypt(); usage text `-a ALG des,md5,sha256/512` only | D | DES-crypt is chosen at run time by a 2-char salt passed to libc crypt(); no DES code or table in busybox; the only byte evidence is help text, a rule would be busybox-specific | missed |
| 5 | gl-mt6000 | DES etc/modules.d/09-crypto-des | line `des_generic` | A | modules.d boot list loads a module that registers DES | fixed |
| 6 | gl-mt6000 | DES crypto_safexcel.ko | `authenc(hmac(sha*),cbc(des))` | A | kernel crypto-API names | fixed |
| 7 | gl-mt6000 | DES libdes.ko | ksymtab `des_encrypt/decrypt/expand_key` | A | kernel crypto-library symbols | fixed |
| 8 | gl-mt6000 | DSA usr/bin/apk | string list `RSA512 RSA256 RSA DSA`; links libmbedcrypto via PSA only; mbedTLS has no DSA | B | name only; no DSA code or call can be seen (possibly a label error, left unchanged) | missed |
| 9 | gl-mt6000 | MD5 etc/modules.d/09-crypto-md5 | line `md5` | A | modules.d | fixed |
| 10 | gl-mt6000 | MD5 crypto_safexcel.ko | `md5`, `hmac(md5)` | A | kernel crypto-API names | fixed |
| 11 | gl-mt6000 | MD5 usr/bin/fit_check_sign | U-Boot hash table `md5`; no contiguous T-table (aarch64 movz/movk immediates) | A | round constants as instruction immediates (aarch64 decoder) | fixed |
| 12 | gl-mt6000 | MD5 libmbedx509.so.3.6.7 | strings `MD5`,`SHA1` in sig-alg description table; imports only mbedtls_oid_get_sig_alg_desc | B | name only; hashing is done in libmbedcrypto by numeric md type | missed |
| 13 | gl-mt6000 | MD5 usr/lib/ucode/digest.so | defines MD5Init/MD5Update/MD5Final | A | dynamic-symbol tokens (BSD libmd API) | fixed |
| 14 | gl-mt6000 | MD5 usr/sbin/pppd | defines PPP_md5, chap_md5_init | A | dynamic-symbol tokens | fixed |
| 15 | gl-mt6000 | MD5 usr/share/ucode/wifi/ap.uc | `import { md5 } from 'digest'`; `md5(config.ssid ...)` | A | ucode/lua hash call `md5(` | fixed |
| 16 | gl-mt6000 | SHA-1 etc/modules.d/09-crypto-sha1 | line `sha1_generic` | A | modules.d | fixed |
| 17 | gl-mt6000 | SHA-1 crypto_safexcel.ko | `hmac(sha1)` in authenc templates | A | kernel crypto-API names | fixed |
| 18 | gl-mt6000 | SHA-1 sha1-ce.ko | `sha1`, `alias=crypto-sha1` | A | kernel crypto-API names | fixed |
| 19 | gl-mt6000 | SHA-1 usr/bin/apk | strings `sha1`, `APK-TOOLS.checksum.SHA1`; hashing through PSA API (numeric alg ids) | B | name only; no SHA-1 code or named call | missed |
| 20 | gl-mt6000 | SHA-1 usr/bin/fit_check_sign | `sha1` table entry; constants as aarch64 immediates | A | round constants as immediates | fixed |
| 21 | gl-mt6000 | SHA-1 libmbedx509.so.3.6.7 | `SHA1` in sig-alg description table | B | name only (as row 12) | missed |
| 22 | gl-mt6000 | SHA-1 usr/lib/ucode/digest.so | defines SHA1Init/SHA1Update | A | dynamic-symbol tokens | fixed |
| 23 | gl-mt6000 | SHA-1 usr/sbin/wpad | `Error in pbkdf2_sha1()`; mbedTLS via generic md API | A | error message names the called function (WPA-PSK PBKDF2-SHA1) | fixed |
| 24 | gl-mt6000 | TKIP usr/share/ucode/wifi/ap.uc | `let p = ' ' + (config.wpa_pairwise ...)`; `wildcard(p, '* TKIP *')` | A | TKIP token within 3 lines of a pairwise/group cipher setting | fixed |
| 25 | gl-mt6000 | TKIP usr/share/ucode/wifi/iface.uc | `config.wpa_pairwise = 'TKIP'` | A | same context rule | fixed |
| 26 | x86-64 | 3DES libmbedtls.so.2.28.9 | suite names `TLS-*-WITH-3DES-EDE-CBC-SHA` | A | TLS suite-name table (suites compiled in only with the cipher) | fixed |
| 27 | x86-64 | 3DES usr/sbin/grub-bios-setup | cipher-spec name `3DES`; DES SP tables shared with DES | B | the triple-DES construction has no own constants; only the spec name shows 3DES | missed |
| 28 | x86-64 | DES bin/busybox | as row 4 | D | as row 4 | missed |
| 29 | x86-64 | DES lib/libc.so | defines setkey + encrypt | A | XSI setkey()/encrypt() are specified as DES | fixed |
| 30 | x86-64 | DES usr/sbin/grub-bios-setup | DES SP1 table `01010400 00000000 00010000 01010404 ...` | A | standard combined DES SP table | fixed |
| 31 | x86-64 | DES usr/sbin/pppd | imports setkey + encrypt; defines DesEncrypt | A | XSI DES API / symbol tokens | fixed |
| 32 | x86-64 | MD5 libblkid.so.1.1.0 | MD5 T constants as x86 imm32 (not contiguous) | A | round constants as immediates | fixed |
| 33 | x86-64 | MD5 libuuid.so.1.3.0 | defines uuid_generate_md5; T constants | A | symbol tokens + round constants | fixed |
| 34 | x86-64 | MD5 usr/libexec/cgi-io | argv words `/bin/busybox`, `md5sum`; imports execv | A | exec of a hashing CLI | fixed |
| 35 | x86-64 | MD5 grub-bios-setup | T constants as imm32 | A | round constants as immediates | fixed |
| 36 | x86-64 | RC4 libmbedtls.so.2.28.9 | defines mbedtls_ssl_conf_arc4_support; RC4 suites | A | symbol tokens (`arc4`) | fixed |
| 37 | x86-64 | RC4 grub-bios-setup | cipher-spec name `ARCFOUR` only | B | RC4 has no constants; only the name is visible | missed |
| 38 | x86-64 | SHA-1 libuuid.so.1.3.0 | defines uuid_generate_sha1; K constants | A | symbol tokens + round constants | fixed |
| 39 | x86-64 | SHA-1 grub-bios-setup | K constants as imm32 | A | round constants as immediates | fixed |
| 40 | x86-64 | WEP lib/netifd/netifd-wireless.sh | `prepare_key_wep()`, `auth_type=wep` | A | WEP configuration keys/functions in scripts | fixed |
| 41 | x86-64 | WEP sbin/wifi | `prepare_key_wep()` | A | same | fixed |
| 42 | mi4ag | 3DES crypto-hw-eip93.ko | `authenc(hmac(*),cbc(des3_ede))` | A | kernel crypto-API names | fixed |
| 43 | mi4ag | 3DES des_generic.ko | `des3_ede` | A | kernel crypto-API names | fixed |
| 44 | mi4ag | 3DES libdes.ko | `des3_ede_*` symbols | A | kernel crypto-library symbols | fixed |
| 45 | mi4ag | DES bin/busybox | as row 4 | D | as row 4 | missed |
| 46 | mi4ag | DES etc/modules.d/09-crypto-des | `des_generic` | A | modules.d | fixed |
| 47 | mi4ag | DES lib/libc.so | setkey + encrypt | A | XSI DES API | fixed |
| 48 | mi4ag | DES crypto-hw-eip93.ko | `cbc(des)` | A | kernel crypto-API names | fixed |
| 49 | mi4ag | DES libdes.ko | `des_*` symbols | A | kernel crypto-library symbols | fixed |
| 50 | mi4ag | DES usr/sbin/pppd | DesEncrypt/DesSetkey; imports setkey/encrypt | A | symbol tokens / XSI DES | fixed |
| 51 | mi4ag | MD5 etc/modules.d/09-crypto-md5 | `md5` | A | modules.d | fixed |
| 52 | mi4ag | MD5 crypto-hw-eip93.ko | `hmac(md5)`, `md5` | A | kernel crypto-API names | fixed |
| 53 | mi4ag | MD5 libmbedx509.so.3.6.6 | sig-alg description table `MD5` | B | as row 12 | missed |
| 54 | mi4ag | MD5 usr/libexec/cgi-io | `md5sum` argv + exec | A | exec of a hashing CLI | fixed |
| 55 | mi4ag | SHA-1 etc/modules.d/09-crypto-sha1 | `sha1_generic` | A | modules.d | fixed |
| 56 | mi4ag | SHA-1 crypto-hw-eip93.ko | `hmac(sha1)` | A | kernel crypto-API names | fixed |
| 57 | mi4ag | SHA-1 libmbedx509.so.3.6.6 | `SHA1` table | B | as row 12 | missed |
| 58 | mi4ag | WEP lib/netifd/hostapd.sh | `wep_key0=`, `wep_keyidx`, `wep_tx_keyidx` | A | hostapd WEP config keys | fixed |
| 59 | mi4ag | WEP lib/netifd/netifd-wireless.sh | `prepare_key_wep`, `auth_type=wep` | A | WEP config | fixed |
| 60 | mi4ag | WEP lib/netifd/wireless/mac80211.sh | `prepare_key_wep "$key"` under `auth_type = wep` | A | WEP config | fixed |
| FP1-3 | all three | MD5 lib/upgrade/stage2 | `md5sum` only as a word in a backslash-continued `for binary in ...` list of tools copied to the ramfs | A | join continuation lines; a word inside a `for NAME in` list is a name, not a call | fixed |

## Label corrections (class C)
- Tuning image (archer-c7): `MD5|lib/upgrade/stage2` TP-nonsec -> FP. The script is byte-identical to the held-out
  images' copy, which all three held-out files label FP (their `_notes` say this convention was chosen). Recorded in
  `_corrections` of data/labels/cbom_24.10.8_archer-c7.json with the reason.
- No held-out label was changed. Rows 8, 12/21/53/57 are B rather than C: the annotator's reading (signature types
  listed / sig-alg table maps the name) is defensible under "configures", but it cannot be confirmed from bytes.

## Label additions (not corrections)
The new rules report 29 pairs that were outside the earlier candidate sets (mostly on gl-mt6000, whose labels predate
the independent recall search, and /etc/modules.d entries for drbg / hardware engines). Each was read and labelled
(all TP or TP-nonsec) under `_added_v2` in the label files. Because they were added after seeing our output, the
post-hoc numbers are reported with and without them.

## Fresh held-out misses (after freeze, for the record; no rule was changed)
| image | pair | class | reason |
|---|---|---|---|
| wrt3200acm | DES bin/busybox | D | as row 4 (runtime crypt() choice; usage text only) |
| wrt3200acm | MD5 libmbedx509.so.3.6.6 | B | sig-alg description table name only |
| wrt3200acm | SHA-1 libmbedx509.so.3.6.6 | B | same |
| wrt3200acm | TKIP mwifiex.ko | A (not built) | vendor Wi-Fi driver programs TKIP keys into firmware; evidence is log/fortify strings ('Set TKIP Key', key_params.tkip); no rule for driver key-offload existed at freeze |
| wrt3200acm | WEP mwifiex.ko | A (not built) | same mechanism for WEP ('Set WEP Key', wep_cfg[i].key) |
| wrt3200acm | WEP mwlwifi.ko | B/A (not built) | only one fortify string 'mwl_vif->wep_key_conf[idx].key' |
| nanopi-r4s | DES bin/busybox | D | as row 4 |
