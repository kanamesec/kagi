#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Download the NIST ACVP and C2SP Wycheproof vectors used by rust/acvp,
# pinned to fixed commits and checked against SHA-256 hashes.
# Usage: scripts/fetch_acvp_vectors.sh [dir]   (default rust/acvp/vectors)
set -euo pipefail
dir="${1:-rust/acvp/vectors}"
mkdir -p "$dir"
ACVP=c719d09ba78c58c8a2083f0967c23fafb2e088bc   # usnistgov/ACVP-Server
WP=c0cfeee0654850a5f407628a00381e6e685227cd     # C2SP/wycheproof
acvp="https://raw.githubusercontent.com/usnistgov/ACVP-Server/$ACVP/gen-val/json-files"
wp="https://raw.githubusercontent.com/C2SP/wycheproof/$WP/testvectors_v1"

fetch() { # url out sha256
  curl -fsSL --retry 3 -o "$dir/$2" "$1"
  echo "$3  $dir/$2" | sha256sum --check --quiet
}
while read -r name sum; do
  [ -z "$name" ] && continue
  case "$name" in
    wp_*) fetch "$wp/${name#wp_}" "$name" "$sum" ;;
    *)    fetch "$acvp/${name%.json}/internalProjection.json" "$name" "$sum" ;;
  esac
done <<'LIST'
ML-KEM-keyGen-FIPS203.json 1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713
ML-KEM-encapDecap-FIPS203.json 42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055
ML-DSA-keyGen-FIPS204.json d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c
ML-DSA-sigGen-FIPS204.json ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6
ML-DSA-sigVer-FIPS204.json 4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a
ACVP-AES-GCM-1.0.json 0703118c1f751f32cdb8d32b8e54d5f80eb9bbe7bb99b83a6b0221cb40b34f0e
SHA2-256-1.0.json a7e0bf4f5c661f1787b343bf3ae1a809b1e62f8fb2c8a627791510d03a570a6c
SHA2-384-1.0.json b22d80da99444af78feecaaae49493ee6189f1e6675e49db8764fb77bf16e847
SHA2-512-1.0.json 2b514c517a2ef150d240efc52fdb2c4127925f0b4291b5a5b9153515e0ec7478
SHA3-256-2.0.json dba4689436c7e440e61dc517210def3e8e09e50c0e9eff29ea66d89bdd0f2c63
SHAKE-256-1.0.json 94d0992ed2acbebe45f359cb1ffaceaf881a170339935ba9d2d36c8388005d26
HMAC-SHA2-256-2.0.json a9d0734b93aee71bc6f30b47daab782fd96b39688afe4fbddb009e99402ec989
HMAC-SHA2-384-2.0.json 0ffa9332b9430ae94cfac0f23b3843293903fa34a3ac9c11a8af2bfdf7276ed3
KDA-HKDF-Sp800-56Cr2.json 8a31c66049aa816d93f7e200898a4bb484c0814ce5bc2bc9e7249c86e79ded50
EDDSA-KeyGen-1.0.json 8847fbe4a18c980dab179c5dce182ebd0f9f990f409fa359665a8e67bee33fea
EDDSA-SigVer-1.0.json 8556b9c48ef7ff209a9f866ed83e3c3881cfdd3c4c1ee1abe2602da69c1e97b0
wp_aes_gcm_test.json 985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7
wp_ed25519_test.json ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3
wp_x25519_test.json 35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d
wp_ecdh_secp384r1_ecpoint_test.json ffa7835fe1de359dff762c8f1272b98acebd5578e2f855d969051ff956c6dca3
hmacDRBG-1.0.json 90cfa4ae600b3ea803348851638002f301a58a8ae983dd16ab9e0183b1e74e94
LIST
echo "vectors in $dir"
