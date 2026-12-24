#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""surface.py BINARY: does the running kernel have crypto functions that nobody
has looked at yet, or lack one that KryProbe needs? Needs root.

A new function can be a way to use the crypto API that KryProbe does not see.
When this fails: read the function in the kernel source, add a hook if it calls
an algorithm, and add its name here.
"""
import json
import re
import subprocess
import sys

# These only find, register or describe algorithms, or get one through
# crypto_alloc_tfm_node, which has a hook.
SETUP = re.compile(r"crypto_(alloc|grab|has|init|register|stats|unregister)_")

# Exported by Linux 5.10 to 7.4.
KNOWN = """
crypto_acomp_alloc_streams crypto_acomp_compress crypto_acomp_decompress
crypto_acomp_free_streams crypto_acomp_lock_stream_bh crypto_aead_decrypt crypto_aead_encrypt
crypto_aead_setauthsize crypto_aead_setkey crypto_aes_inv_sbox crypto_aes_sbox
crypto_aes_set_key crypto_ahash_digest crypto_ahash_export crypto_ahash_export_core
crypto_ahash_final crypto_ahash_finup crypto_ahash_import crypto_ahash_import_core
crypto_ahash_init crypto_ahash_setkey crypto_ahash_update crypto_akcipher_sync_decrypt
crypto_akcipher_sync_encrypt crypto_akcipher_sync_post crypto_akcipher_sync_prep
crypto_alg_extsize crypto_alg_list crypto_alg_mod_lookup crypto_alg_sem crypto_alg_tested
crypto_attr_alg_name crypto_attr_u32 crypto_boot_test_finished crypto_chain
crypto_check_attr_type crypto_cipher_decrypt_one crypto_cipher_encrypt_one crypto_cipher_setkey
crypto_clone_ahash crypto_clone_cipher crypto_clone_shash crypto_clone_tfm crypto_comp_compress
crypto_comp_decompress crypto_create_tfm_node crypto_default_rng crypto_del_default_rng
crypto_dequeue_request crypto_destroy_alg crypto_destroy_tfm crypto_dh_decode_key
crypto_dh_encode_key crypto_dh_key_len crypto_drbg_ctr_df crypto_drop_spawn
crypto_ecdh_decode_key crypto_ecdh_encode_key crypto_ecdh_key_len crypto_ecdh_shared_secret
crypto_enqueue_request crypto_enqueue_request_head crypto_find_alg crypto_ft_tab
crypto_get_attr_type crypto_get_default_null_skcipher crypto_get_default_rng
crypto_hash_alg_has_setkey crypto_hash_digest crypto_hash_walk_done crypto_hash_walk_first
crypto_inc crypto_inst_setname crypto_it_tab crypto_kdf108_ctr_generate crypto_kdf108_setkey
crypto_larval_alloc crypto_larval_kill crypto_lookup_template crypto_lskcipher_decrypt
crypto_lskcipher_encrypt crypto_lskcipher_setkey crypto_mod_get crypto_mod_put
crypto_probing_notify crypto_put_default_null_skcipher crypto_put_default_rng
crypto_remove_final crypto_remove_spawns crypto_req_done crypto_request_clone crypto_rng_reset
crypto_schedule_test crypto_sha1_finup crypto_sha1_update crypto_sha256_finup
crypto_sha256_update crypto_sha3_final crypto_sha3_init crypto_sha3_update crypto_sha512_finup
crypto_sha512_update crypto_shash_alg_has_setkey crypto_shash_digest crypto_shash_export
crypto_shash_export_core crypto_shash_final crypto_shash_finup crypto_shash_import
crypto_shash_import_core crypto_shash_init crypto_shash_setkey crypto_shash_tfm_digest
crypto_shash_update crypto_shoot_alg crypto_sig_maxsize crypto_sig_set_privkey
crypto_sig_set_pubkey crypto_sig_sign crypto_sig_verify crypto_skcipher_decrypt
crypto_skcipher_encrypt crypto_skcipher_export crypto_skcipher_import crypto_skcipher_setkey
crypto_spawn_tfm crypto_spawn_tfm2 crypto_type_has_alg crypto_wait_for_test
""".split()

# Hooks that are inline functions since Linux 7.0, and one that ends with 7.4.
WITHOUT = "crypto_ahash_final crypto_shash_final crypto_shash_update crypto_rng_reset".split()


def main(binary):
    with open("/proc/kallsyms", encoding="ascii") as symbols:
        names = {line.split()[2] for line in symbols}
    exported = {name.removeprefix("__ksymtab_") for name in names
                if name.startswith("__ksymtab_crypto_")}
    assert exported, "no exported crypto functions are visible"
    new = sorted(name for name in exported - set(KNOWN) if not SETUP.match(name))

    doctor = subprocess.run([binary, "doctor", "--json"], capture_output=True, text=True)
    rows = {row["name"]: row for row in json.loads(doctor.stdout)["probes"]}
    core, route = rows["kcrypto_core"], rows["kcrypto_route"]
    lost = [] if core["outcome"] == "pass" else [core["detail"]]
    missing = re.search(r"missing: ([a-z0-9_, ]*)", route["detail"])
    gone = set(missing.group(1).split(", ")) if missing else set()
    lost += sorted(gone - set(WITHOUT))
    lost += re.findall(r"(?:incompatible|darkened families): [^;)]*", route["detail"])

    for name in new:
        print("new in this kernel:", name)
    for name in lost:
        print("KryProbe cannot attach any more:", name)
    print(f"{len(exported)} functions, {len(new)} new, {len(lost)} hooks lost")
    return 1 if new or lost else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
