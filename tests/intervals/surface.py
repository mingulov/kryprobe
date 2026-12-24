#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""surface.py BINARY: does the running kernel have crypto functions that nobody
has looked at yet, or lack one that KryProbe needs? Needs root.

A new function can be a way to use the crypto API that KryProbe does not see.
When this fails: read the function in the kernel source, add a hook if it calls
an algorithm, and add its name here. The hooks on the crypto library are in
crates/kryprobe-privilege/src/library_calls/functions.rs.
"""
import json
import pathlib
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

# How the names of the crypto library begin. Not `shake_folio` (memory) and
# `slhc_compress` (network headers).
LIBRARY = re.compile(
    r"_*(aes|arc4|blake|chacha|cmac|curve|des_|des3|dh_|ecc_|ecdh|ecdsa|ed25519|gcm|gf128|ghash"
    r"|hchacha|hkdf|hmac|kdf|kyber|md[45]|ml_?dsa|ml_?kem|nh$|poly1305|polyval|rsa|serpent|sha\d"
    r"|shake(?!_folio)|slh_|sm[234]|twofish|x25519|xchacha|xts_)")

# Functions of the library that KryProbe leaves out on purpose: they work on one
# block, only begin something, or are parts that other functions use. Tables of
# numbers are here too. Exported by Linux 5.10 to 7.4.
NOT_OBSERVED = """
aes_ccm_auth_update aes_ccm_init aes_dec_tab aes_decrypt aes_enc_tab aes_encrypt
aes_gcm_auth_update aes_gcm_init blake2b_compress_generic blake2s_compress
blake2s_compress_arch blake2s_compress_generic chacha_block_generic chacha_crypt_arch
chacha_crypt_generic chacha_init_arch curve25519_base_point curve25519_generic
curve25519_null_point des3_ede_decrypt des3_ede_encrypt des_decrypt des_encrypt ecc_alloc_point
ecc_digits_from_bytes ecc_free_point ecc_gen_privkey ecc_get_curve ecc_get_curve25519
ecc_is_key_valid ecc_is_pubkey_valid_full ecc_is_pubkey_valid_partial ecc_make_pub_key
ecc_point_is_zero ecc_point_mult_shamir gf128mul_4k_bbe gf128mul_4k_lle gf128mul_64k_bbe
gf128mul_bbe gf128mul_free_64k gf128mul_init_4k_bbe gf128mul_init_4k_lle gf128mul_init_64k_bbe
gf128mul_lle gf128mul_x8_ble ghash_final ghash_preparekey ghash_update hchacha_block
hchacha_block_arch hchacha_block_generic hkdf_expand hkdf_extract hmac_md5_init hmac_sha1_init
__hmac_sha256_init __hmac_sha512_init md5_init md5_zero_message_hash poly1305_core_blocks
poly1305_core_emit poly1305_core_setkey poly1305_final poly1305_final_arch
poly1305_final_generic poly1305_init poly1305_init_arch poly1305_init_generic poly1305_update
poly1305_update_arch poly1305_update_generic polyval_final polyval_mul_non4k polyval_preparekey
polyval_update polyval_update_non4k rsa_parse_priv_key rsa_parse_pub_key sha1_init_raw
sha1_transform sha1_zero_message_hash sha224_init sha224_zero_message_hash
sha256_finup_2x_is_optimized sha256_init sha256_zero_message_hash sha384_init
sha384_zero_message_hash sha512_init sha512_zero_message_hash sm3_block_generic
sm3_zero_message_hash sm4_avx_cbc_decrypt sm4_avx_cfb_decrypt sm4_avx_ctr_crypt
sm4_avx_ecb_decrypt sm4_avx_ecb_encrypt sm4_cbc_encrypt sm4_cfb_encrypt sm4_crypt_block
sm4_expandkey
""".split()

# Hooks that are inline functions since Linux 7.0, and one that ends with 7.4.
WITHOUT = "crypto_ahash_final crypto_shash_final crypto_shash_update crypto_rng_reset".split()


def observed():
    """The functions of the library that have a hook."""
    source = pathlib.Path(__file__).parents[2] / "crates/kryprobe-privilege/src/library_calls/functions.rs"
    table = source.read_text().split("pub(crate) const FUNCTIONS", 1)[1].split("\n];", 1)[0]
    names = set(re.findall(r'"(\w+)"', table))
    assert "sha256" in names, "the list of library functions has moved"
    return names


def hidden(binary):
    """Functions of the library that this kernel has, but not for KryProbe."""
    done = subprocess.run([binary, "report", "--duration", "1", "--json"], capture_output=True, text=True)
    start = json.loads(done.stdout.splitlines()[0])
    return start["library"]["functions_unavailable"]


def main(binary):
    with open("/proc/kallsyms", encoding="ascii") as symbols:
        names = {line.split()[2] for line in symbols}
    exported = {name.removeprefix("__ksymtab_") for name in names if name.startswith("__ksymtab_")}
    library = {name for name in exported if LIBRARY.match(name)}
    exported = {name for name in exported if name.startswith("crypto_")}
    assert exported and library, "no exported crypto functions are visible"
    new = sorted(name for name in exported - set(KNOWN) if not SETUP.match(name))
    new += sorted(library - set(NOT_OBSERVED) - observed())

    doctor = subprocess.run([binary, "doctor", "--json"], capture_output=True, text=True)
    rows = {row["name"]: row for row in json.loads(doctor.stdout)["probes"]}
    core, route = rows["kcrypto_core"], rows["kcrypto_route"]
    lost = [] if core["outcome"] == "pass" else [core["detail"]]
    missing = re.search(r"missing: ([a-z0-9_, ]*)", route["detail"])
    gone = set(missing.group(1).split(", ")) if missing else set()
    lost += sorted(gone - set(WITHOUT))
    lost += re.findall(r"(?:incompatible|darkened families): [^;)]*", route["detail"])
    lost += hidden(binary)

    for name in new:
        print("new in this kernel:", name)
    for name in lost:
        print("KryProbe cannot attach any more:", name)
    print(f"{len(exported | library)} functions, {len(new)} new, {len(lost)} hooks lost")
    return 1 if new or lost else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
