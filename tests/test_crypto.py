"""Known-answer tests for the sidecar's crypto primitives.

Vectors are cited at the assertion: published standard vectors first, then
values from an independent implementation (python bip_utils 2.14.1, and
ed25519-hd-key 1.3.x for Solana). Nothing here is checked only against itself.
"""

import hashlib
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sidecar"))

import uol_audit
import uol_crypto as c

MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
HARDHAT = "test test test test test test test test test test test junk"


class Hashes(unittest.TestCase):
    def test_keccak256_empty(self):
        self.assertEqual(
            c.keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )

    def test_keccak256_abc(self):
        self.assertEqual(
            c.keccak256(b"abc").hex(),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
        )

    def test_ripemd160_abc(self):
        # RIPEMD-160 reference vector
        self.assertEqual(c.ripemd160(b"abc").hex(), "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc")

    def test_hash160_known_value(self):
        # hash160 of the compressed generator pubkey (well-known)
        self.assertEqual(
            c.hash160(c.pubkey_compressed((1).to_bytes(32, "big"))).hex(),
            "751e76e8199196d454941c45d1b3a323f1433bd6",
        )


class Base58Bech32(unittest.TestCase):
    def test_base58_roundtrip(self):
        for payload in (b"\x00\x01\x02", b"\xff" * 32, b"\x00\x00\x07"):
            self.assertEqual(c.b58decode(c.b58encode(payload)), payload)

    def test_bech32_p2wpkh_vector(self):
        # BIP-173 example: P2WPKH for pubkey 0279BE...F81798 on bc
        pub = bytes.fromhex("0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798")
        self.assertEqual(c.bech32_encode("bc", 0, c.hash160(pub)), "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")

    def test_eip55(self):
        self.assertEqual(
            c.eip55("f39fd6e51aad88f6f4ce6ab8827279cfffb92266"),
            "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
        )


class Bip39(unittest.TestCase):
    def test_trezor_vector_passphrase(self):
        # BIP-39 reference vector (Trezor test vectors, passphrase "TREZOR")
        self.assertEqual(
            c.mnemonic_to_seed(MNEMONIC, "TREZOR").hex(),
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553"
            "1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
        )

    def test_checksum_rejects_typo(self):
        self.assertTrue(c.validate_mnemonic(MNEMONIC))
        bad = MNEMONIC.replace("about", "abandon")
        self.assertFalse(c.validate_mnemonic(bad))

    def test_word_counts(self):
        for words in (12, 15, 18, 21, 24):
            m = c.generate_mnemonic(words, {"kind": "hardware"})
            self.assertEqual(len(m.split()), words)
            self.assertTrue(c.validate_mnemonic(m), m)

    def test_entropy_roundtrip(self):
        entropy = bytes(range(16))
        m = c.entropy_to_mnemonic(entropy)
        self.assertEqual(len(m.split()), 12)
        self.assertTrue(c.validate_mnemonic(m))


class Bip32(unittest.TestCase):
    SEED = bytes.fromhex("000102030405060708090a0b0c0d0e0f")

    def test_master_vector1(self):
        # BIP-32 test vector 1
        key, chain = c.bip32_master(self.SEED)
        self.assertEqual(key.hex(), "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35")
        self.assertEqual(chain.hex(), "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508")

    def test_path_vectors(self):
        expected = {
            "m/0'": "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea",
            "m/0'/1": "3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368",
            "m/0'/1/2'": "cbce0d719ecf7431d88e6a89fa1483e02e35092af60c042b1df2ff59fa424dca",
            "m/0'/1/2'/2": "0f479245fb19a38a1954c5c7c0ebab2f9bdfd96a17563ef28a6a4b1a2a764ef4",
            "m/0'/1/2'/2/1000000000": "471b76e389e528d6de6d816857e012c5455051cad6660850e58372a6c3e6e7c8",
        }
        for path, key in expected.items():
            got, _ = c.bip32_derive(self.SEED, path)
            self.assertEqual(got.hex(), key, path)

    def test_parse_path_forms(self):
        self.assertEqual(c.parse_path("m/44'/60'/0'/0/0"), [0x8000002C, 0x8000003C, 0x80000000, 0, 0])
        self.assertEqual(c.parse_path("m"), [])
        with self.assertRaises(ValueError):
            c.parse_path("m/x")


class Slip10(unittest.TestCase):
    def test_vector1(self):
        # SLIP-0010 ed25519 test vector 1 (seed 000102...0f, path m/0')
        key, chain = c.slip10_derive(bytes.fromhex("000102030405060708090a0b0c0d0e0f"), "m/0'")
        self.assertEqual(chain.hex(), "8b59aa11380b624e81507a27fedda59fea6d0b779a778918a2fd3590e16e9c69")
        self.assertEqual(key.hex(), "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3")
        self.assertEqual(
            c.ed25519_pubkey(key).hex(),
            "8c8a13df77a28f3445213a0f432fde644acaa215fc72dcdf300d5efaa85d350c",
        )

    def test_rejects_non_hardened(self):
        key, chain = c.slip10_master(b"\x01" * 32)
        with self.assertRaises(ValueError):
            c.slip10_ckd(key, chain, 0)


class Addresses(unittest.TestCase):
    def test_bip84_vector(self):
        # BIP-84 test vector: mnemonic abandon...about, m/84'/0'/0'/0/0
        self.assertEqual(c.derive_account(MNEMONIC, "btc-mainnet")["address"], "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")

    def test_eth_hardhat_vector(self):
        # value produced by bip_utils 2.14.1 (Bip44Coins.ETHEREUM) for this mnemonic
        self.assertEqual(
            c.derive_account(HARDHAT, "eth-devnet")["address"], "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
        )

    def test_evm_chains_share_an_account(self):
        addrs = {c.derive_account(HARDHAT, ch)["address"] for ch in ("eth-devnet", "bnb-mainnet", "polygon-mainnet")}
        self.assertEqual(len(addrs), 1)

    def test_solana_matches_ecosystem_implementation(self):
        # value produced by ed25519-hd-key + tweetnacl (the convention Phantom and
        # solana-cli follow), not by bip_utils, whose Solana preset differs
        self.assertEqual(
            c.derive_account(HARDHAT, "sol-devnet")["address"], "oeYf6KAJkLYhBuR8CiGc6L4D4Xtfepr85fuDgA9kq96"
        )

    def test_paths_are_the_documented_ones(self):
        self.assertEqual(c.derive_account(HARDHAT, "btc-mainnet")["path"], "m/84'/0'/0'/0/0")
        self.assertEqual(c.derive_account(HARDHAT, "eth-devnet")["path"], "m/44'/60'/0'/0/0")
        self.assertEqual(c.derive_account(HARDHAT, "sol-devnet")["path"], "m/44'/501'/0'/0'")

    def test_test_networks_use_coin_type_one(self):
        # SLIP-44 coin type 1' on every UTXO test network (deviations section 125)
        for chain in ("btc-testnet", "btc-regtest", "ltc-testnet", "ltc-regtest"):
            self.assertEqual(c.derive_account(MNEMONIC, chain)["path"], "m/84'/1'/0'/0/0", chain)
        for chain in ("doge-testnet", "doge-regtest"):
            self.assertEqual(c.derive_account(MNEMONIC, chain)["path"], "m/44'/1'/0'/0/0", chain)
        # the vector Bitcoin Core and Electrum give for abandon ... about at m/84'/1'/0'/0/0
        self.assertEqual(c.derive_account(MNEMONIC, "btc-testnet")["address"],
                         "tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl")
        self.assertEqual(c.derive_account(MNEMONIC, "btc-regtest")["address"],
                         "bcrt1q6rz28mcfaxtmd6v789l9rrlrusdprr9pz3cppk")
        # EVM and Solana test networks keep their wallets' coin types
        self.assertEqual(c.derive_account(MNEMONIC, "eth-sepolia")["path"], "m/44'/60'/0'/0/0")
        self.assertEqual(c.derive_account(MNEMONIC, "sol-devnet")["path"], "m/44'/501'/0'/0'")
        # an old address stays reachable with its path
        self.assertEqual(c.derive_account(MNEMONIC, "btc-regtest", "m/84'/0'/0'/0/0")["address"],
                         "bcrt1qcr8te4kr609gcawutmrza0j4xv80jy8zeqchgx")

    def test_unknown_chain_and_bad_mnemonic(self):
        with self.assertRaises(ValueError):
            c.derive_account(HARDHAT, "shiba")
        with self.assertRaises(ValueError):
            c.derive_account("abandon " * 12, "eth-devnet")


class Signing(unittest.TestCase):
    def _decompress(self, pub: bytes):
        p = c.P_SECP
        x = int.from_bytes(pub[1:], "big")
        alpha = (pow(x, 3, p) + 7) % p
        beta = pow(alpha, (p + 1) // 4, p)
        y = beta if (beta % 2) == (pub[0] - 2) else p - beta
        return (x, y)

    def _verify(self, pub: bytes, digest: bytes, sig: bytes) -> bool:
        r = int.from_bytes(sig[:32], "big")
        s = int.from_bytes(sig[32:], "big")
        if not (1 <= r < c.N_SECP and 1 <= s < c.N_SECP):
            return False
        q = self._decompress(pub)
        z = int.from_bytes(digest, "big") % c.N_SECP
        w = c._inv(s, c.N_SECP)
        u1 = (z * w) % c.N_SECP
        u2 = (r * w) % c.N_SECP
        point = c.point_add(c.point_mul(u1), c.point_mul(u2, q))
        return point is not None and point[0] % c.N_SECP == r

    def test_ecdsa_signature_verifies(self):
        priv, _ = c.bip32_derive(c.mnemonic_to_seed(HARDHAT), "m/44'/60'/0'/0/0")
        digest = c.sha256(b"hello uol")
        sig = c.ecdsa_sign_secp256k1(priv, digest)
        self.assertTrue(self._verify(c.pubkey_compressed(priv), digest, sig))

    def test_signature_is_deterministic_and_low_s(self):
        priv, _ = c.bip32_derive(c.mnemonic_to_seed(HARDHAT), "m/44'/60'/0'/0/0")
        digest = c.sha256(b"same payload")
        a = c.ecdsa_sign_secp256k1(priv, digest)
        b = c.ecdsa_sign_secp256k1(priv, digest)
        self.assertEqual(a, b, "RFC 6979 must be deterministic")
        s = int.from_bytes(a[32:], "big")
        self.assertLessEqual(s, c.N_SECP // 2)

    def test_different_payloads_differ(self):
        priv, _ = c.bip32_derive(c.mnemonic_to_seed(HARDHAT), "m/44'/60'/0'/0/0")
        a = c.ecdsa_sign_secp256k1(priv, c.sha256(b"one"))
        b = c.ecdsa_sign_secp256k1(priv, c.sha256(b"two"))
        self.assertNotEqual(a, b)

    def test_ed25519_signature_verifies(self):
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        # RFC 8032 test vector 1
        self.assertEqual(
            c.ed25519_pubkey(seed).hex(),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        msg = b""
        sig = c.ed25519_sign(seed, msg)
        self.assertEqual(
            sig.hex(),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )

    def test_sign_payload_shape(self):
        import uol_message
        out = uol_message.sign(HARDHAT, "eth-devnet", "deadbeef")
        self.assertEqual(out["scheme"], "eip191-personal-sign")
        self.assertEqual(out["address"], "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266")
        self.assertEqual(len(out["signature"]), 132)


class Audit(unittest.TestCase):
    def test_secp256k1(self):
        r = uol_audit.audit("secp256k1")
        self.assertEqual(r["field_bits"], 256)
        self.assertEqual(r["order_bits"], 256)
        self.assertEqual(r["cofactor"], 1)
        self.assertTrue(r["prime_field"] and r["prime_order"])
        self.assertIsNone(r["embedding_degree_le_64"])
        self.assertEqual(r["security_bits_rho"], 128.0)

    def test_ed25519_cofactor_is_reported(self):
        r = uol_audit.audit("ed25519")
        self.assertEqual(r["cofactor"], 8)
        self.assertTrue(any("cofactor" in n for n in r["notes"]))

    def test_audit_states_what_it_did_not_check(self):
        r = uol_audit.audit("p256")
        self.assertIn("implementation constant-timeness", r["not_evaluated"])

    def test_unknown_curve(self):
        with self.assertRaises(ValueError):
            uol_audit.audit("curve448")


class Primality(unittest.TestCase):
    def test_miller_rabin(self):
        self.assertTrue(uol_audit._is_probable_prime(c.P_SECP))
        self.assertTrue(uol_audit._is_probable_prime(c.N_SECP))
        self.assertFalse(uol_audit._is_probable_prime(c.P_SECP * 3))
        self.assertFalse(uol_audit._is_probable_prime(1))


if __name__ == "__main__":
    unittest.main()


class Entropy(unittest.TestCase):
    def test_no_source_is_refused(self):
        with self.assertRaises(c.UolEntropyError):
            c.generate_mnemonic(12)

    def test_deterministic_is_reproducible_and_needs_test_only(self):
        src = {"kind": "deterministic", "arg": "seed", "test_only": True}
        self.assertEqual(c.generate_mnemonic(12, src), c.generate_mnemonic(12, src))
        with self.assertRaises(c.UolEntropyError):
            c.generate_mnemonic(12, {"kind": "deterministic", "arg": "seed", "test_only": False})

    def test_seed_file(self):
        import tempfile
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(b"x" * 64)
            path = fh.name
        try:
            m = c.generate_mnemonic(24, {"kind": "seed_file", "arg": path})
            self.assertEqual(len(m.split()), 24)
            self.assertTrue(c.validate_mnemonic(m))
            with self.assertRaises(c.UolEntropyError):
                c.generate_mnemonic(12, {"kind": "seed_file", "arg": "/nonexistent/seed"})
        finally:
            os.unlink(path)

    def test_hardware_source_produces_distinct_phrases(self):
        a = c.generate_mnemonic(12, {"kind": "hardware"})
        b = c.generate_mnemonic(12, {"kind": "hardware"})
        self.assertNotEqual(a, b)


class ChainSet(unittest.TestCase):
    """Every chain the explorer supports must derive, and the two new address
    families are checked against bip_utils 2.14.1, not against themselves."""

    CHAINS = ["btc-mainnet", "ltc-mainnet", "doge-mainnet", "eth-devnet", "bnb-mainnet", "polygon-mainnet", "arbitrum-mainnet", "optimism-mainnet", "base-mainnet", "avalanche-mainnet", "sol-devnet"]

    def test_every_chain_derives(self):
        seen = {}
        for chain in self.CHAINS:
            acct = c.derive_account(HARDHAT, chain)
            self.assertTrue(acct["address"], chain)
            seen[chain] = acct["address"]
        # the EVM family shares one account, by design
        self.assertEqual(len({seen[c] for c in ["eth-devnet", "bnb-mainnet", "polygon-mainnet", "arbitrum-mainnet", "optimism-mainnet", "base-mainnet", "avalanche-mainnet"]}), 1)

    def test_litecoin_matches_bip84_vector(self):
        self.assertEqual(
            c.derive_account(HARDHAT, "ltc-mainnet")["address"], "ltc1q9kptqash0ft2jf6vrpwgj0c3lwldx6akpmw5t8"
        )
        self.assertEqual(c.derive_account(HARDHAT, "ltc-mainnet")["path"], "m/84'/2'/0'/0/0")

    def test_dogecoin_matches_bip44_vector(self):
        self.assertEqual(c.derive_account(HARDHAT, "doge-mainnet")["address"], "DT6SkrdLDPUAhjV8gbEJFouEMM9vZx686g")
        self.assertEqual(c.derive_account(HARDHAT, "doge-mainnet")["path"], "m/44'/3'/0'/0/0")

    def test_aliases_resolve(self):
        self.assertEqual(c.normalize_chain("litecoin"), "ltc-mainnet")
        self.assertEqual(c.normalize_chain("dogecoin"), "doge-mainnet")
        self.assertEqual(c.normalize_chain("avax"), "avalanche-mainnet")
