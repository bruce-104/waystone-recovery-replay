# Waystone P-U31 · Two signed regtest payments

Can a separate wallet restore the same two-leaf output and spend through the stateless leaf? This fixture gives it a byte-level target. It verifies **two saved payments** on separate copies of one synthetic regtest history. Neither payment spends the other.

## Replay

Use CPython 3.11 or later with a writable temporary directory. Tested with CPython 3.12.16 on Linux x86-64. Keep the original LF line endings. From this directory run

```sh
python3 -I -B replay.py --fetch-verifier
```

This makes one HTTPS GET for the [public SHRINCS reference](https://github.com/SHRINCS/shrincs-bip/blob/c0cccc61c02ab0973f7e33aa88db2a12091b5439/impl/shrincs.py). The script checks the length and SHA-256 before loading the exact source from a temporary directory. The request contains no fixture data. Only the standard library and this verifier are needed.

**Fully offline option.** With that exact file already available, run `python3 -I -B replay.py --verifier /path/to/shrincs.py`. Both modes require verifier SHA-256 `c52077fb67f1df92efee6bdbacecb6b286caf2c7f777543a455d9efe2d5010f4`. Check the three local file hashes with `sha256sum -c SHA256SUMS.txt` on Linux. Authenticate the manifest separately.

Expect `PASS A`, `PASS B` and `PASS saved regtest proofs`. A mismatch stops the check. No wallet, key generation, signing, node connection or mining occurs. No private material is required. Use only disposable synthetic data for any follow-up.

## What the bytes establish

The same 10,001-sat outpoint funds each alternative. Each transaction pays 9,001 sats to its own synthetic destination, leaving a 1,000-sat fee. Both weigh 6,246 WU (1,562 vB).

- Outpoint `5b9719b5c5b380fcbb791a86856c0df286351bfb0858321d6606837d11486437:0`
- P2MR script `5220e58b635e979c4039760acf7614992fa60c4f253196b052f1fedb5f057ecef134`
- Height 103 tip `692f5b13077c7b780bc19c40710de561c710f3def6023f0e53ea32fdc560f2d9`

`vectors.json` contains public keys, a stripped funding transaction with a one-sibling inclusion proof, headers and two payment records. Transaction and block identifiers use display order. Serialized bytes are in wire order. `unsigned_psbt` and `final_psbt` are standard Base64. The unsigned packet includes the witness UTXO. The wallet must reconstruct the recovery proof from the agreed policy. The final packet is a comparison result.

| Case | Signing digest | Final PSBT SHA-256 |
|---|---|---|
| A | `bae09c2b5923dccfbffd762c9c56d50e2d7ee9398db8ce619510821775f1ae27` | `a83f6888688cdbc2890bbd248ada8a1b7e57e172558e2ec28bcfe8e75fa180a8` |
| B | `5547aabff53c1efebb871a7ddfedcd70ebd286d417fa40836b9ea4f629d81e48` | `3649831f85f417f0c96c8b1051379d69fd8e6a1fb3359b6fa298bf76bce2610b` |

The checker reconstructs both scripts and the root, checks funding inclusion at height 102 and links the saved headers through height 103. It checks each 180-byte PSBT v2 request, each 6,053-byte final packet, the digest, the signature and the complete witness. It reconstructs the transaction and checks the txid, wtxid, weight, target, Merkle root and witness commitment of each alternative block 104. It does not establish chain selection, unspent status, the full block-validation rules or a wallet's ability to sign.

## Exact experimental profile

`lab-1/P-U31` uses two alternative `c2` leaves. Each script pushes a scheme byte and public key as one item, followed by `OP_CHECKSIG`. The P-521 leaf uses `02` and 66 key bytes. The recovery leaf uses `01` and 48 SHRINCS key bytes including the original stateful root. The control proof is `c3` followed by the P-521 leaf hash. The primary leaf remains independently available.

The historical recovery path used the unbalanced depth-31 profile at `m/360'/1'/0'/0'/0'`. The fixed spend uses ASCII `Waystone`, key version 1, DEFAULT, no annex, no code separator and a 5,777-byte stateless signature starting with `ff`, plus an explicit trailing `00`. These are local experimental choices. They establish no mainnet, consensus, general wallet compatibility or seed-only recovery claim.

## Where the receipts came from

Both supplied receipts came from purpose-built C++ test wallets with separate exact-payment approvals. Each used a synthetic role-specific recovery backup and the explicit policy without a P-521 secret or signing counter. Only the destination changed between the unsigned payments. The original experimental node accepted and mined each on separate regtest copies with Waystone active from height 1. For B the spent input, new output and block bytes were checked again after restart.

**A** also matched the final packet and transaction from a prior privately modified Gorilla signing run. **B** was signed by the C++ reference alone. B under A's existing approval was refused. An authenticated Gorilla signature with a separate B approval remains unverified. The private patch, wallet configuration, signing material and full chain are excluded. No unmodified second wallet has been shown to restore and sign this profile.

## Public source pins

Only the Python verifier runs in this replay. Other revisions identify the prior experiments.

| Role | Revision |
|---|---|
| SHRINCS Python verifier | [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip/tree/c0cccc61c02ab0973f7e33aa88db2a12091b5439) `c0cccc61c02ab0973f7e33aa88db2a12091b5439`, `impl/shrincs.py` |
| C++ reference foundation | [Sjors bitcoin](https://git.sprovoost.nl/npub1agt9lzaq36qkszgudec5v3txfadpxs8g72d657hw273k9sxw8zesxw7sef/bitcoin.git) `f2ddf712c712327ea86b3bb7316e6b223a0bd82e`, with a separate test CLI |
| Experimental validator | [rbitcoin provisional rules](https://github.com/rbitcoin-org/rbitcoin/blob/b1c2186c0a071b3e49f699b4c42b0a52fc3c4b86/docs/waystone.md) `b1c2186c0a071b3e49f699b4c42b0a52fc3c4b86` |
| Prior modified wallet base | [Gorilla 0.4.1](https://github.com/agustinkassis/gorilla-wallet/tree/6ebeb4c136be14883e9287f96f799e3749651e71) `6ebeb4c136be14883e9287f96f799e3749651e71`, Node 24.24.0, Prisma 7.10.0, `@scure/btc-signer` 2.4.1 |

No third-party implementation is vendored. The [specification](https://github.com/SHRINCS/shrincs-bip/blob/c0cccc61c02ab0973f7e33aa88db2a12091b5439/SHRINCS.md) states CC0-1.0 or MIT for the document. The separate Python file's redistribution terms were not confirmed. It retains its upstream warning and is suitable only for experiments.

[Waystone discussion](https://delvingbitcoin.org/t/waystone-bitcoin-cryptography-upgrade-proposal/3789) · [Question about restoration](https://delvingbitcoin.org/t/waystone-bitcoin-cryptography-upgrade-proposal/3789/32)
