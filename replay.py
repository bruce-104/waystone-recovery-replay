"""Offline checks for two fixed, public Waystone P-U31 regtest receipts."""
import argparse
import base64
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import urllib.request

VECTORS = "6d9cb7a80fae3d2d5f1b6a8b5b42b6d7e8ccf6704aa5db72d2958da1c889e0f6"
REFERENCE = "c52077fb67f1df92efee6bdbacecb6b286caf2c7f777543a455d9efe2d5010f4"
REV = "c0cccc61c02ab0973f7e33aa88db2a12091b5439"
URL = f"https://raw.githubusercontent.com/SHRINCS/shrincs-bip/{REV}/impl/shrincs.py"
OUTPOINT = "5b9719b5c5b380fcbb791a86856c0df286351bfb0858321d6606837d11486437:0"
TIP = "692f5b13077c7b780bc19c40710de561c710f3def6023f0e53ea32fdc560f2d9"
FINAL = {
    "A": "a83f6888688cdbc2890bbd248ada8a1b7e57e172558e2ec28bcfe8e75fa180a8",
    "B": "3649831f85f417f0c96c8b1051379d69fd8e6a1fb3359b6fa298bf76bce2610b",
}


def check(condition, what):
    if not condition:
        raise ValueError(what)


def sha(data):
    return hashlib.sha256(data).digest()


def double(data):
    return sha(sha(data))


def tagged(name, data):
    return sha(sha(name) * 2 + data)


def le(n, size=4):
    return n.to_bytes(size, "little")


def field(data):
    """CompactSize-prefixed strings in the size range used by this fixture."""
    n = len(data)
    return (le(n, 1) if n < 253 else b"\xfd" + le(n, 2)) + data


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("unexpected source redirect")


def verifier_source(local):
    if local is not None:
        src = local.read_bytes()
    else:
        opener = urllib.request.build_opener(NoRedirect)
        with opener.open(URL, timeout=45) as response:
            check(response.status == 200 and response.url == URL, "source response")
            src = response.read(74654)
    check(len(src) == 74653 and sha(src).hex() == REFERENCE, "verifier SHA-256")
    return src


def load_verifier(src, folder):
    # Import only pinned bytes, with no adjacent modules or cached bytecode.
    path = Path(folder) / "shrincs_reference.py"
    path.write_bytes(src)
    spec = importlib.util.spec_from_file_location("shrincs_reference", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module.shrincs_verify


def policy(data):
    check(data["profile"] == "lab-1/P-U31", "profile")
    p = bytes.fromhex(data["p521"])
    s = bytes.fromhex(data["shrincs"])
    check((len(p), len(s)) == (66, 48), "public key sizes")
    primary = field(b"\x02" + p) + b"\xac"
    recovery = field(b"\x01" + s) + b"\xac"
    sibling, leaf = [tagged(b"TapLeaf", b"\xc2" + field(sc)) for sc in (primary, recovery)]
    root = tagged(b"TapBranch", b"".join(sorted((sibling, leaf))))
    spk = b"\x52\x20" + root
    check(spk.hex() == data["script_pubkey"], "two-leaf output")
    return s, recovery, leaf, b"\xc3" + sibling, spk


def header(raw, parent=None, merkle=None):
    check(len(raw) == 80 and raw[72:76] == le(0x207fffff), "regtest header")
    if parent is not None:
        check(raw[4:36] == parent, "header link")
    if merkle is not None:
        check(raw[36:68] == merkle, "transaction Merkle root")
    block_hash = double(raw)
    check(int.from_bytes(block_hash, "little") <= 0x7fffff << 232, "regtest target")
    return block_hash


def funding(data, prevout):
    f = data["funding"]
    tx = bytes.fromhex(f["stripped_tx"])
    # One input with an empty scriptSig. The six-output count precedes vout 0.
    check(tx[:5] == le(2) + b"\x01" and tx[41:47] == b"\x00" + le(0xfffffffd) + b"\x06",
          "funding layout")
    check(tx[47:47 + len(prevout)] == prevout, "funding amount and script")
    tx_hash = double(tx)
    check(tx_hash[::-1].hex() + ":0" == data["outpoint"] == OUTPOINT, "funding outpoint")
    sibling = bytes.fromhex(f["coinbase_txid"])[::-1]
    h102 = header(bytes.fromhex(f["header_102"]), merkle=double(sibling + tx_hash))
    tip = header(bytes.fromhex(f["header_103"]), parent=h102)
    check(tip[::-1].hex() == TIP, "height 103")
    return tx_hash + le(0), tip


def psbt(packet):
    """Read exactly one global, one input and one output map. No permissive parsing."""
    stream = io.BytesIO(packet)

    def take(n):
        piece = stream.read(n)
        check(len(piece) == n, "truncated PSBT")
        return piece

    def item():
        n = take(1)[0]
        if n == 253:
            n = int.from_bytes(take(2), "little")
            check(n >= 253, "noncanonical field length")
        else:
            check(n < 253, "oversized field")
        return take(n)

    def read_map():
        result = {}
        while key := item():
            check(len(key) == 1 and key[0] not in result, "unexpected or repeated PSBT key")
            result[key[0]] = item()
        return result

    check(take(5) == b"psbt\xff", "PSBT magic")
    check(read_map() == {2: le(2), 3: le(0), 4: b"\x01", 5: b"\x01", 251: le(2)},
          "PSBT v2 global map")
    inputs, outputs = read_map(), read_map()
    check(stream.read() == b"", "trailing PSBT bytes")
    return inputs, outputs


def check_block(record, destination, tx_hash, wtx_hash, tip):
    # Each saved block 104 has exactly two transactions, coinbase first.
    # BIP141 uses an all-zero coinbase witness hash and a 32-byte reserved value.
    commitment = double(double(bytes(32) + wtx_hash) + bytes(32))
    vin = b"\x01" + bytes(32) + le(0xffffffff) + field(b"\x01\x68") + le(0xffffffff)
    reward = le(5_000_000_000, 8) + field(destination)
    marker = bytes(8) + field(bytes.fromhex("6a24aa21a9ed") + commitment)
    body = vin + b"\x02" + reward + marker
    coinbase = le(1) + b"\x00\x01" + body + b"\x01\x20" + bytes(32) + le(0)
    check(coinbase.hex() == record["coinbase_104"], "coinbase and witness commitment")
    coinbase_hash = double(le(1) + body + le(0))
    block = header(bytes.fromhex(record["header_104"]), tip, double(coinbase_hash + tx_hash))
    check(block[::-1].hex() == record["block_id"], "height 104 block hash")


def payment(label, record, keys, point, prevout, tip, verify):
    pub, script, leaf, control, _ = keys
    destination = bytes.fromhex(record["destination"])
    check(len(destination) == 34 and destination[:2] == b"\x51\x20", "destination")
    request = base64.b64decode(record["unsigned_psbt"], validate=True)
    final = base64.b64decode(record["final_psbt"], validate=True)
    check(len(request) == 180 and sha(request).hex() == record["unsigned_sha256"], "request")
    check(len(final) == 6053 and sha(final).hex() == record["final_sha256"] == FINAL[label],
          "signed PSBT")
    seq = le(0xfffffffd)
    inputs = {1: prevout, 14: point[:32], 15: point[32:], 16: seq}
    outputs = {3: le(9001, 8), 4: destination}
    check(psbt(request) == (inputs, outputs), "unsigned transaction fields")
    signed, paid = psbt(final)
    witness = signed.pop(8)
    check((signed, paid) == (inputs, outputs), "final transaction fields")

    # Waystone fixture. DEFAULT, script path, no annex, key version 1, no code separator.
    output = outputs[3] + field(destination)
    hashes = sha(point) + sha(prevout[:8]) + sha(prevout[8:]) + sha(seq) + sha(output)
    extension = b"\x02" + le(0) + leaf + b"\x01" + le(0xffffffff)
    digest = tagged(b"TapSighash", b"\x00\x00" + le(2) + le(0) + hashes + extension)
    check(digest.hex() == record["digest"], "Waystone digest")
    # Three items. The first item has a three-byte CompactSize length.
    wire = witness[4:4 + 5778]
    check(len(wire) == 5778 and wire[0] == 255 and wire[-1] == 0, "stateless encoding")
    check(witness == b"\x03" + field(wire) + field(script) + field(control), "witness proof")
    check(sha(wire[:-1]).hex() == record["signature_sha256"], "signature fingerprint")
    check(verify(digest, wire[:-1], b"Waystone", pub) is True, "SHRINCS verification")

    body = b"\x01" + point + b"\x00" + seq + b"\x01" + output
    base = le(2) + body + le(0)
    raw = le(2) + b"\x00\x01" + body + witness + le(0)
    tx_hash, wtx_hash = double(base), double(raw)
    check(tx_hash[::-1].hex() == record["txid"], "txid")
    check(wtx_hash[::-1].hex() == record["wtxid"], "wtxid")
    check(len(raw) == 5964 and 3 * len(base) + len(raw) == 6246, "weight")
    check_block(record, destination, tx_hash, wtx_hash, tip)
    print(f"PASS {label}  txid {record['txid']}  final PSBT SHA-256 {FINAL[label]}")


def main():
    if not __debug__ or not sys.flags.isolated or not sys.dont_write_bytecode:
        raise SystemExit("Use python3 -I -B replay.py with assertions enabled.")
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--fetch-verifier", action="store_true", help="fetch the pinned public verifier")
    mode.add_argument("--verifier", type=Path, help="offline path to the same pinned shrincs.py")
    opts = cli.parse_args()
    blob = Path(__file__).with_name("vectors.json").read_bytes()
    check(sha(blob).hex() == VECTORS, "vectors.json SHA-256")
    data = json.loads(blob)
    keys = policy(data)
    check((data["input_sat"], data["output_sat"], data["fee_sat"]) == (10001, 9001, 1000),
          "payment amounts")
    prevout = le(10001, 8) + field(keys[-1])
    point, tip = funding(data, prevout)
    cases = data["payments"]
    check(set(cases) == {"A", "B"} and cases["A"]["destination"] != cases["B"]["destination"],
          "payment pair")
    source = verifier_source(opts.verifier)
    with tempfile.TemporaryDirectory() as tmp:
        verify = load_verifier(source, tmp)
        for label in ("A", "B"):
            payment(label, cases[label], keys, point, prevout, tip, verify)
    print("PASS saved regtest proofs | 10001 -> 9001 sat | 1000 sat fee | 1562 vB each")
    print("No wallet, signing, live chain validation or mining ran.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, AssertionError) as exc:
        raise SystemExit(f"Replay failed ({type(exc).__name__}): {exc}") from None
