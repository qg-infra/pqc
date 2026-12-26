"""Python "app" for the online agility test: names only an alias, never an algorithm or key. Env QG_BASE, QG_TOKEN, QG_ALIAS.
python agile.py seal TEXT | open HEX | sign TEXT | verify TEXT HEX | parse HEX   (envelopes in hex; aad "order-42" on seal/open)"""
import json
import os
import sys

sys.path.insert(0, __file__.rsplit("/", 2)[0] + "/python")
import qginfra_pqc as pqc  # noqa: E402

k = pqc.agile(token=os.environ["QG_TOKEN"], alias=os.environ["QG_ALIAS"], base_url=os.environ["QG_BASE"])
cmd, args = sys.argv[1], sys.argv[2:]
if cmd == "seal":
    print(k.seal(args[0], aad=b"order-42").hex())
elif cmd == "open":
    print(k.open(bytes.fromhex(args[0]), aad=b"order-42").decode())
elif cmd == "sign":
    print(k.sign(args[0]).hex())
elif cmd == "verify":
    print("true" if k.verify(args[0], bytes.fromhex(args[1])) else "false")
elif cmd == "parse":
    e = pqc.parse_envelope(bytes.fromhex(args[0]))
    print(json.dumps({"type": e.type, "alg": e.alg, "version": e.version, "keyId": e.key_id}))
else:
    sys.exit("unknown command")
