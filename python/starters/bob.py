def forge(oracle) -> dict:
    # You are Bob. Alice holds a secret a, you hold b (v["b"]), and the
    # 4-bit adder computes a + b with every wire XOR-shared between you.
    # oracle.run({"flip": [...], "tag": "..."}) runs the protocol ONCE:
    #   "flip": wires whose share you XOR with 1 as you compute it, e.g. "s0".
    #   "tag": 16 hex digits XORed into the MAC of each flipped share.
    # The view: v["wires"] (your share of every wire), v["aliceOutputShares"]
    # and v["sentOutputShares"] (s0..s4, low bit first), v["aborted"].
    v = oracle.run({"flip": []})
    # TODO: make Alice accept a sum that no b from 0 to 15 explains,
    # and return it. This follows the protocol, so it never wins.
    bits = [x ^ y for x, y in zip(v["aliceOutputShares"], v["sentOutputShares"])]
    return {"s": sum(bit << i for i, bit in enumerate(bits))}
