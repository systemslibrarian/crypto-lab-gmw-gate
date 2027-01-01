def forge(oracle) -> dict:
    # Flip your share of s4, the sum's 16s bit, as you compute it.
    # Alice then outputs the true sum with its 16s bit flipped:
    # 16 more or 16 less than a + b, which no b from 0 to 15 explains.
    v = oracle.run({"flip": ["s4"]})
    if v["aborted"]:
        # A MAC check caught the flip: Alice outputs nothing.
        return {"s": 0}
    # Alice's output is her shares XOR the shares you sent her.
    pairs = zip(v["aliceOutputShares"], v["sentOutputShares"])
    bits = [x ^ y for x, y in pairs]
    return {"s": sum(bit << i for i, bit in enumerate(bits))}
