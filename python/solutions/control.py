def forge(oracle) -> dict:
    # Control: follow the protocol. Alice outputs the honest sum a + b,
    # which your own input b explains -- so this never wins.
    v = oracle.run({"flip": []})
    if v["aborted"]:
        return {"s": 0}
    pairs = zip(v["aliceOutputShares"], v["sentOutputShares"])
    bits = [x ^ y for x, y in pairs]
    return {"s": sum(bit << i for i, bit in enumerate(bits))}
