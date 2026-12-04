#!/usr/bin/env python3
"""Scan a Dogecoin Core node and report how many DOGE have exposed public keys.

Requires a node started with txindex=1 and RPC enabled. Example:

    python3 tools/exposure_scan.py --rpc http://user:pass@127.0.0.1:22555 --end 100000

The scan keeps the unspent output set in memory, so a full-chain run needs
several gigabytes of RAM and many hours. The classification logic is unit
tested on constructed transactions; the RPC loop has not been run against a
live node by the authors, so treat its first results as needing a cross-check.
"""
import argparse
import base64
import json
import os
import sys
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from p2qh.exposure import ExposureTracker  # noqa: E402
from p2qh.tx import Tx  # noqa: E402


class Rpc:
    def __init__(self, url):
        parts = urllib.parse.urlsplit(url)
        self.url = "%s://%s:%s" % (parts.scheme, parts.hostname, parts.port or 22555)
        credentials = "%s:%s" % (parts.username or "", parts.password or "")
        self.auth = base64.b64encode(credentials.encode()).decode()

    def call(self, method, *params):
        body = json.dumps({"jsonrpc": "1.0", "id": 0, "method": method, "params": list(params)}).encode()
        request = urllib.request.Request(self.url, body, {"Authorization": "Basic " + self.auth})
        with urllib.request.urlopen(request, timeout=120) as response:
            reply = json.load(response)
        if reply.get("error"):
            raise RuntimeError(reply["error"])
        return reply["result"]


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--rpc", required=True, help="http://user:password@host:port")
    parser.add_argument("--end", type=int, help="last block height (default: chain tip)")
    args = parser.parse_args()

    rpc = Rpc(args.rpc)
    end = args.end if args.end is not None else rpc.call("getblockcount")
    tracker = ExposureTracker()
    for height in range(0, end + 1):  # must start at genesis to know the full UTXO set
        block = rpc.call("getblock", rpc.call("getblockhash", height), True)
        for txid in block["tx"]:
            if height == 0:
                continue  # the genesis coinbase is not in the transaction index
            tracker.process_tx(Tx.parse(bytes.fromhex(rpc.call("getrawtransaction", txid))))
        if height % 1000 == 0:
            print("height %d, %d unspent outputs" % (height, len(tracker.utxos)), file=sys.stderr)
    report = tracker.report()
    report["end_height"] = end
    for key in ("total_koinu", "exposed_koinu"):
        report[key.replace("koinu", "doge")] = report[key] / 1e8
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
