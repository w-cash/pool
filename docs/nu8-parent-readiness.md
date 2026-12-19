# NU8 parent readiness

The gateway validates both the current Zcash branch and the next-block branch before opening public listeners. Zcash NU8 activates at Mainnet height 3,685,000 with branch ID `42e13092`. A NU7-only readiness schedule therefore rejects an otherwise synchronized NU8 parent.

The private read-only authority schedule now selects:

| Zcash height | Expected branch |
| --- | --- |
| Before 3,543,405 | Existing NU6.3 branch `37a5165b` |
| 3,543,405 through 3,684,999 | NU7 branch `77190ad9` |
| From 3,685,000 | NU8 branch `42e13092` |

Current and next heights are checked independently, including across either activation boundary and a reorg. Existing chain name, exact genesis, synchronized headers, direct-tip identity, overflow and non-Mainnet checks remain in place. The schedule is used only by `NodePayoutAuthority::verified_tip` for Mainnet Zcash authority observations. The gateway's probe-only boundary uses those observations for its existing two-chain job binding.

The canonical schedule and branch ID match upstream Zebra 8.0.1, commit `ffb797028f9559fe330ee87f40d23068174cd834`:

- [Mainnet NU8 height](https://github.com/ZcashFoundation/zebra/blob/ffb797028f9559fe330ee87f40d23068174cd834/zebra-chain/src/parameters/constants.rs#L109-L112), citing [ZIP 280 revision 770ef543](https://github.com/zcash/zips/blob/770ef5430d617ad78e7fca80e83a396a0445bc5f/zips/zip-0280.md#L104-L110).
- [NU8 branch ID](https://github.com/ZcashFoundation/zebra/blob/ffb797028f9559fe330ee87f40d23068174cd834/zebra-chain/src/parameters/network_upgrade.rs#L249-L252).

Automatic payouts remain WEC-only. `parse_automatic_payout` rejects ZEC-only or combined automatic chain configurations; `build_payout_services` independently enforces WEC-only composition. ZEC signing and wallet behavior, signer journals, payout destinations, reserves and transaction creation are unchanged. The added configuration regression explicitly exercises both rejected ZEC configurations.

This change does not change the backend protocol, public Stratum framing, opaque job IDs, receipts, event variants, journal versions or PostgreSQL schema. It does not require a PostgreSQL migration. The NU8 backend continues using `wcash-pool-protocol` revision `2925597d1af8b7b9c7edfc67c0d822a15ffd01f3`; the gateway base `de3e26567e576a79fbfb863c04dc7ef7abbc37cf` has identical protocol sources. Parent coinbase/transaction versions remain backend concerns; the gateway receives the existing 108-byte header input, targets and metadata.

Focused Linux validation (one job, existing qualified toolchain):

```sh
cargo +1.100.0 test --release --locked --offline --jobs 1 \
  --target x86_64-unknown-linux-gnu -p wcash-poold --bin wcash-poold -- \
  live_payout::tests::mainnet_zcash_ \
  config::tests::mainnet_accepts_explicit_wcash_only_automatic_payout \
  --test-threads=1
```

The existing NU7 tests and the new NU8 boundary, invalid-domain and reorg tests must all pass. Scripted RPCs contain only chain info, genesis and direct-tip reads; wallet, transaction and submission calls are not available to these readiness tests. Qualification still requires the normal isolated Linux release build and a bounded deployment preflight against the qualified parent. No node deployment, wallet action, migration or service change is authorized by these tests.
