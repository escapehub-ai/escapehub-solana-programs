# EscapeHub Solana programs

The source of the three EscapeHub programs deployed on Solana mainnet, with
everything needed to rebuild their exact deployed binaries.

| Program      | Library        | Program id                                     |
|--------------|----------------|------------------------------------------------|
| Escape Curve | `escape_curve` | `EscapeCu75SSPg24kyh7R6NvwgMUT8QEpCLY6kKHYCeD` |
| Escape Fee   | `escape_fee`   | `EscapeFezQneK4bXRhcaBW19qQNj2xLJpaJX9pouM6C1` |
| EscapeSwap   | `escape_swap`  | `EscapeSwCMQocQoabyGaXDyN1BmhCR6orUV7kmxFRmY` |

Escape Curve is the bonding curve every coin launches on. Escape Fee routes the
creator fees (Cashback and Sharing). EscapeSwap is the constant-product pool a
coin trades in after it graduates from its curve.

## Reproducing the deployed binaries

The binaries are built with [`solana-verify`](https://github.com/Ellipsis-Labs/solana-verifiable-build)
0.5.2 in the Docker image
`solanafoundation/solana-verifiable-build@sha256:6c73adc767ee7ff212f2532d4695472b12f3d4ac20aea3db22b89d8c614dac50`
(Solana 4.0.1, the version `Cargo.toml` names under `[workspace.metadata.cli]`),
with the `mainnet` cargo feature. EscapeSwap is built for SBPF v3
(`--arch v3`); Escape Curve and Escape Fee use the default target:

```bash
IMAGE=solanafoundation/solana-verifiable-build@sha256:6c73adc767ee7ff212f2532d4695472b12f3d4ac20aea3db22b89d8c614dac50
for lib in escape_fee escape_curve; do
  solana-verify build --base-image "$IMAGE" --library-name "$lib" -- --features mainnet
  solana-verify get-executable-hash "target/deploy/$lib.so"
done
solana-verify build --base-image "$IMAGE" --arch v3 --library-name escape_swap -- --features mainnet
solana-verify get-executable-hash target/deploy/escape_swap.so
```

Each program must be built on its own (`--library-name`). A single build of
the whole workspace unifies the `cpi` feature Escape Curve uses on its two
dependencies and produces empty binaries for them.

Compare each hash with the deployed program:

```bash
solana-verify get-program-hash -u https://api.mainnet-beta.solana.com <program id>
```

| Program      | Executable hash |
|--------------|-----------------|
| Escape Curve | `fb518e568a0ac36c122a9f9bbd54748e1942354acd6793b74f9a9a3064ae85d7` |
| Escape Fee   | `159ca0f3aca96de4d43e54b356b30497c0e448c0db51473d2f9245d1416dbc3e` |
| EscapeSwap   | `c24f99dbfc97d8dca4c655b8471171c5696b1d41a78d68189181bc3118ca36af` |

## Security

See [SECURITY.md](SECURITY.md). Each program also carries a
[security.txt](https://github.com/neodyme-labs/solana-security-txt) with the
same contact.

## Third-party code

EscapeSwap is derived from Raydium's
[raydium-cp-swap](https://github.com/raydium-io/raydium-cp-swap), licensed
under the Apache License 2.0; its license is kept in
[vendor/raydium-cp-swap/LICENSE](vendor/raydium-cp-swap/LICENSE).
