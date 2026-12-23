# EventCairn

Evidence and decision studio for service dependencies. Import signed Primus observations, inspect authenticity, simulate release policy, and export a reproducible audit. The app runs on the existing Vercel site, with cryptography in the browser and no attestation requests.

## Reviewer workflow

1. Open https://eventcairn.vercel.app and run the official full and partial fixtures. Both are historical X examples with the **Primus test signer**, separate from production and excluded from the dependency decision.
2. Select a fixture, inspect the signature/source/ciphertext checks, then test tamper rejection.
3. Switch the simulator to Synthetic incident scenario. Compare normal, outage, recovery, minor degradation, conflict and stale cases. Use the observation chips, time slider and Play timeline for chronological replay. Change the policy version. Replay animates each evaluated provider, evidence connections and the gate decision. Verification results animate only when the actual verifier has returned. Reduced-motion preferences are respected.
4. Import a compatible signed production status JSON bundle if available. Exact supported URLs are GitHub Status and DigitalOcean Status v2/status.json. Production signer is the production constant in the pinned SDK. The app requires four typed reveal fields, exact selectors and source, recipient, supported headers and conditions, and a valid timestamp. An authentic production status fixture has yet to be obtained, so this profile remains unvalidated against actual provider output.
5. Export the JSON audit. It includes original imported evidence, verification observations, selection, cutoff and policy. Keep your own sensitive evidence files private. Nothing is uploaded by the app.

## Architecture and trust

The static app uses Web Crypto and pinned ethers 5.7.2 with SRI. Its encoding is derived from the published Core SDK 0.3.9 source. The historical encrypted fixtures are independently verified against the vendor's published bytes, signed digest and test signer, with AES counter reconstruction matching the official Rust library. The fixture private key is outside the signature. Only the two exact SHA-256 pinned fixtures are accepted as encrypted inputs. Production imports use an independently configured production signer and plain reveal-only data. No private keys or backend credentials are needed. The official verifier's URL prefix check is tightened by exact fixture hashes or an exact service endpoint. The original Rust verifier was run locally for both fixtures and rejected modified signatures, URLs and ciphertext.

Sources:
- [Primus SDK signer configuration](https://github.com/primus-labs/zktls-core-sdk/blob/24b1944f1c53154420649ae9cbe13865d41ab6de/src/config/env.ts)
- [Primus SDK encoding](https://github.com/primus-labs/zktls-core-sdk/blob/24b1944f1c53154420649ae9cbe13865d41ab6de/src/utils.ts)
- [Primus official Rust verification examples](https://github.com/primus-labs/zktls-att-verification/tree/c5f99a42f6ab3a8913dabdcac360a2be6429e945)

No live issuer path is enabled. Verification of a provider's signed statement does not establish the provider's operational truth. Policy results are advisory and depend on the selected scope. A production signature is not demonstrated by historical test fixtures. The app never uses those fixtures for a release decision.

## Independent checks

Use Node 26. Download the ethers 5.7.2 UMD bundle from https://cdn.jsdelivr.net/npm/ethers@5.7.2/dist/ethers.umd.min.js and check its SHA-384 against the integrity attribute in index.html. Download the two fixture files from the pinned Rust verifier revision into a local directory. Run:

```sh
ETHERS_FILE=/absolute/path/to/ethers.umd.min.js FIXTURE_DIR=/absolute/path/to/data node test.cjs
ETHERS_FILE=/absolute/path/to/ethers.umd.min.js node audit.cjs /absolute/path/to/EventCairn-audit.json
```

The audit command verifies the original raw records again and recomputes the replay decision for the exported time and policy. Synthetic records are explicitly generated scenarios. The official fixture downloads require internet access; afterward local verification runs offline with the downloaded ethers distribution.

Use `node build.cjs` to regenerate index.html from the source files. The existing protected API endpoint stays closed.
