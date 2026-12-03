# PACE for Swift

Password Authenticated Connection Establishment (PACE) and PACE Secure Messaging for contactless
cards that implement PACE, such as electronic identity cards and electronic passports (BSI TR-03110,
ICAO Doc 9303 Part 11).

**Status:** PACE with ECDH, Generic Mapping or Chip Authentication Mapping and AES-128, AES-192 or
AES-256 on every standardized ECDH domain parameter ID and PACE Secure Messaging with AES are
implemented.

How to run PACE and use the Secure Messaging channel, with short examples: [USAGE.md](USAGE.md).

## What it does

- Runs PACE with a card: MSE:Set AT, the General Authenticate chain, the key derivation and the
  authentication tokens (TR-03110 Part 3, A.3, B.1 and B.14; ICAO 9303-11, section 4.4).
- Afterwards, protects commands the caller builds with PACE Secure Messaging and returns the
  verified, unprotected responses (TR-03110 Part 3, F; ICAO 9303-11, section 9.8). Secure
  Messaging can be ended without sending anything, so that the caller can continue on the same
  connection.
- Builds the passwords: the CAN, the PIN, the PUK and the MRZ password, which takes the document
  number and the two dates, the MRZ information as read from the zone, or the whole machine
  readable zone of a TD1 size document such as an ID card (`MRZ(takingOverZone:)`, three lines of 30
  characters with or without line breaks), and verifies the check digits.
- Parses EF.CardAccess (PACEInfo, PACEDomainParameterInfo). The caller reads the file and passes
  its `SecurityInfos` data object alone: a file on a card can be larger than the data object it
  holds, and bytes after the object are refused. The length of the object is in its header.
- Chooses the parameters from EF.CardAccess if the caller does not (`PACEParameters.defaultChoice`):
  AES-128 on brainpoolP256r1 (ID 13) first, the baseline of BSI TR-03116-2, then Generic Mapping
  before Chip Authentication Mapping, each with the longer keys and the larger curves first.

The library talks to the card through a byte-level transport that the caller implements, for
example on top of Core NFC or a desktop card reader. It uses no platform API for the card.

Not part of it: Terminal Authentication, Chip Authentication, Passive Authentication, reading
EF.CardSecurity and reading data groups.

## Supported PACE variants

| Variant | Status |
|---|---|
| ECDH, Generic Mapping, AES-128, AES-192 and AES-256 on every standardized ECDH domain parameter ID: the Brainpool curves of RFC 5639 (IDs 9, 11, 13, 14, 16, 17) and the NIST curves of RFC 5114 (IDs 8, 10, 12, 15, 18) | implemented: `PACEInfo` version 2, nonces of whole blocks up to the length of the group order, Secure Messaging with AES (even INS only). IDs 8 and 9 are deprecated by TR-03110 and never chosen by `defaultChoice`, but can be given |
| CHAT and certificate extensions in MSE:Set AT | implemented: given by the caller, checked for their structure and for MSE:Set AT in short length |
| passwords: MRZ, CAN, PIN, PUK | implemented, with the retry counter, suspended, blocked and deactivated passwords, and PACE through an open channel to resume a suspended one |
| Chip Authentication Mapping (ICAO 9303-11, section 4.4.3.5), on the same curves and key sizes | implemented: the Encrypted Chip Authentication Data is decrypted during PACE and returned as `ChipAuthenticationData`, whose `verify(chipPublicKey:)` checks it against the chip's static public key. The caller takes that key from EF.CardSecurity and verifies the file (Passive Authentication) |
| explicit ECDH domain parameters (`PACEDomainParameterInfo`, parameter IDs 32 to 255) | implemented only for parameters that are one of the curves above, given as `id-ecPublicKey` with `ECParameters` and an uncompressed generator: EF.CardAccess is not protected, and explicit parameters must not be used unless known to be secure (TR-03110 Part 3, A.2.1.3); PACE then runs on the library's own copy of the curve. Never chosen by `defaultChoice` |
| 3DES | not planned: deprecated by TR-03110 Part 3, A.1.1.1, and listed by BSI TR-03116-2 only for documents still in circulation |
| DH | not planned: the PACE crypto interface covers elliptic curves only |
| Integrated Mapping | not planned: the PACE crypto interface has no point encoding of ICAO 9303-11, Appendix B, and the DH variant falls with DH |

The variants that are not implemented are refused as `parametersNotSupported` before anything is
sent.

## Requirements

- iOS 15 or macOS 12 or newer. The implementation on OpenSSL, which the tests of this package use,
  is for arm64 only: with it, Macs with Apple silicon only, and builds for a generic iOS simulator
  destination need `ARCHS=arm64`.
- Swift 6.2 or newer (Xcode 26 or newer); the package uses the Swift 6 language mode.
- Dependencies: the PACE crypto interface (`pace-crypto-swift`) and `swift-asn1`. The Swift Package
  Manager resolves them.
- An implementation of the PACE crypto interface, which the caller passes to the library (see
  "Adding the package"). The library contains no cryptography and names no implementation.

## Adding the package

In Xcode (File > Add Package Dependencies) or in a `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/XignSys/pace-swift-ios.git", from: "1.0.0"),
    /// this is just an example, you can add any valid implementation of pace-swift-ios as a provider
    .package(url: "https://github.com/XignSys/pace-crypto-openssl-swift.git", from: "1.0.0")
],
targets: [
    .target(
        name: "MyTarget",
        dependencies: [
            .product(name: "PACE", package: "pace-swift-ios"),
            .product(name: "PACECryptoOpenSSL", package: "pace-crypto-openssl-swift")
        ]
    )
]
```

The second package is the implementation of the PACE crypto interface that the caller passes to
`PACETerminal(provider:)`, here the one on OpenSSL ([pace-crypto-openssl-swift][crypto-openssl]).
The library does not depend on it: any implementation that passes the conformance checks of the
interface ([pace-crypto-swift][crypto-interface]) can be passed instead, and an app embeds only the
implementation it adds itself.

The package follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Security notes

- The library logs nothing.
- The library contains no cryptography: every primitive is computed by the implementation of the
  PACE crypto interface that the caller passes. What holds for the primitives (constant time,
  clearing of keys, the source of randomness) is that implementation's; see its documentation.
- The interface requires multiplications with secret scalars and the comparison of MACs to run in
  constant time. The library passes no scalar with more bits than the group order. The Swift code
  around these calls is not written or checked to run in constant time.
- EF.CardAccess is read before PACE and is not protected: an attacker between the terminal and the
  card can change it, for example to make the terminal choose a weaker PACE. After PACE, compare it
  (`CardAccess.encoded`) with the protected copy of the card, the `SecurityInfos` of
  EF.CardSecurity or of EF.DG14, once that file has passed Passive Authentication (TR-03110 Part 2,
  section 2.3.4; ICAO 9303-11, section 4.2). The library does not read or verify these files.
- Whatever a card answers, PACE and Secure Messaging end with a typed result; malformed bytes from
  the card are tested not to stop the program.
- The terminal's ephemeral private keys come from the passed implementation. The forms of `establish` with
  `using:` draw them from the caller's `RandomNumberGenerator` instead: whoever knows or can
  predict its output can compute the session keys from what is sent over the air. Pass
  `SystemRandomNumberGenerator` or a generator with fixed output in tests only.
- Passwords, nonces, shared secrets and session keys are held in memory only and overwritten as
  soon as they are no longer needed; the session keys when the Secure Messaging channel closes, is
  handed over or is released. A Swift `String` cannot be overwritten: pass passwords as bytes, a
  PIN or PUK in ISO/IEC 8859-1 and the others in ASCII.
- Secure Messaging verifies the MAC of every response before it decrypts anything, requires the
  data objects `[87] 99 8E` in DER and passes on no response without Secure Messaging. The command
  and response data themselves are plain byte arrays of the caller.

## Building

```shell
scripts/check
```

`scripts/check` checks the formatting with `swift format` and the sources with SwiftLint, builds
and tests the package on macOS, then builds it for iOS and runs the tests in an iOS simulator.
`scripts/check macos` checks on macOS only. `swift format --in-place --recursive Package.swift
Sources Tests` formats the sources.

SwiftLint runs through its package plugin, so it needs no installation; the package lists
`SwiftLintPlugins` for this alone, and no target uses it. Its rules are in `.swiftlint.yml`.

`scripts/coverage` runs the tests on macOS with code coverage and prints the coverage of each source
file with `llvm-cov`; `scripts/coverage html` also writes a browsable report with the covered and
uncovered lines to `.build/coverage/index.html`.

## Licence

Apache License 2.0, see [LICENSE](LICENSE).

[crypto-interface]: https://github.com/XignSys/pace-crypto-swift
[crypto-openssl]: https://github.com/XignSys/pace-crypto-openssl-swift
