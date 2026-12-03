import PACECrypto

/// The PACE variants the library implements, each a protocol with standardized domain parameters, and the order a
/// default choice prefers them in.
///
/// Today these are PACE with ECDH, Generic Mapping or Chip Authentication Mapping and AES-128, AES-192 or AES-256 on
/// the standardized domain parameters with the Brainpool curves of RFC 5639 and the NIST curves of RFC 5114, every ECDH
/// ID of TR-03110 Part 3, Table 4 (ICAO 9303-11, section 4.4.3.2 with Table 3, and section 9.5.1). TR-03110 sets no
/// rule which key length goes with which curve (Part 3, footnote to A.2.1.1), so every combination is implemented. Chip
/// Authentication Mapping exists only with ECDH and AES (ICAO 9303-11, section 4.4.3, Note 1).
enum ImplementedPACE {
    /// What a variant needs from the crypto interface.
    struct Variant: Sendable, Equatable {
        /// The curve of the domain parameters.
        let curve: Curve

        /// The hash function of the key derivation (TR-03110 Part 3, A.2.3.2).
        let hash: HashAlgorithm

        /// The length of the AES keys in bytes (TR-03110 Part 3, A.2.3.2).
        let keyLength: Int
    }

    /// The only `PACEInfo` version implemented (ICAO 9303-11, section 9.2.1; TR-03110 Part 3, A.1.1.1).
    static let version = 2

    /// The largest domain parameter ID that MSE:Set AT can send: data object `84` holds it in one byte, and TR-03110
    /// Part 3, B.14.1, does not say how a larger ID is encoded.
    static let largestParameterID = 255

    /// The standardized domain parameter ID of NIST P-192 (secp192r1), deprecated (TR-03110 Part 3, Table 4).
    static let nistP192ParameterID = 8

    /// The standardized domain parameter ID of brainpoolP192r1, deprecated (TR-03110 Part 3, Table 4).
    static let brainpoolP192r1ParameterID = 9

    /// The standardized domain parameter ID of NIST P-224 (secp224r1) (TR-03110 Part 3, Table 4).
    static let nistP224ParameterID = 10

    /// The standardized domain parameter ID of brainpoolP224r1 (TR-03110 Part 3, Table 4).
    static let brainpoolP224r1ParameterID = 11

    /// The standardized domain parameter ID of NIST P-256 (secp256r1) (TR-03110 Part 3, Table 4).
    static let nistP256ParameterID = 12

    /// The standardized domain parameter ID of brainpoolP256r1 (TR-03110 Part 3, Table 4).
    static let brainpoolP256r1ParameterID = 13

    /// The standardized domain parameter ID of brainpoolP320r1 (TR-03110 Part 3, Table 4).
    static let brainpoolP320r1ParameterID = 14

    /// The standardized domain parameter ID of NIST P-384 (secp384r1) (TR-03110 Part 3, Table 4).
    static let nistP384ParameterID = 15

    /// The standardized domain parameter ID of brainpoolP384r1 (TR-03110 Part 3, Table 4).
    static let brainpoolP384r1ParameterID = 16

    /// The standardized domain parameter ID of brainpoolP512r1 (TR-03110 Part 3, Table 4).
    static let brainpoolP512r1ParameterID = 17

    /// The standardized domain parameter ID of NIST P-521 (secp521r1) (TR-03110 Part 3, Table 4).
    static let nistP521ParameterID = 18

    /// The curve of every implemented standardized domain parameter ID (TR-03110 Part 3, Table 4; RFC 5639 for the
    /// Brainpool curves, RFC 5114 for the NIST curves).
    private static let curves: [Int: Curve] = [
        nistP192ParameterID: .nistP192,
        brainpoolP192r1ParameterID: .brainpoolP192r1,
        nistP224ParameterID: .nistP224,
        brainpoolP224r1ParameterID: .brainpoolP224r1,
        nistP256ParameterID: .nistP256,
        brainpoolP256r1ParameterID: .brainpoolP256r1,
        brainpoolP320r1ParameterID: .brainpoolP320r1,
        nistP384ParameterID: .nistP384,
        brainpoolP384r1ParameterID: .brainpoolP384r1,
        brainpoolP512r1ParameterID: .brainpoolP512r1,
        nistP521ParameterID: .nistP521
    ]

    /// IDs whose use TR-03110 Part 3 deprecates (note to Table 4): implemented, because documents may still use them,
    /// but never chosen by default.
    private static let deprecatedParameterIDs: Set<Int> = [nistP192ParameterID, brainpoolP192r1ParameterID]

    /// The length of an AES-128 key in bytes, derived with SHA-1 (TR-03110 Part 3, A.2.3.2).
    private static let aes128KeyLength = 16

    /// The length of an AES-192 key in bytes, octets 1 to 24 of a SHA-256 hash (TR-03110 Part 3, A.2.3.2).
    private static let aes192KeyLength = 24

    /// The length of an AES-256 key in bytes, a whole SHA-256 hash (TR-03110 Part 3, A.2.3.2).
    private static let aes256KeyLength = 32

    /// The implemented protocols and the length of their AES keys: Generic Mapping before Chip Authentication Mapping,
    /// each with the longer keys first (TR-03110 Part 3, A.1.1.1 and A.2.3.2; ICAO 9303-11, section 4.4.3.2 with Table
    /// 3).
    private static let protocols: [(PACEProtocol, Int)] = [
        (.ecdhGMAES256, aes256KeyLength),
        (.ecdhGMAES192, aes192KeyLength),
        (.ecdhGMAES128, aes128KeyLength),
        (.ecdhCAMAES256, aes256KeyLength),
        (.ecdhCAMAES192, aes192KeyLength),
        (.ecdhCAMAES128, aes128KeyLength)
    ]

    /// The baseline of BSI TR-03116-2 for PACE: ECDH, Generic Mapping and AES-128 on brainpoolP256r1.
    private static let baseline: (PACEProtocol, Int) = (.ecdhGMAES128, brainpoolP256r1ParameterID)

    /// The variants a default choice may take, the preferred first.
    ///
    /// First the baseline, then Generic Mapping before Chip Authentication Mapping and, for each mapping, the longer
    /// AES keys first and, for each key length, the larger curves first, which are the higher IDs of Table 4.
    /// Deprecated IDs are left out.
    static let preferredVariants: [(PACEProtocol, Int)] =
        [baseline]
        + protocols.flatMap { paceProtocol, _ in
            curves.keys
                .filter { !deprecatedParameterIDs.contains($0) }
                .sorted(by: >)
                .map { (paceProtocol, $0) }
        }
        .filter { $0 != baseline }

    /// Whether the library implements `paceProtocol`, on standardized or recognized explicit domain parameters.
    static func implements(_ paceProtocol: PACEProtocol) -> Bool {
        protocols.contains { $0.0 == paceProtocol }
    }

    /// The variant of `paceProtocol` on the standardized domain parameters `parameterID`, or `nil` if it is not
    /// implemented.
    static func variant(of paceProtocol: PACEProtocol, parameterID: Int) -> Variant? {
        curves[parameterID].flatMap { variant(of: paceProtocol, on: $0) }
    }

    /// The variant of `paceProtocol` on the explicit domain parameters of `info`, or `nil` if the protocol is not
    /// implemented or the parameters are none of the implemented curves (see ``ExplicitDomainParameters``).
    static func variant(
        of paceProtocol: PACEProtocol,
        explicit info: PACEDomainParameterInfo,
        provider: any CryptoProvider
    ) -> Variant? {
        ExplicitDomainParameters.curve(of: info, among: Array(curves.values), provider: provider)
            .flatMap { variant(of: paceProtocol, on: $0) }
    }

    /// The variant of `paceProtocol` on `curve`, or `nil` if the protocol is not implemented.
    private static func variant(of paceProtocol: PACEProtocol, on curve: Curve) -> Variant? {
        guard let keyLength = protocols.first(where: { $0.0 == paceProtocol })?.1 else {
            return nil
        }

        return Variant(curve: curve, hash: keyLength == aes128KeyLength ? .sha1 : .sha256, keyLength: keyLength)
    }
}
