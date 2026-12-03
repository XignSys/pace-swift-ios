import PACECrypto

/// The Chip Authentication Data of PACE with Chip Authentication Mapping, to verify against the chip's static key.
///
/// `CA_IC` was decrypted during PACE from data object `8A` of the last General Authenticate and is kept with the chip's
/// mapping key `PK_Map,IC` of the second (ICAO 9303-11, sections 4.4.3.5 and 4.4.4). ``verify(chipPublicKey:)`` checks
/// them against the chip's static public key `PK_IC`.
///
/// **Passive Authentication is still required** (ICAO 9303-11, section 4.4.3.5.2): `PK_IC` comes from the
/// `ChipAuthenticationPublicKeyInfo` of EF.CardSecurity whose `keyId` equals the `parameterId` of the `PACEInfo` used
/// (section 9.2.1), and the chip is genuine only once that file has been verified. The library neither reads nor
/// verifies EF.CardSecurity; read it through the channel and verify it.
///
/// `CA_IC` reveals neither the chip's nor the terminal's keys, but it shows that the chip took part in this run, which
/// is why the chip sends it encrypted. It is kept so that ``verify(chipPublicKey:)`` can be called more than once, in a
/// buffer that is overwritten when the last reference to this object goes away; ``description`` shows no data.
/// Immutable and `Sendable`; an object is equal only to itself.
public final class ChipAuthenticationData: @unchecked Sendable, Hashable, CustomStringConvertible {
    // Sendable: every stored property is set once in init and only read afterwards, and the buffer is only read.

    /// The cryptographic primitives.
    private let provider: any CryptoProvider

    /// The curve of the domain parameters of PACE.
    private let curve: Curve

    /// `PK_Map,IC`, the chip's mapping key of the second General Authenticate: an uncompressed point on `curve`.
    private let chipMappingKey: [UInt8]

    /// `CA_IC`, as many bytes as the group order.
    private let data: SecretBytes

    /// Keeps `data`, `CA_IC`, with `chipMappingKey`, `PK_Map,IC` on `curve`.
    init(provider: any CryptoProvider, curve: Curve, chipMappingKey: [UInt8], data: consuming SecretBytes) {
        self.provider = provider
        self.curve = curve
        self.chipMappingKey = chipMappingKey
        self.data = data
    }

    /// Whether `PK_Map,IC = KA(CA_IC, PK_IC)` holds for `chipPublicKey` (ICAO 9303-11, section 4.4.3.5.2).
    ///
    /// - Parameter chipPublicKey: `PK_IC`, the chip's static public key, as an uncompressed point on the domain
    ///   parameters of PACE.
    /// - Returns: `true` if the equation holds; `false` if it does not, or if `chipPublicKey` is not an uncompressed
    ///   point on the curve, or if the cryptographic library failed.
    public func verify(chipPublicKey: [UInt8]) -> Bool {
        do {
            let point = try provider.decodePoint(chipPublicKey, on: curve)
            let product = try provider.multiply(point, by: provider.scalar(from: data, on: curve))

            // Both are valid uncompressed points, so equal bytes are equal points; neither is secret.
            return try provider.encode(product) == chipMappingKey
        } catch {
            return false
        }
    }

    /// The type's name only, without data.
    public var description: String {
        "ChipAuthenticationData"
    }

    /// Whether `lhs` and `rhs` are the same object.
    public static func == (lhs: ChipAuthenticationData, rhs: ChipAuthenticationData) -> Bool {
        lhs === rhs
    }

    /// Hashes the identity of the object.
    public func hash(into hasher: inout Hasher) {
        hasher.combine(ObjectIdentifier(self))
    }
}
