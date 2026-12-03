import PACECrypto
internal import SwiftASN1

/// The PACE authentication token: the MAC with `K_MAC` over the public key data object `7F49` that holds the protocol's
/// object identifier and an ephemeral public point `86` (TR-03110 Part 3, A.2.4 and D.3.4; ICAO 9303-11, section
/// 4.4.3.4).
enum AuthenticationToken {
    /// The length of the token: the first bytes of the CMAC (TR-03110 Part 3, A.2.4.2).
    static let length = 8

    /// Application tag number of the public key data object `7F49`.
    private static let publicKeyTagNumber: UInt = 0x49

    /// Context-specific tag number of the public point `86` (TR-03110 Part 3, D.3.4).
    private static let publicPointTagNumber: UInt = 0x06

    /// The token over `publicPoint`, an uncompressed point, for `paceProtocol`.
    static func compute(
        key: borrowing AESKey,
        protocol paceProtocol: PACEProtocol,
        publicPoint: [UInt8],
        provider: any CryptoProvider
    ) throws -> [UInt8] {
        let mac = try provider.cmac(publicKeyDataObject(protocol: paceProtocol, publicPoint: publicPoint), key: key)

        return Array(mac.prefix(length))
    }

    /// The DER encoding of `7F49 { 06 protocol, 86 publicPoint }`.
    static func publicKeyDataObject(protocol paceProtocol: PACEProtocol, publicPoint: [UInt8]) throws -> [UInt8] {
        var serializer = DER.Serializer()
        let oid = try ASN1ObjectIdentifier(dotted: paceProtocol.oid)

        try serializer.appendConstructedNode(
            identifier: ASN1Identifier(tagWithNumber: publicKeyTagNumber, tagClass: .application)
        ) { coder in
            try coder.serialize(oid)
            coder.appendContextPrimitive(tag: publicPointTagNumber, value: publicPoint)
        }

        return serializer.serializedBytes
    }
}
