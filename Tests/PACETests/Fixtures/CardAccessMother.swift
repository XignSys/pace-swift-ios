import PACECrypto

/// Synthetic EF.CardAccess contents, encoded here.
///
/// The object identifiers are written out, not taken from the production constants, so that the tests also check those.
enum CardAccessMother {
    /// `id-PACE-ECDH-GM-AES-CBC-CMAC-128`, 0.4.0.127.0.7.2.2.4.2.2 (TR-03110 Part 3, A.1.1.1).
    static let ecdhGMAES128 = hex("06 0A 04 00 7F 00 07 02 02 04 02 02")

    /// `id-PACE-ECDH-GM-AES-CBC-CMAC-192`, 0.4.0.127.0.7.2.2.4.2.3 (TR-03110 Part 3, A.1.1.1).
    static let ecdhGMAES192 = hex("06 0A 04 00 7F 00 07 02 02 04 02 03")

    /// `id-PACE-ECDH-GM-AES-CBC-CMAC-256`, 0.4.0.127.0.7.2.2.4.2.4 (TR-03110 Part 3, A.1.1.1).
    static let ecdhGMAES256 = hex("06 0A 04 00 7F 00 07 02 02 04 02 04")

    /// `id-PACE-ECDH-CAM-AES-CBC-CMAC-128`, 0.4.0.127.0.7.2.2.4.6.2 (ICAO 9303-11, section 9.2.1).
    static let ecdhCAMAES128 = hex("06 0A 04 00 7F 00 07 02 02 04 06 02")

    /// `id-PACE-ECDH-CAM-AES-CBC-CMAC-256`, 0.4.0.127.0.7.2.2.4.6.4 (ICAO 9303-11, section 9.2.1).
    static let ecdhCAMAES256 = hex("06 0A 04 00 7F 00 07 02 02 04 06 04")

    /// `id-PACE-ECDH-IM-AES-CBC-CMAC-256`, 0.4.0.127.0.7.2.2.4.4.4 (TR-03110 Part 3, A.1.1.1).
    static let ecdhIMAES256 = hex("06 0A 04 00 7F 00 07 02 02 04 04 04")

    /// `id-PACE-ECDH-GM`, 0.4.0.127.0.7.2.2.4.2 (TR-03110 Part 3, A.1.1.1), the type of a `PACEDomainParameterInfo`.
    static let ecdhGM = hex("06 09 04 00 7F 00 07 02 02 04 02")

    /// `id-PACE-ECDH-CAM`, 0.4.0.127.0.7.2.2.4.6 (ICAO 9303-11, section 9.2.3), a type of a `PACEDomainParameterInfo`.
    static let ecdhCAM = hex("06 09 04 00 7F 00 07 02 02 04 06")

    /// `id-PACE` itself, 0.4.0.127.0.7.2.2.4 (TR-03110 Part 3, A.1.1.1), neither a protocol nor a type.
    static let pace = hex("06 08 04 00 7F 00 07 02 02 04")

    /// `id-TA`, 0.4.0.127.0.7.2.2.2 (TR-03110 Part 3, A.1.1.3), a `SecurityInfo` that is not about PACE.
    static let terminalAuthentication = hex("06 08 04 00 7F 00 07 02 02 02")

    /// `id-PACE-DH-GM`, 0.4.0.127.0.7.2.2.4.1 (TR-03110 Part 3, A.1.1.1), a type of a `PACEDomainParameterInfo`.
    static let dhGM = hex("06 09 04 00 7F 00 07 02 02 04 01")

    /// `id-ecPublicKey`, 1.2.840.10045.2.1 (TR-03110 Part 3, A.2.1.2), the algorithm of explicit EC domain parameters.
    static let ecPublicKey = hex("06 07 2A 86 48 CE 3D 02 01")

    /// `dhpublicnumber`, 1.2.840.10046.2.1 (TR-03110 Part 3, A.2.1.2), the algorithm of explicit DH domain parameters.
    static let dhPublicNumber = hex("06 07 2A 86 48 CE 3E 02 01")

    /// `prime-field`, 1.2.840.10045.1.1 (TR-03111, section 5.1.1).
    static let primeField = hex("06 07 2A 86 48 CE 3D 01 01")

    /// `characteristic-two-field`, 1.2.840.10045.1.2 (ANSI X9.62), a field type other than a prime field.
    static let characteristicTwoField = hex("06 07 2A 86 48 CE 3D 01 02")

    /// `brainpoolP256r1`, 1.3.36.3.3.2.8.1.1.7 (RFC 5639, section 4.1), a named curve.
    static let brainpoolP256r1 = hex("06 09 2B 24 03 03 02 08 01 01 07")

    /// An ASN.1 NULL, the `implicitlyCA` choice of the parameters (TR-03111, section 5.1.1).
    static let null = hex("05 00")

    /// A `PACEInfo`; `parameterID` `nil` leaves the optional field out.
    static func paceInfo(
        protocol oid: [UInt8] = ecdhGMAES128,
        version: Int64 = 2,
        parameterID: Int64? = 13
    ) -> [UInt8] {
        sequence([oid, integer(version)] + optional(parameterID))
    }

    /// A `PACEDomainParameterInfo`, by default with the brainpoolP256r1 parameters of ICAO 9303-11, Appendix G.1;
    /// `parameterID` `nil` leaves the optional field out.
    static func paceDomainParameterInfo(
        parameterID: Int64? = 32,
        family: [UInt8] = ecdhGM,
        algorithmIdentifier: [UInt8] = IcaoExamples.brainpoolP256r1AlgorithmIdentifier
    ) -> [UInt8] {
        sequence([family, algorithmIdentifier] + optional(parameterID))
    }

    /// Explicit EC domain parameters as an `AlgorithmIdentifier` with `id-ecPublicKey` and `ECParameters` (TR-03111,
    /// section 5.1.1), built from `parameters`; `withCofactor` false leaves the optional cofactor out.
    static func ecAlgorithmIdentifier(_ parameters: CurveParameters, withCofactor: Bool = true) -> [UInt8] {
        ecAlgorithmIdentifier(
            prime: parameters.prime,
            a: octetString(parameters.a),
            b: octetString(parameters.b),
            generator: parameters.generator,
            order: parameters.order,
            cofactor: withCofactor ? parameters.cofactor : nil
        )
    }

    /// Explicit EC domain parameters as an `AlgorithmIdentifier` with `algorithm` and `ECParameters` (TR-03111, section
    /// 5.1.1): the numbers are unsigned big-endian bytes, `a` and `b` encoded elements; `seed` adds the BIT STRING to
    /// `Curve`, `extensions` are appended after the cofactor.
    static func ecAlgorithmIdentifier(
        algorithm: [UInt8] = ecPublicKey,
        version: Int64 = 1,
        fieldType: [UInt8] = primeField,
        prime: [UInt8],
        a: [UInt8],
        b: [UInt8],
        seed: [UInt8]? = nil,
        generator: [UInt8],
        order: [UInt8],
        cofactor: [UInt8]?,
        extensions: [[UInt8]] = []
    ) -> [UInt8] {
        let curve = sequence([a, b] + (seed.map { [element(tag: 0x03, content: [0x00] + $0)] } ?? []))
        let parameters = sequence(
            [integer(version), sequence([fieldType, unsignedInteger(prime)]), curve, octetString(generator)]
                + [unsignedInteger(order)] + (cofactor.map { [unsignedInteger($0)] } ?? []) + extensions
        )

        return sequence([algorithm, parameters])
    }

    /// A `TerminalAuthenticationInfo` with version 2.
    static func terminalAuthenticationInfo() -> [UInt8] {
        sequence([terminalAuthentication, integer(2)])
    }

    /// The encoding of `SecurityInfos`, a SET of `securityInfos` in the given order.
    static func cardAccess(_ securityInfos: [UInt8]...) -> [UInt8] {
        element(tag: 0x31, content: securityInfos.flatMap { $0 })
    }

    /// A SEQUENCE of `elements`.
    static func sequence(_ elements: [[UInt8]]) -> [UInt8] {
        element(tag: 0x30, content: elements.flatMap { $0 })
    }

    /// An OCTET STRING with `content`.
    static func octetString(_ content: [UInt8]) -> [UInt8] {
        element(tag: 0x04, content: content)
    }

    /// An INTEGER in the shortest two's complement form (X.690, section 8.3).
    static func integer(_ value: Int64) -> [UInt8] {
        var remaining = value
        var content: [UInt8] = []

        repeat {
            content.insert(UInt8(truncatingIfNeeded: remaining), at: 0)
            remaining >>= 8
        } while !(remaining == 0 && content[0] < 0x80) && !(remaining == -1 && content[0] >= 0x80)

        return element(tag: 0x02, content: content)
    }

    /// A non-negative INTEGER from unsigned big-endian bytes, in the shortest form (X.690, section 8.3).
    static func unsignedInteger(_ bytes: [UInt8]) -> [UInt8] {
        let value = Array(bytes.drop { $0 == 0 })

        return element(tag: 0x02, content: value.first.map { $0 >= 0x80 ? [0] + value : value } ?? [0])
    }

    /// The optional parameter ID as a list of zero or one elements.
    private static func optional(_ value: Int64?) -> [[UInt8]] {
        value.map { [integer($0)] } ?? []
    }

    /// A data object with a definite length (X.690, section 8.1.3).
    static func element(tag: UInt8, content: [UInt8]) -> [UInt8] {
        let count = content.count

        switch count {
        case ..<0x80:
            return [tag, UInt8(count)] + content
        case ..<0x100:
            return [tag, 0x81, UInt8(count)] + content
        default:
            return [tag, 0x82, UInt8(count >> 8), UInt8(count & 0xFF)] + content
        }
    }
}
