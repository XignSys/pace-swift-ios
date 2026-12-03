import PACECrypto
internal import SwiftASN1

/// Explicit domain parameters of a `PACEDomainParameterInfo` (TR-03110 Part 3, A.2.1.2; ICAO 9303-11, sections 9.2.2
/// and 9.5.2).
///
/// EF.CardAccess is not protected, and a terminal must not use explicit domain parameters unless it knows them to be
/// secure (TR-03110 Part 3, A.2.1.3): the library knows only its standardized curves to be secure, so it accepts
/// explicit parameters only if they are one of them, and PACE then runs on the library's copy of that curve.
enum ExplicitDomainParameters {
    /// `id-ecPublicKey`, 1.2.840.10045.2.1 (TR-03110 Part 3, A.2.1.2; TR-03111, section 5.1.1).
    static let ecPublicKey = "1.2.840.10045.2.1"

    /// `prime-field`, 1.2.840.10045.1.1 (TR-03111, section 5.1.1).
    static let primeField = "1.2.840.10045.1.1"

    /// `ecpVer1`, the version of `ECParameters` that must be used (TR-03111, section 5.1.1).
    private static let version = 1

    /// The elements of `ECParameters` before the optional cofactor: version, field, curve, base point and order.
    private static let requiredParametersCount = 5

    /// The elements of `FieldID`: the field type and the prime.
    private static let fieldIDSize = 2

    /// The elements of `Curve`: `a`, `b` and the optional seed.
    private static let curveSizes = 2...3

    /// The elements of an `AlgorithmIdentifier` with parameters.
    private static let algorithmIdentifierSize = 2

    /// The only cofactor of the implemented curves, without leading zeros.
    private static let cofactorOne: [UInt8] = [1]

    /// The curve among `curves` that the explicit parameters of `info` describe, or `nil`.
    ///
    /// `info` must be of an ECDH family (`PACEDomainParameterInfo.protocol` names the type of the parameters, ICAO
    /// 9303-11, section 9.2.2), and its `AlgorithmIdentifier` `id-ecPublicKey` with explicit `ECParameters` of version
    /// 1 over a prime field (TR-03110 Part 3, A.2.1.2: named curves and implicit parameters must not be used; ICAO
    /// 9303-11, section 9.5.2; TR-03111, section 5.1.1). The prime, the coefficients `a` and `b` and the order must be
    /// those of one of `curves`, by value; the base point must be its generator in the uncompressed encoding (TR-03111,
    /// section 3.2.1), the only one PACE uses (ICAO 9303-11, section 4.4.3.2); a cofactor, which `ECParameters` may
    /// leave out, must be 1. The seed and extension additions after the cofactor are not compared.
    ///
    /// - Parameters:
    ///   - info: The `PACEDomainParameterInfo`.
    ///   - curves: The curves known to be secure.
    ///   - provider: The cryptographic primitives, for the parameters of `curves`.
    /// - Returns: The curve, or `nil` if the parameters are none of `curves` or are not explicit EC parameters.
    static func curve(
        of info: PACEDomainParameterInfo,
        among curves: [Curve],
        provider: any CryptoProvider
    ) -> Curve? {
        guard info.family.keyAgreement == .ecdh, let parameters = explicitParameters(info.domainParameter) else {
            return nil
        }

        return curves.first { parameters.describe(provider.parameters(of: $0)) }
    }

    /// The fields of explicit `ECParameters` that are compared, the numbers without leading zeros.
    private struct Parameters {
        let prime: [UInt8]
        let a: [UInt8]
        let b: [UInt8]
        let base: [UInt8]
        let order: [UInt8]
        let cofactor: [UInt8]?

        /// Whether these are `expected`.
        func describe(_ expected: CurveParameters) -> Bool {
            prime == withoutLeadingZeros(expected.prime) && a == withoutLeadingZeros(expected.a)
                && b == withoutLeadingZeros(expected.b) && base == expected.generator
                && order == withoutLeadingZeros(expected.order)
                && (cofactor == nil || cofactor == withoutLeadingZeros(expected.cofactor))
        }
    }

    /// The explicit `ECParameters` of the `AlgorithmIdentifier` in `encoded`, or `nil` for anything else.
    ///
    /// `ECParameters ::= SEQUENCE { version INTEGER { ecpVer1(1) } (ecpVer1), fieldID FieldID, curve Curve, base
    /// ECPoint, order INTEGER, cofactor INTEGER OPTIONAL, ... }`, `FieldID ::= SEQUENCE { fieldType OBJECT IDENTIFIER,
    /// parameters ANY DEFINED BY fieldType }` with `Prime-p ::= INTEGER` for a prime field, `Curve ::= SEQUENCE { a
    /// FieldElement, b FieldElement, seed BIT STRING OPTIONAL }`, `FieldElement` and `ECPoint` OCTET STRINGs (TR-03111,
    /// section 5.1.1). An element after the order is the cofactor if it is an INTEGER, and an extension addition
    /// otherwise; extension additions are expected (X.680, clause 52.1) and skipped.
    private static func explicitParameters(_ encoded: [UInt8]) -> Parameters? {
        guard
            let identifier = try? sequence(BER.parse(encoded)), identifier.count == algorithmIdentifierSize,
            objectIdentifier(identifier[0]) == ecPublicKey,
            let parameters = sequence(identifier[1]), parameters.count >= requiredParametersCount,
            let version = try? Int(berEncoded: parameters[0]), version == Self.version,
            let fieldID = sequence(parameters[1]), fieldID.count == fieldIDSize,
            objectIdentifier(fieldID[0]) == primeField,
            let prime = unsignedInteger(fieldID[1]),
            let curve = sequence(parameters[2]), curveSizes.contains(curve.count),
            let a = octetString(curve[0]), let b = octetString(curve[1]),
            curve.count == curveSizes.lowerBound || (try? ASN1BitString(berEncoded: curve[2])) != nil,
            let base = octetString(parameters[3]),
            let order = unsignedInteger(parameters[4])
        else {
            return nil
        }

        var cofactor: [UInt8]?

        if parameters.count > requiredParametersCount, parameters[requiredParametersCount].identifier == .integer {
            guard let value = unsignedInteger(parameters[requiredParametersCount]) else {
                return nil
            }

            cofactor = value
        }

        return Parameters(
            prime: prime,
            a: withoutLeadingZeros(a),
            b: withoutLeadingZeros(b),
            base: base,
            order: order,
            cofactor: cofactor
        )
    }

    /// The elements of `node` if it is a SEQUENCE.
    private static func sequence(_ node: ASN1Node) -> [ASN1Node]? {
        guard node.identifier == .sequence, case .constructed(let elements) = node.content else {
            return nil
        }

        return Array(elements)
    }

    /// The dotted form of the object identifier in `node`, or `nil` if `node` is none.
    private static func objectIdentifier(_ node: ASN1Node) -> String? {
        (try? ASN1ObjectIdentifier(berEncoded: node))?.description
    }

    /// The value of a non-negative INTEGER in `node` without leading zeros, or `nil` if `node` is none.
    private static func unsignedInteger(_ node: ASN1Node) -> [UInt8]? {
        (try? ArraySlice<UInt8>(berEncoded: node)).map { withoutLeadingZeros(Array($0)) }
    }

    /// The content of the OCTET STRING in `node`, or `nil` if `node` is none.
    private static func octetString(_ node: ASN1Node) -> [UInt8]? {
        (try? ASN1OctetString(berEncoded: node)).map { Array($0.bytes) }
    }
}

/// `bytes` without leading zero bytes: the big-endian value as a number.
private func withoutLeadingZeros(_ bytes: [UInt8]) -> [UInt8] {
    Array(bytes.drop { $0 == 0 })
}
