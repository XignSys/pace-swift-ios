/// A `PACEDomainParameterInfo` of EF.CardAccess: one set of explicit domain parameters for PACE (TR-03110 Part 3,
/// A.1.1.1; ICAO 9303-11, section 9.2.2), kept as the encoded `AlgorithmIdentifier`.
///
/// EF.CardAccess is not protected, so explicit domain parameters from it must not be used unless they are known to be
/// secure (TR-03110 Part 3, A.2.1.3; ICAO 9303-11, section 9.2.2). ``PACETerminal`` uses them only if they are one of
/// the standardized curves it implements, and then runs on its own copy of that curve.
///
/// Built by ``CardAccess/init(encoded:)`` only. A value type, `Sendable`.
public struct PACEDomainParameterInfo: Sendable, Hashable, CustomStringConvertible {
    /// The type of the domain parameters: mapping and key agreement.
    public let family: PACEProtocol.Family

    /// The algorithm of the `AlgorithmIdentifier` in dotted form, `dhpublicnumber` for DH or `id-ecPublicKey` for ECDH
    /// as TR-03110 Part 3, A.2.1.2, requires; not checked.
    public let algorithm: String

    /// The `AlgorithmIdentifier` `domainParameter` exactly as it is encoded in the file, which may be BER (TR-03110
    /// Part 3, A.2.1).
    public let domainParameter: [UInt8]

    /// The local domain parameter ID, which a ``PACEInfo`` refers to; `nil` if the card leaves it out.
    public let parameterID: Int?

    /// The family, the algorithm, the parameter ID and the length of the parameters.
    public var description: String {
        let identifier = parameterID.map(String.init) ?? "nil"

        return
            "PACEDomainParameterInfo(\(family), algorithm=\(algorithm), parameterID=\(identifier), "
            + "domainParameterLength=\(domainParameter.count))"
    }

    /// Creates the entry from its decoded fields.
    init(family: PACEProtocol.Family, algorithm: String, domainParameter: [UInt8], parameterID: Int?) {
        self.family = family
        self.algorithm = algorithm
        self.domainParameter = domainParameter
        self.parameterID = parameterID
    }
}
