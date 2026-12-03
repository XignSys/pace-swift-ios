/// A `PACEInfo` of EF.CardAccess: one PACE protocol the card offers (TR-03110 Part 3, A.1.1.1; ICAO 9303-11, section
/// 9.2.1).
///
/// Built by ``CardAccess/init(encoded:)`` only. A value type, `Sendable`.
public struct PACEInfo: Sendable, Hashable, CustomStringConvertible {
    /// The IDs reserved for standardized domain parameters, 0 to 31 (TR-03110 Part 3, Table 4 and A.2.1); explicit
    /// domain parameters must not use them.
    public static let standardizedDomainParameterIDs = 0...31

    /// The protocol: mapping, key agreement and cipher.
    public let `protocol`: PACEProtocol

    /// The protocol version as the card states it; version 2 is the current one, version 1 is deprecated.
    public let version: Int

    /// The domain parameter ID: one of ``standardizedDomainParameterIDs``, or the ID of the explicit domain parameters
    /// of a ``PACEDomainParameterInfo``; `nil` if the card leaves it out.
    public let parameterID: Int?

    /// Whether ``parameterID`` names standardized domain parameters (TR-03110 Part 3, Table 4).
    public var usesStandardizedDomainParameters: Bool {
        parameterID.map(Self.standardizedDomainParameterIDs.contains) ?? false
    }

    /// The protocol, the version and the parameter ID.
    public var description: String {
        "PACEInfo(\(`protocol`), version=\(version), parameterID=\(parameterID.map(String.init) ?? "nil"))"
    }

    /// Creates the entry from its decoded fields.
    init(protocol: PACEProtocol, version: Int, parameterID: Int?) {
        self.protocol = `protocol`
        self.version = version
        self.parameterID = parameterID
    }
}
