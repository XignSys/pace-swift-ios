internal import SwiftASN1

/// The PACE part of EF.CardAccess: the `PACEInfo`s and `PACEDomainParameterInfo`s of its `SecurityInfos` (TR-03110
/// Part 3, A.1.1.1 and A.1.2.1; ICAO 9303-11, sections 9.2 and 9.2.11), and the file as it was read.
///
/// EF.CardAccess is read without Secure Messaging and is not protected; it only tells which PACE the card offers.
///
/// ``description`` shows the counts only. A value type, `Sendable`.
public struct CardAccess: Sendable, Hashable, CustomStringConvertible {
    /// The position of the protocol in a `SecurityInfo`.
    private static let protocolIndex = 0

    /// The position of the required data in a `SecurityInfo`.
    private static let requiredDataIndex = 1

    /// The position of the optional data in a `SecurityInfo`.
    private static let optionalDataIndex = 2

    /// The numbers of elements a `SecurityInfo` may have (TR-03110 Part 3, A.1).
    private static let securityInfoSizes = 2...3

    /// The numbers of elements an `AlgorithmIdentifier` may have (TR-03110 Part 3, A.2.1).
    private static let algorithmIdentifierSizes = 1...2

    /// The data object exactly as it was given to ``init(encoded:)``.
    public let encoded: [UInt8]

    /// Every `PACEInfo`, in file order; empty if the file offers no PACE.
    public let paceInfos: [PACEInfo]

    /// Every `PACEDomainParameterInfo`, in file order.
    public let paceDomainParameterInfos: [PACEDomainParameterInfo]

    /// The numbers of entries.
    public var description: String {
        "CardAccess(paceInfos=\(paceInfos.count), paceDomainParameterInfos=\(paceDomainParameterInfos.count))"
    }

    /// Decodes the content of EF.CardAccess; BER and DER are accepted.
    ///
    /// The file must be one `SecurityInfos` SET without trailing bytes, and every `SecurityInfo` a SEQUENCE of a
    /// protocol object identifier, the required data and optional data (TR-03110 Part 3, A.1). `SecurityInfo`s of other
    /// protocols are skipped (ICAO 9303-11, section 9.2). Every `PACEInfo` and `PACEDomainParameterInfo` is checked
    /// against its ASN.1 definition, with a non-negative 32-bit version and parameter ID. The PACE entries must not be
    /// ambiguous, because MSE:Set AT names PACE by its protocol and domain parameter ID (TR-03110 Part 3, B.14.1):
    /// - no two `PACEInfo`s with the same protocol and parameter ID;
    /// - with more than one `PACEDomainParameterInfo`, each has a parameter ID (TR-03110 Part 3, A.1.1.1; ICAO 9303-11,
    ///   section 9.2.2), and no two have the same;
    /// - no `PACEDomainParameterInfo` uses an ID reserved for standardized domain parameters (TR-03110 Part 3, A.2.1).
    ///
    /// Entries that are only unusable are kept, so that the caller can tell what the card offers: a file without
    /// `PACEInfo` (ICAO 9303-11, section 4.2, step 1), a `PACEInfo` of version 1 or without parameter ID.
    ///
    /// - Parameter encoded: The `SecurityInfos` data object of the file, without anything after it. A file on a card
    ///   can be larger than the data object it holds, so the caller takes the length from the header of the object
    ///   and not from the end of the file.
    /// - Throws: ``ParseError`` if any of these rules is violated.
    public init(encoded: [UInt8]) throws(ParseError) {
        var paceInfos: [PACEInfo] = []
        var domainParameterInfos: [PACEDomainParameterInfo] = []

        for element in try Self.securityInfos(in: encoded) {
            guard element.identifier == .sequence, case .constructed(let fields) = element.content else {
                throw .securityInfoNotASequence
            }

            let securityInfo = Array(fields)

            guard Self.securityInfoSizes.contains(securityInfo.count) else {
                throw .securityInfoElementCount
            }

            guard let oid = Self.objectIdentifier(securityInfo[Self.protocolIndex]) else {
                throw .securityInfoWithoutProtocol
            }

            if let paceProtocol = PACEProtocol(oid: oid) {
                paceInfos.append(try Self.paceInfo(paceProtocol, securityInfo))
            } else if let family = PACEProtocol.Family(oid: oid) {
                domainParameterInfos.append(try Self.domainParameterInfo(family, securityInfo))
            }
        }

        try Self.requireUnambiguous(paceInfos, domainParameterInfos)
        self.encoded = encoded
        self.paceInfos = paceInfos
        paceDomainParameterInfos = domainParameterInfos
    }

    /// Finds the `PACEInfo` with a protocol and a parameter ID.
    ///
    /// - Parameters:
    ///   - protocol: The protocol.
    ///   - parameterID: The domain parameter ID.
    /// - Returns: The entry, or `nil` if the card offers no such PACE.
    public func paceInfo(protocol: PACEProtocol, parameterID: Int) -> PACEInfo? {
        paceInfos.first { $0.protocol == `protocol` && $0.parameterID == parameterID }
    }

    /// The elements of the `SecurityInfos` SET in `encoded`.
    private static func securityInfos(in encoded: [UInt8]) throws(ParseError) -> ASN1NodeCollection {
        let root: ASN1Node

        do {
            root = try BER.parse(encoded)
        } catch {
            throw .invalidASN1
        }

        guard root.identifier == .set, case .constructed(let elements) = root.content else {
            throw .notASet
        }

        return elements
    }

    /// `PACEInfo ::= SEQUENCE { protocol, version INTEGER, parameterId INTEGER OPTIONAL }`.
    private static func paceInfo(
        _ paceProtocol: PACEProtocol,
        _ securityInfo: [ASN1Node]
    ) throws(ParseError) -> PACEInfo {
        let version = try nonNegativeInteger(securityInfo[requiredDataIndex], field: .paceInfoVersion)
        let parameterID = try optionalParameterID(securityInfo, field: .paceInfoParameterID)

        return PACEInfo(protocol: paceProtocol, version: version, parameterID: parameterID)
    }

    /// `PACEDomainParameterInfo ::= SEQUENCE { protocol, domainParameter AlgorithmIdentifier, parameterId INTEGER
    /// OPTIONAL }`, where `AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER, parameters ANY OPTIONAL }`.
    private static func domainParameterInfo(
        _ family: PACEProtocol.Family,
        _ securityInfo: [ASN1Node]
    ) throws(ParseError) -> PACEDomainParameterInfo {
        let domainParameter = securityInfo[requiredDataIndex]

        guard domainParameter.identifier == .sequence, case .constructed(let fields) = domainParameter.content else {
            throw .domainParameterNotASequence
        }

        let algorithmIdentifier = Array(fields)

        guard algorithmIdentifierSizes.contains(algorithmIdentifier.count) else {
            throw .domainParameterElementCount
        }

        guard let algorithm = objectIdentifier(algorithmIdentifier[0]) else {
            throw .domainParameterWithoutAlgorithm
        }

        let parameterID = try optionalParameterID(securityInfo, field: .domainParameterInfoParameterID)

        return PACEDomainParameterInfo(
            family: family,
            algorithm: algorithm,
            domainParameter: Array(domainParameter.encodedBytes),
            parameterID: parameterID
        )
    }

    /// The dotted form of the object identifier in `node`, or `nil` if `node` is none.
    private static func objectIdentifier(_ node: ASN1Node) -> String? {
        guard node.identifier == .objectIdentifier else {
            return nil
        }

        return (try? ASN1ObjectIdentifier(berEncoded: node))?.description
    }

    /// The optional parameter ID of `securityInfo`.
    private static func optionalParameterID(
        _ securityInfo: [ASN1Node],
        field: IntegerField
    ) throws(ParseError) -> Int? {
        guard securityInfo.count > optionalDataIndex else {
            return nil
        }

        return try nonNegativeInteger(securityInfo[optionalDataIndex], field: field)
    }

    /// The value of the INTEGER in `node`, which must be non-negative and fit 32 bits as a signed value.
    private static func nonNegativeInteger(
        _ node: ASN1Node,
        field: IntegerField
    ) throws(ParseError) -> Int {
        guard node.identifier == .integer else {
            throw .notAnInteger(field)
        }

        guard let value = try? Int32(berEncoded: node), value >= 0 else {
            throw .integerOutOfRange(field)
        }

        return Int(value)
    }

    /// Refuses PACE entries that MSE:Set AT could not tell apart.
    private static func requireUnambiguous(
        _ paceInfos: [PACEInfo],
        _ domainParameterInfos: [PACEDomainParameterInfo]
    ) throws(ParseError) {
        guard Set(paceInfos.map(ProtocolAndParameterID.init)).count == paceInfos.count else {
            throw .duplicatePACEInfo
        }

        guard domainParameterInfos.count <= 1 || domainParameterInfos.allSatisfy({ $0.parameterID != nil }) else {
            throw .domainParameterInfoWithoutID
        }

        guard Set(domainParameterInfos.map(\.parameterID)).count == domainParameterInfos.count else {
            throw .duplicateDomainParameterInfo
        }

        let reserved = domainParameterInfos.contains { info in
            info.parameterID.map(PACEInfo.standardizedDomainParameterIDs.contains) ?? false
        }

        guard !reserved else {
            throw .domainParameterInfoWithReservedID
        }
    }

    /// What MSE:Set AT names a PACE by (TR-03110 Part 3, B.14.1).
    private struct ProtocolAndParameterID: Hashable {
        /// The protocol.
        let paceProtocol: PACEProtocol

        /// The domain parameter ID.
        let parameterID: Int?

        /// Takes both from `info`.
        init(_ info: PACEInfo) {
            paceProtocol = info.protocol
            parameterID = info.parameterID
        }
    }

    /// A structural rule of TR-03110 Part 3, A.1, or ICAO 9303-11, section 9.2, that the file breaks, or an ambiguity.
    public enum ParseError: Error, Hashable, CustomStringConvertible {
        /// The file is not a single valid BER object.
        case invalidASN1

        /// The file is not a SET of `SecurityInfo`s.
        case notASet

        /// A `SecurityInfo` is not a SEQUENCE.
        case securityInfoNotASequence

        /// A `SecurityInfo` does not have two or three elements.
        case securityInfoElementCount

        /// A `SecurityInfo` does not start with an OBJECT IDENTIFIER.
        case securityInfoWithoutProtocol

        /// A version or parameter ID is not an INTEGER.
        case notAnInteger(IntegerField)

        /// A version or parameter ID is not a non-negative 32-bit integer.
        case integerOutOfRange(IntegerField)

        /// The `domainParameter` of a `PACEDomainParameterInfo` is not a SEQUENCE.
        case domainParameterNotASequence

        /// The `domainParameter` of a `PACEDomainParameterInfo` does not have one or two elements.
        case domainParameterElementCount

        /// The `domainParameter` of a `PACEDomainParameterInfo` does not start with an OBJECT IDENTIFIER.
        case domainParameterWithoutAlgorithm

        /// Two `PACEInfo`s have the same protocol and parameter ID.
        case duplicatePACEInfo

        /// One of several `PACEDomainParameterInfo`s has no parameter ID.
        case domainParameterInfoWithoutID

        /// Two `PACEDomainParameterInfo`s have the same parameter ID.
        case duplicateDomainParameterInfo

        /// A `PACEDomainParameterInfo` uses a parameter ID reserved for standardized domain parameters.
        case domainParameterInfoWithReservedID

        /// The rule, in English; never content of the file.
        public var description: String {
            switch self {
            case .invalidASN1:
                "EF.CardAccess is not a single valid ASN.1 object."
            case .notASet:
                "EF.CardAccess is not a SET of SecurityInfos."
            case .securityInfoNotASequence:
                "A SecurityInfo is not a SEQUENCE."
            case .securityInfoElementCount:
                "A SecurityInfo does not have two or three elements."
            case .securityInfoWithoutProtocol:
                "A SecurityInfo does not start with an OBJECT IDENTIFIER."
            case .notAnInteger(let field):
                "The \(field.description) is not an INTEGER."
            case .integerOutOfRange(let field):
                "The \(field.description) is not a non-negative 32-bit integer."
            case .domainParameterNotASequence:
                "The domainParameter of a PACEDomainParameterInfo is not a SEQUENCE."
            case .domainParameterElementCount:
                "The domainParameter of a PACEDomainParameterInfo does not have one or two elements."
            case .domainParameterWithoutAlgorithm:
                "The domainParameter of a PACEDomainParameterInfo has no algorithm OID."
            case .duplicatePACEInfo:
                "Two PACEInfos have the same protocol and parameter ID."
            case .domainParameterInfoWithoutID:
                "With several PACEDomainParameterInfos, each must have a parameter ID."
            case .duplicateDomainParameterInfo:
                "Two PACEDomainParameterInfos have the same parameter ID."
            case .domainParameterInfoWithReservedID:
                "A PACEDomainParameterInfo uses a parameter ID reserved for standardized ones."
            }
        }
    }

    /// The INTEGER fields of the PACE entries.
    public enum IntegerField: Sendable, Hashable, CustomStringConvertible {
        /// The version of a `PACEInfo`.
        case paceInfoVersion

        /// The parameter ID of a `PACEInfo`.
        case paceInfoParameterID

        /// The parameter ID of a `PACEDomainParameterInfo`.
        case domainParameterInfoParameterID

        /// The name of the field.
        public var description: String {
            switch self {
            case .paceInfoVersion:
                "PACEInfo version"
            case .paceInfoParameterID:
                "PACEInfo parameterId"
            case .domainParameterInfoParameterID:
                "PACEDomainParameterInfo parameterId"
            }
        }
    }
}
