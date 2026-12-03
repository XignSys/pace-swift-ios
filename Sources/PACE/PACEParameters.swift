/// What PACE runs with: the protocol and the domain parameter ID of a `PACEInfo` in EF.CardAccess, and optionally the
/// Certificate Holder Authorization Template and the certificate extensions (TR-03110 Part 3, B.1 and B.14.1).
///
/// MSE:Set AT always carries the domain parameter ID in data object `84`, so the chip uses exactly the domain
/// parameters chosen here. The CHAT is needed when Terminal Authentication version 2 follows PACE (TR-03110 Part 3,
/// B.14.1); the chip then returns the CA references (B.1). The certificate extensions are needed as well if the chip
/// supports Authorization Extensions, which it declares in the CardInfo of EF.CardAccess (A.1.1.7); otherwise they
/// should be left out (B.14.1). The caller chooses both, from the terminal's certificate and the authorization it needs
/// (TR-03110 Part 2, section 2.7.1); the library does not read CardInfo.
///
/// A value type, `Sendable`.
public struct PACEParameters: Sendable, Hashable, CustomStringConvertible {
    /// The PACE protocol.
    public let `protocol`: PACEProtocol

    /// The domain parameter ID, the `parameterId` of the `PACEInfo`.
    public let domainParameterID: Int

    /// The DER encoding of the CHAT `7F4C`, or `nil` if PACE runs without one.
    public let chat: [UInt8]?

    /// The DER encoding of the certificate extensions `65`, or `nil` if PACE runs without them.
    ///
    /// MSE:Set AT sends them unchanged after the CHAT (TR-03110 Part 3, B.1).
    public let certificateExtensions: [UInt8]?

    /// The protocol, the domain parameter ID and whether there are a CHAT and certificate extensions.
    public var description: String {
        "PACEParameters(\(`protocol`), domainParameterID=\(domainParameterID), chat=\(chat != nil), "
            + "certificateExtensions=\(certificateExtensions != nil))"
    }

    /// Creates the parameters.
    ///
    /// - Parameters:
    ///   - protocol: The PACE protocol.
    ///   - domainParameterID: The domain parameter ID.
    ///   - chat: The DER encoding of the Certificate Holder Authorization Template.
    ///   - certificateExtensions: The DER encoding of the certificate extensions; only with a CHAT.
    /// - Throws: ``InputError`` if a rule is broken.
    public init(
        protocol: PACEProtocol,
        domainParameterID: Int,
        chat: [UInt8]? = nil,
        certificateExtensions: [UInt8]? = nil
    ) throws(InputError) {
        guard domainParameterID >= 0 else {
            throw .negativeDomainParameterID
        }

        if let chat, !CertificateHolderAuthorizationTemplate.isOneDataObject(chat) {
            throw .invalidCHAT
        }

        if let certificateExtensions {
            guard CertificateExtensions.isValid(certificateExtensions) else {
                throw .invalidCertificateExtensions
            }

            guard chat != nil else {
                throw .certificateExtensionsWithoutCHAT
            }
        }

        guard
            PACECommands.mseSetATFitsShortLength(
                protocol: `protocol`,
                chat: chat,
                certificateExtensions: certificateExtensions
            )
        else {
            throw .tooLongForShortLength
        }

        self.protocol = `protocol`
        self.domainParameterID = domainParameterID
        self.chat = chat
        self.certificateExtensions = certificateExtensions
    }

    /// The parameters the library prefers among those a card offers: the first implemented PACE variant, in the
    /// library's order of preference, for which EF.CardAccess has a `PACEInfo` of version 2.
    ///
    /// The order of the entries in the file does not matter. The order of preference: first ECDH, Generic Mapping and
    /// AES-128 on brainpoolP256r1 (ID 13), the baseline of BSI TR-03116-2; then Generic Mapping before Chip
    /// Authentication Mapping, each with AES-256, AES-192 and AES-128, each on the larger standardized domain
    /// parameters first (the higher IDs of TR-03110 Part 3, Table 4). A card that offers only Chip Authentication
    /// Mapping gets it. The deprecated IDs 8 and 9 are never chosen by default, but can be given to
    /// ``init(protocol:domainParameterID:chat:certificateExtensions:)``.
    ///
    /// - Parameters:
    ///   - cardAccess: The card's EF.CardAccess.
    ///   - chat: The DER encoding of the Certificate Holder Authorization Template.
    ///   - certificateExtensions: The DER encoding of the certificate extensions; only with a CHAT.
    /// - Returns: The parameters, or `nil` if the card offers nothing the library implements.
    /// - Throws: ``InputError`` if `chat` or `certificateExtensions` break a rule.
    public static func defaultChoice(
        for cardAccess: CardAccess,
        chat: [UInt8]? = nil,
        certificateExtensions: [UInt8]? = nil
    ) throws(InputError) -> PACEParameters? {
        for (paceProtocol, parameterID) in ImplementedPACE.preferredVariants {
            let info = cardAccess.paceInfo(protocol: paceProtocol, parameterID: parameterID)

            guard info?.version == ImplementedPACE.version else {
                continue
            }

            return try PACEParameters(
                protocol: paceProtocol,
                domainParameterID: parameterID,
                chat: chat,
                certificateExtensions: certificateExtensions
            )
        }

        return nil
    }

    /// A rule of the PACE parameters that the input breaks.
    public enum InputError: Error, Hashable, CustomStringConvertible {
        /// The domain parameter ID is negative.
        case negativeDomainParameterID

        /// The CHAT is not exactly one DER-encoded data object with the tag `7F4C` (TR-03110 Part 3, B.14.1 and C.1.5).
        case invalidCHAT

        /// The certificate extensions are not exactly one DER-encoded data object with the tag `65` that holds one or
        /// more discretionary data templates `73`, each an object identifier followed by at least one data object
        /// (TR-03110 Part 3, C.3). The data objects after the object identifier are not checked.
        case invalidCertificateExtensions

        /// There are certificate extensions without a CHAT; both serve Terminal Authentication version 2 (TR-03110
        /// Part 3, B.14.1).
        case certificateExtensionsWithoutCHAT

        /// MSE:Set AT with the CHAT and the certificate extensions would not fit short length, also when protected by
        /// Secure Messaging for PACE through a channel; MSE:Set AT is not among the commands that may use extended
        /// length (TR-03110 Part 3, B.12.2).
        case tooLongForShortLength

        /// The rule, in English; never the input.
        public var description: String {
            switch self {
            case .negativeDomainParameterID:
                "The domain parameter ID must not be negative."
            case .invalidCHAT:
                "The CHAT must be exactly one DER-encoded data object with the tag 7F4C."
            case .invalidCertificateExtensions:
                "The certificate extensions must be exactly one DER-encoded data object with the tag 65 that holds "
                    + "discretionary data templates 73, each an object identifier followed by data objects."
            case .certificateExtensionsWithoutCHAT:
                "Certificate extensions need a CHAT."
            case .tooLongForShortLength:
                "The CHAT and the certificate extensions are too long for MSE:Set AT in short length."
            }
        }
    }
}
