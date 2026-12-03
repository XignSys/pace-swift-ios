/// The PACE protocols a `PACEInfo` may name: mapping, key agreement and the cipher of the session keys, identified by
/// an object identifier under `id-PACE` (TR-03110 Part 3, A.1.1.1; ICAO 9303-11, sections 9.2.1 and 9.2.3).
///
/// The protocols that use 3DES are deprecated (TR-03110 Part 3, A.1.1.1). That a protocol is listed here does not mean
/// that the library implements it.
public enum PACEProtocol: Sendable, Hashable, CaseIterable {
    /// `id-PACE-DH-GM-3DES-CBC-CBC`.
    case dhGM3DES

    /// `id-PACE-DH-GM-AES-CBC-CMAC-128`.
    case dhGMAES128

    /// `id-PACE-DH-GM-AES-CBC-CMAC-192`.
    case dhGMAES192

    /// `id-PACE-DH-GM-AES-CBC-CMAC-256`.
    case dhGMAES256

    /// `id-PACE-ECDH-GM-3DES-CBC-CBC`.
    case ecdhGM3DES

    /// `id-PACE-ECDH-GM-AES-CBC-CMAC-128`.
    case ecdhGMAES128

    /// `id-PACE-ECDH-GM-AES-CBC-CMAC-192`.
    case ecdhGMAES192

    /// `id-PACE-ECDH-GM-AES-CBC-CMAC-256`.
    case ecdhGMAES256

    /// `id-PACE-DH-IM-3DES-CBC-CBC`.
    case dhIM3DES

    /// `id-PACE-DH-IM-AES-CBC-CMAC-128`.
    case dhIMAES128

    /// `id-PACE-DH-IM-AES-CBC-CMAC-192`.
    case dhIMAES192

    /// `id-PACE-DH-IM-AES-CBC-CMAC-256`.
    case dhIMAES256

    /// `id-PACE-ECDH-IM-3DES-CBC-CBC`.
    case ecdhIM3DES

    /// `id-PACE-ECDH-IM-AES-CBC-CMAC-128`.
    case ecdhIMAES128

    /// `id-PACE-ECDH-IM-AES-CBC-CMAC-192`.
    case ecdhIMAES192

    /// `id-PACE-ECDH-IM-AES-CBC-CMAC-256`.
    case ecdhIMAES256

    /// `id-PACE-ECDH-CAM-AES-CBC-CMAC-128` (ICAO 9303-11 only).
    case ecdhCAMAES128

    /// `id-PACE-ECDH-CAM-AES-CBC-CMAC-192` (ICAO 9303-11 only).
    case ecdhCAMAES192

    /// `id-PACE-ECDH-CAM-AES-CBC-CMAC-256` (ICAO 9303-11 only).
    case ecdhCAMAES256

    /// The mapping and key agreement, which a `PACEDomainParameterInfo` names on its own.
    public var family: Family {
        switch self {
        case .dhGM3DES, .dhGMAES128, .dhGMAES192, .dhGMAES256:
            .dhGM
        case .ecdhGM3DES, .ecdhGMAES128, .ecdhGMAES192, .ecdhGMAES256:
            .ecdhGM
        case .dhIM3DES, .dhIMAES128, .dhIMAES192, .dhIMAES256:
            .dhIM
        case .ecdhIM3DES, .ecdhIMAES128, .ecdhIMAES192, .ecdhIMAES256:
            .ecdhIM
        case .ecdhCAMAES128, .ecdhCAMAES192, .ecdhCAMAES256:
            .ecdhCAM
        }
    }

    /// The symmetric cipher and MAC of the session keys.
    public var cipher: Cipher {
        switch self {
        case .dhGM3DES, .ecdhGM3DES, .dhIM3DES, .ecdhIM3DES:
            .tripleDES
        case .dhGMAES128, .ecdhGMAES128, .dhIMAES128, .ecdhIMAES128, .ecdhCAMAES128:
            .aes128
        case .dhGMAES192, .ecdhGMAES192, .dhIMAES192, .ecdhIMAES192, .ecdhCAMAES192:
            .aes192
        case .dhGMAES256, .ecdhGMAES256, .dhIMAES256, .ecdhIMAES256, .ecdhCAMAES256:
            .aes256
        }
    }

    /// The object identifier in dotted form, `{family cipher}`.
    public var oid: String {
        "\(family.oid).\(cipher.arc)"
    }

    /// The mapping of the ``family``.
    public var mapping: Mapping {
        family.mapping
    }

    /// The key agreement of the ``family``.
    public var keyAgreement: KeyAgreement {
        family.keyAgreement
    }

    /// Finds the protocol with a dotted object identifier.
    ///
    /// - Parameter oid: The object identifier; `nil` results if it is not a PACE protocol.
    public init?(oid: String) {
        guard let match = Self.allCases.first(where: { $0.oid == oid }) else {
            return nil
        }

        self = match
    }

    /// A mapping with a key agreement, the parent arc of the protocols that use it and the type of a
    /// `PACEDomainParameterInfo` (TR-03110 Part 3, A.1.1.1; ICAO 9303-11, sections 9.2.2 and 9.2.3).
    public enum Family: Sendable, Hashable, CaseIterable {
        /// `id-PACE-DH-GM`: `{id-PACE 1}`.
        case dhGM

        /// `id-PACE-ECDH-GM`: `{id-PACE 2}`.
        case ecdhGM

        /// `id-PACE-DH-IM`: `{id-PACE 3}`.
        case dhIM

        /// `id-PACE-ECDH-IM`: `{id-PACE 4}`.
        case ecdhIM

        /// `id-PACE-ECDH-CAM`: `{id-PACE 6}` (ICAO 9303-11 only).
        case ecdhCAM

        /// The mapping.
        public var mapping: Mapping {
            switch self {
            case .dhGM, .ecdhGM:
                .generic
            case .dhIM, .ecdhIM:
                .integrated
            case .ecdhCAM:
                .chipAuthentication
            }
        }

        /// The key agreement.
        public var keyAgreement: KeyAgreement {
            switch self {
            case .dhGM, .dhIM:
                .dh
            case .ecdhGM, .ecdhIM, .ecdhCAM:
                .ecdh
            }
        }

        /// The object identifier in dotted form.
        public var oid: String {
            "\(ObjectIdentifiers.pace).\(arc)"
        }

        /// The last arc of the object identifier.
        private var arc: Int {
            switch self {
            case .dhGM:
                1
            case .ecdhGM:
                2
            case .dhIM:
                3
            case .ecdhIM:
                4
            case .ecdhCAM:
                6
            }
        }

        /// Finds the family with a dotted object identifier.
        ///
        /// - Parameter oid: The object identifier; `nil` results if it is not one of the families.
        public init?(oid: String) {
            guard let match = Self.allCases.first(where: { $0.oid == oid }) else {
                return nil
            }

            self = match
        }
    }

    /// The mapping of the nonce to a new generator (TR-03110 Part 3, A.3.4 and A.3.5; ICAO 9303-11, section 4.4.3.3).
    public enum Mapping: Sendable, Hashable {
        /// Generic Mapping.
        case generic

        /// Integrated Mapping.
        case integrated

        /// Chip Authentication Mapping (ICAO 9303-11 only).
        case chipAuthentication
    }

    /// The key agreement.
    public enum KeyAgreement: Sendable, Hashable {
        /// Diffie-Hellman.
        case dh

        /// Elliptic curve Diffie-Hellman.
        case ecdh
    }

    /// The symmetric cipher and MAC of the session keys, the last arc of the protocol's object identifier.
    public enum Cipher: Sendable, Hashable {
        /// 3DES in CBC mode with the retail MAC: `{family 1}`; deprecated.
        case tripleDES

        /// AES-128 in CBC mode with CMAC: `{family 2}`.
        case aes128

        /// AES-192 in CBC mode with CMAC: `{family 3}`.
        case aes192

        /// AES-256 in CBC mode with CMAC: `{family 4}`.
        case aes256

        /// The last arc of the protocol's object identifier.
        var arc: Int {
            switch self {
            case .tripleDES:
                1
            case .aes128:
                2
            case .aes192:
                3
            case .aes256:
                4
            }
        }
    }
}
