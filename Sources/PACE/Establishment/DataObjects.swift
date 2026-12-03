internal import SwiftASN1

/// The dynamic authentication data `7C` of General Authenticate: a constructed application object that holds
/// context-specific primitive data objects such as `80` to `88` (TR-03110 Part 3, B.1 and B.11.1).
enum DynamicAuthenticationData {
    /// One context-specific primitive data object.
    struct DataObject: Equatable {
        /// The tag number; `0` stands for `80`, `8` for `88`.
        let tag: UInt

        /// The value.
        let value: [UInt8]
    }

    /// Encrypted nonce, in the response to step 1.
    static let encryptedNonce: UInt = 0x00

    /// The terminal's mapping data, in step 2.
    static let terminalMappingData: UInt = 0x01

    /// The chip's mapping data, in the response to step 2.
    static let chipMappingData: UInt = 0x02

    /// The terminal's ephemeral public key, in step 3.
    static let terminalPublicKey: UInt = 0x03

    /// The chip's ephemeral public key, in the response to step 3.
    static let chipPublicKey: UInt = 0x04

    /// The terminal's authentication token, in step 4.
    static let terminalToken: UInt = 0x05

    /// The chip's authentication token, in the response to step 4.
    static let chipToken: UInt = 0x06

    /// The most recent Certification Authority Reference, in the response to step 4 (conditional).
    static let caReference: UInt = 0x07

    /// The previous Certification Authority Reference, in the response to step 4 (conditional).
    static let previousCAReference: UInt = 0x08

    /// The Encrypted Chip Authentication Data, in the response to step 4 with Chip Authentication Mapping only (ICAO
    /// 9303-11, section 4.4.4).
    static let encryptedChipAuthenticationData: UInt = 0x0A

    /// Application tag number of `7C`.
    private static let tagNumber: UInt = 0x1C

    /// Encodes `7C` with `objects`, in order.
    static func encode(_ objects: [DataObject]) -> [UInt8] {
        var serializer = DER.Serializer()

        let identifier = ASN1Identifier(tagWithNumber: tagNumber, tagClass: .application)

        serializer.appendConstructedNode(identifier: identifier) { coder in
            for object in objects {
                coder.appendContextPrimitive(tag: object.tag, value: object.value)
            }
        }

        return serializer.serializedBytes
    }

    /// Decodes `7C` and returns its data objects in order, or `nil` if `encoded` is not one `7C` without trailing bytes
    /// that holds only context-specific primitive data objects, all in DER.
    static func decode(_ encoded: [UInt8]) -> [DataObject]? {
        guard
            let root = try? DER.parse(encoded),
            root.identifier == ASN1Identifier(tagWithNumber: tagNumber, tagClass: .application),
            case .constructed(let children) = root.content
        else {
            return nil
        }

        var objects: [DataObject] = []

        for child in children {
            guard child.identifier.tagClass == .contextSpecific, case .primitive(let value) = child.content else {
                return nil
            }

            objects.append(DataObject(tag: child.identifier.tagNumber, value: Array(value)))
        }

        return objects
    }
}

/// The Certificate Holder Authorization Template `7F4C` that MSE:Set AT carries (TR-03110 Part 3, B.14.1 and C.1.5).
enum CertificateHolderAuthorizationTemplate {
    /// Application tag number of `7F4C`.
    private static let tagNumber: UInt = 0x4C

    /// Whether `encoded` is exactly one DER-encoded data object with the tag `7F4C`, nothing before or after it.
    ///
    /// Its content, an object identifier and the discretionary data `53` (C.1.5), is not checked.
    static func isOneDataObject(_ encoded: [UInt8]) -> Bool {
        guard let root = try? DER.parse(encoded), case .constructed = root.content else {
            return false
        }

        return root.identifier == ASN1Identifier(tagWithNumber: tagNumber, tagClass: .application)
    }
}

/// The certificate extensions `65` that MSE:Set AT carries after the CHAT (TR-03110 Part 3, B.1, B.14.1 and C.3).
enum CertificateExtensions {
    /// Application tag number of `65`, the certificate extensions (C.3, Table 27).
    private static let tagNumber: UInt = 0x05

    /// Application tag number of `73`, a discretionary data template (C.3, Table 27).
    private static let templateTagNumber: UInt = 0x13

    /// A template holds an object identifier and at least one data object with the extension (C.3).
    private static let minimumTemplateElements = 2

    /// Whether `encoded` is exactly one DER-encoded data object `65` with one or more discretionary data templates
    /// `73`, each an object identifier followed by at least one data object (C.3; C.3.1 for Authorization Extensions),
    /// and nothing before or after it.
    ///
    /// The data objects after the object identifier are not checked: C.3.1 calls the bit mask of an Authorization
    /// Extension a discretionary data object without naming its tag, and C.3.2 uses context-specific data objects.
    static func isValid(_ encoded: [UInt8]) -> Bool {
        guard
            let root = try? DER.parse(encoded),
            root.identifier == ASN1Identifier(tagWithNumber: tagNumber, tagClass: .application),
            case .constructed(let templates) = root.content
        else {
            return false
        }

        var count = 0

        for template in templates {
            guard isTemplate(template) else {
                return false
            }

            count += 1
        }

        return count > 0
    }

    private static func isTemplate(_ node: ASN1Node) -> Bool {
        guard
            node.identifier == ASN1Identifier(tagWithNumber: templateTagNumber, tagClass: .application),
            case .constructed(let elements) = node.content
        else {
            return false
        }

        let objects = Array(elements)

        guard objects.count >= minimumTemplateElements, objects[0].identifier == .objectIdentifier else {
            return false
        }

        return (try? ASN1ObjectIdentifier(derEncoded: objects[0])) != nil
    }
}

extension DER.Serializer {
    /// Appends a context-specific primitive data object.
    mutating func appendContextPrimitive(tag: UInt, value: [UInt8]) {
        appendPrimitiveNode(identifier: ASN1Identifier(tagWithNumber: tag, tagClass: .contextSpecific)) { bytes in
            bytes.append(contentsOf: value)
        }
    }
}

extension ASN1ObjectIdentifier {
    /// The object identifier with the dotted form `dotted`.
    init(dotted: String) throws {
        try self.init(elements: dotted.split(separator: ".").compactMap { UInt($0) })
    }
}
