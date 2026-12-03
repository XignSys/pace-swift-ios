/// Certificate extensions `65` built from TR-03110 Part 3, C.3 and C.3.1, and the Authorization Extensions of TR-03110
/// Part 4, section 2.2.3.2 (id-eIDAccess and id-specialFunctions under id-AT `0.4.0.127.0.7.3.1.2.2`).
///
/// No published example contains `65`; the bit masks are put into a discretionary data object `53` (Part 3, Table 27).
enum CertificateExtensionsMother {
    /// id-eIDAccess, `0.4.0.127.0.7.3.1.2.2.1` (Part 4, section 2.2.3.2), DER-encoded.
    static let eIDAccessOID = hex("06 0A 04 00 7F 00 07 03 01 02 02 01")

    /// id-specialFunctions, `0.4.0.127.0.7.3.1.2.2.2` (Part 4, section 2.2.3.2), DER-encoded.
    static let specialFunctionsOID = hex("06 0A 04 00 7F 00 07 03 01 02 02 02")

    /// An eID access extension with the 48-bit mask of Part 4, Table 5: Compare DG1 only.
    static let eIDAccess = extensions(template(eIDAccessOID, tlv(0x53, hex("00 00 00 00 00 01"))))

    /// Both extensions; special functions with PSC only (Part 4, Table 6).
    static let eIDAccessAndSpecialFunctions = extensions(
        template(eIDAccessOID, tlv(0x53, hex("00 00 00 00 00 01"))),
        template(specialFunctionsOID, tlv(0x53, hex("80")))
    )

    /// The longest bit mask `ofSize(_:)` tries.
    private static let maximumMask = 240

    /// One eID access extension whose encoding has exactly `size` bytes, between 19 and 261; the lengths of the data
    /// objects leave a few sizes out.
    static func ofSize(_ size: Int) -> [UInt8] {
        for maskLength in 1...maximumMask {
            let encoded = extensions(template(eIDAccessOID, tlv(0x53, [UInt8](repeating: 0, count: maskLength))))

            if encoded.count == size {
                return encoded
            }
        }

        preconditionFailure("No certificate extensions of \(size) bytes.")
    }

    /// `65` with `templates`.
    static func extensions(_ templates: [UInt8]...) -> [UInt8] {
        tlv(0x65, templates.flatMap { $0 })
    }

    /// `73` with `objects`.
    static func template(_ objects: [UInt8]...) -> [UInt8] {
        tlv(0x73, objects.flatMap { $0 })
    }

    /// A DER data object with a one-byte `tag` and a value of at most 255 bytes.
    static func tlv(_ tag: UInt8, _ value: [UInt8]) -> [UInt8] {
        [tag] + (value.count < 0x80 ? [UInt8(value.count)] : [0x81, UInt8(value.count)]) + value
    }
}
