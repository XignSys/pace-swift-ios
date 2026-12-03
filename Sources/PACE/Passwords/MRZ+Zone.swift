import PACECrypto

extension MRZ {
    /// Creates the password from the whole machine readable zone of a TD1 size document as ASCII bytes, see
    /// ``init(zone:)``, and overwrites `zone` with zero bytes, also when it is refused.
    ///
    /// Other copies of the array that share or shared its storage are not overwritten; pass an array that has no other
    /// copies.
    ///
    /// - Parameter zone: The characters of the zone; overwritten.
    /// - Throws: ``InputError`` if a rule is broken.
    public init(takingOverZone zone: inout [UInt8]) throws(InputError) {
        try self.init(zone: SecretBytes(takingOver: &zone))
    }

    /// Creates the password from the whole machine readable zone of a TD1 size document, such as an ID card.
    ///
    /// The zone is three lines of 30 characters (ICAO 9303-5, section 4.2.2), given one after the other, with or
    /// without a line break (line feed, or carriage return and line feed) after each line. The zones of other formats
    /// are refused: for a passport (TD3) or a TD2 document, take the MRZ information from the lower line and use
    /// ``init(information:)``.
    ///
    /// The MRZ information is read from the document number with its check digit (characters 6 to 15 of the upper
    /// line) and the date of birth and the date of expiry with their check digits (characters 1 to 7 and 9 to 15 of
    /// the middle line; ICAO 9303-5, sections 4.2.2.1, 4.2.2.2 and 4.2.4). If a filler stands in place of the document
    /// number's check digit, the number has more than nine characters: its remaining characters are at the beginning of
    /// the optional data (characters 16 to 30 of the upper line), followed by the check digit and a filler (ICAO
    /// 9303-5, note j to section 4.2.2), and the complete number is used (ICAO 9303-11, note to Table 14).
    ///
    /// Every rule of ``init(information:)`` applies to these fields, and their three check digits are verified. The
    /// rest of the zone is not checked: neither the other fields, such as the names, nor the composite check digit, so
    /// that a character misread outside the three fields does not refuse the password.
    ///
    /// - Parameter zone: The zone as ASCII bytes; released, and so overwritten, when the password is built or refused.
    /// - Throws: ``InputError/notTD1Zone``, then ``InputError/incompleteTruncatedDocumentNumber``, then the errors of
    ///   ``init(information:)`` after ``InputError/informationTooShort``: the first broken rule in this order.
    public init(zone: consuming SecretBytes) throws(InputError) {
        let lines = try Self.copyTD1Lines(of: zone)

        try self.init(information: Self.readTD1Information(from: lines))
    }

    /// The layout of a TD1 zone (ICAO 9303-5, section 4.2.2), as indices from 0 of its 90 characters without line
    /// breaks.
    private enum TD1 {
        /// Characters of one line.
        static let lineLength = 30

        /// Characters of the zone: the upper, the middle and the lower line.
        static let length = 3 * lineLength

        /// The document number, positions 6 to 14 of the upper line (section 4.2.2.1).
        static let documentNumber = 5

        /// The check digit of the document number, position 15 of the upper line (section 4.2.4).
        static let documentNumberCheckDigit = documentNumber + Format.documentNumberLength

        /// The optional data elements, positions 16 to 30 of the upper line (section 4.2.2.1).
        static let optionalData = documentNumberCheckDigit + 1

        /// The date of birth, positions 1 to 6 of the middle line, then its check digit (section 4.2.2.2).
        static let dateOfBirth = lineLength

        /// The date of expiry, positions 9 to 14 of the middle line, then its check digit (section 4.2.2.2).
        static let dateOfExpiry = lineLength + 8

        /// A truncated document number has at least one remaining character, then its check digit (note j).
        static let minimumRemainderLength = 2

        /// The line feed.
        static let lineFeed = UInt8(ascii: "\n")

        /// The carriage return.
        static let carriageReturn = UInt8(ascii: "\r")
    }

    /// The lines of the TD1 zone in `value` without their line breaks: 90 characters, with line breaks only after a
    /// complete line.
    ///
    /// - Throws: ``InputError/notTD1Zone`` for anything else.
    private static func copyTD1Lines(of value: borrowing SecretBytes) throws(InputError) -> SecretBytes {
        var zone = SecretBytes(count: TD1.length)
        var length = 0

        for index in 0..<value.count {
            let character = value.byte(at: index)
            let isLineBreak = character == TD1.lineFeed || character == TD1.carriageReturn

            if isLineBreak {
                guard length > 0, length.isMultiple(of: TD1.lineLength) else {
                    throw .notTD1Zone
                }

                continue
            }

            guard length < TD1.length else {
                throw .notTD1Zone
            }

            zone.setByte(character, at: length)
            length += 1
        }

        guard length == TD1.length else {
            throw .notTD1Zone
        }

        return zone
    }

    /// The MRZ information of the TD1 `zone`, 90 characters without line breaks; ``init(information:)`` checks its
    /// fields.
    ///
    /// - Throws: ``InputError/incompleteTruncatedDocumentNumber`` if the document number is marked as truncated and the
    ///   optional data does not complete it.
    private static func readTD1Information(from zone: borrowing SecretBytes) throws(InputError) -> SecretBytes {
        var remainderLength: Int?

        if zone.byte(at: TD1.documentNumberCheckDigit) == Format.filler {
            // The remaining characters of a truncated number and its check digit end before the first filler of the
            // optional data.
            let remainderEnd = (TD1.optionalData..<TD1.lineLength).first { zone.byte(at: $0) == Format.filler }

            guard let remainderEnd, remainderEnd - TD1.optionalData >= TD1.minimumRemainderLength else {
                throw .incompleteTruncatedDocumentNumber
            }

            remainderLength = remainderEnd - TD1.optionalData
        }

        // The nine characters of the field, then the check digit or the remainder that ends with it.
        let numberLength = Format.documentNumberLength + (remainderLength ?? 1)
        var information = SecretBytes(count: numberLength + Format.datesWithCheckDigits)
        let dateLength = Format.dateLength + 1
        var position = 0

        copy(zone, from: TD1.documentNumber, count: Format.documentNumberLength, to: &information, at: &position)

        if let remainderLength {
            copy(zone, from: TD1.optionalData, count: remainderLength, to: &information, at: &position)
        } else {
            copy(zone, from: TD1.documentNumberCheckDigit, count: 1, to: &information, at: &position)
        }

        copy(zone, from: TD1.dateOfBirth, count: dateLength, to: &information, at: &position)
        copy(zone, from: TD1.dateOfExpiry, count: dateLength, to: &information, at: &position)

        return information
    }

    /// Copies `count` characters of `zone` from `start` to `information` at `position`, and moves `position` behind
    /// them.
    private static func copy(
        _ zone: borrowing SecretBytes,
        from start: Int,
        count: Int,
        to information: inout SecretBytes,
        at position: inout Int
    ) {
        for index in start..<start + count {
            information.setByte(zone.byte(at: index), at: position)
            position += 1
        }
    }
}
