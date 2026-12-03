import PACECrypto

/// The MRZ password: the MRZ information, that is the document number, the date of birth and the date of expiry, each
/// followed by its check digit, as they appear in the machine readable zone (ICAO 9303-11, section 4.3.2 and Table 14).
///
/// ``init(documentNumber:dateOfBirth:dateOfExpiry:)`` builds it from the three fields and computes the check digits
/// (ICAO 9303-3, section 4.9), so the caller needs no knowledge of the MRZ format. ``init(takingOverInformation:)`` and
/// ``init(information:)`` take the MRZ information as it was read from the zone instead and verify its check digits.
/// ``init(takingOverZone:)`` and ``init(zone:)`` take the whole zone of a TD1 size document, such as an ID card, and
/// read the MRZ information from it.
///
/// See ``PACEPassword`` for the ownership of the characters. Noncopyable and not `Sendable`.
public struct MRZ: ~Copyable {
    /// `01`, the MRZ (TR-03110 Part 3, B.14.1).
    static let passwordReference: UInt8 = 0x01

    /// The MRZ information, the input of the password encoding (ICAO 9303-11, section 4.3.2).
    var information: SecretBytes

    /// Creates the password from its three fields, which it consumes, and computes the check digits.
    ///
    /// - Parameters:
    ///   - documentNumber: The complete document number.
    ///   - dateOfBirth: The date of birth, which may have unknown parts.
    ///   - dateOfExpiry: The date of expiry, which must be complete (ICAO 9303-3, section 4.8).
    /// - Throws: ``InputError/incompleteDateOfExpiry`` if `dateOfExpiry` has unknown parts.
    public init(
        documentNumber: consuming DocumentNumber,
        dateOfBirth: consuming Date,
        dateOfExpiry: consuming Date
    ) throws(InputError) {
        guard dateOfExpiry.bytes.allBytesSatisfy({ $0 != Format.filler }) else {
            throw .incompleteDateOfExpiry
        }

        var information = SecretBytes(
            count: documentNumber.bytes.count + 2 * Format.dateLength + Format.fieldsWithCheckDigit
        )
        var position = 0

        Self.append(documentNumber.bytes, to: &information, at: &position)
        Self.append(dateOfBirth.bytes, to: &information, at: &position)
        Self.append(dateOfExpiry.bytes, to: &information, at: &position)
        self.information = information
    }

    /// Creates the password from the MRZ information as ASCII bytes and overwrites `information` with zero bytes, also
    /// when it is refused.
    ///
    /// Other copies of the array that share or shared its storage are not overwritten; pass an array that has no other
    /// copies.
    ///
    /// - Parameter information: The MRZ information, see ``init(information:)``; overwritten.
    /// - Throws: ``InputError`` if a rule is broken.
    public init(takingOverInformation information: inout [UInt8]) throws(InputError) {
        try self.init(information: SecretBytes(takingOver: &information))
    }

    /// Creates the password from the MRZ information exactly as it appears in the machine readable zone: the document
    /// number with its check digit, the date of birth with its check digit and the date of expiry with its check digit,
    /// without separators (ICAO 9303-11, section 4.3.2 and Appendix D.2).
    ///
    /// For a passport (TD3) or a TD2 document, these are the characters 1 to 10, 14 to 20 and 22 to 28 of the lower
    /// line of the zone (ICAO 9303-4 and ICAO 9303-6, section 4.2.4). For a document number longer than nine
    /// characters, the complete number is given, followed by its check digit (ICAO 9303-11, note to Table 14).
    ///
    /// Every rule of ``DocumentNumber`` and ``Date`` applies, except that lower-case letters are refused, and every
    /// check digit is verified (ICAO 9303-3, section 4.9), so that a mistyped or misread character is found before
    /// PACE.
    ///
    /// - Parameter information: The MRZ information as ASCII bytes; released, and so overwritten, when it is refused.
    /// - Throws: ``InputError`` if a rule is broken; the first broken rule, in the order of the cases of the error.
    public init(information: consuming SecretBytes) throws(InputError) {
        guard information.count >= Format.minimumInformationLength else {
            throw .informationTooShort
        }

        guard information.allBytesSatisfy(Format.isZoneCharacter) else {
            throw .invalidCharacter
        }

        let numberEnd = information.count - Format.datesWithCheckDigits - 1
        let birth = numberEnd + 1
        let expiry = birth + Format.dateLength + 1

        do {
            try DocumentNumber.validate(information, from: 0, to: numberEnd)
        } catch {
            throw .documentNumber(error)
        }

        do {
            try Date.validate(information, at: birth)
        } catch {
            throw .dateOfBirth(error)
        }

        do {
            try Date.validate(information, at: expiry)
        } catch {
            throw .dateOfExpiry(error)
        }

        guard !(expiry..<expiry + Format.dateLength).contains(where: { information.byte(at: $0) == Format.filler })
        else {
            throw .incompleteDateOfExpiry
        }

        guard information.byte(at: numberEnd) == Format.checkDigit(of: information, from: 0, to: numberEnd) else {
            throw .documentNumberCheckDigit
        }

        guard
            information.byte(at: birth + Format.dateLength)
                == Format.checkDigit(of: information, from: birth, to: birth + Format.dateLength)
        else {
            throw .dateOfBirthCheckDigit
        }

        guard
            information.byte(at: expiry + Format.dateLength)
                == Format.checkDigit(of: information, from: expiry, to: expiry + Format.dateLength)
        else {
            throw .dateOfExpiryCheckDigit
        }

        self.information = information
    }

    /// Overwrites the characters and ends the password.
    public consuming func wipe() {
        information.wipe()
    }

    /// Appends `field` and its check digit to `information` at `position`, and moves `position` behind them.
    private static func append(
        _ field: borrowing SecretBytes,
        to information: inout SecretBytes,
        at position: inout Int
    ) {
        for index in 0..<field.count {
            information.setByte(field.byte(at: index), at: position)
            position += 1
        }

        information.setByte(Format.checkDigit(of: field, from: 0, to: field.count), at: position)
        position += 1
    }

    /// A rule of the MRZ password that the input breaks.
    public enum InputError: Error, Hashable, CustomStringConvertible {
        /// The zone is not the 90 characters of a TD1 zone, three lines of 30, with or without line breaks after the
        /// lines (ICAO 9303-5, section 4.2.2). Only from ``init(zone:)``.
        case notTD1Zone

        /// A filler stands in place of the document number's check digit, but the optional data does not hold the
        /// number's remaining characters, a check digit and a filler (ICAO 9303-5, note j to section 4.2.2). Only from
        /// ``init(zone:)``.
        case incompleteTruncatedDocumentNumber

        /// The MRZ information is shorter than a nine-character document number, two dates and three check digits.
        case informationTooShort

        /// The MRZ information has a byte other than the digits `0` to `9`, the letters `A` to `Z` and the filler `<`.
        case invalidCharacter

        /// The document number in the MRZ information breaks a rule of its field.
        case documentNumber(DocumentNumberInputError)

        /// The date of birth in the MRZ information breaks a rule of its field.
        case dateOfBirth(DateInputError)

        /// The date of expiry in the MRZ information breaks a rule of its field.
        case dateOfExpiry(DateInputError)

        /// The date of expiry has unknown parts, which only a date of birth may have (ICAO 9303-3, section 4.8).
        case incompleteDateOfExpiry

        /// The check digit of the document number does not match (ICAO 9303-3, section 4.9).
        case documentNumberCheckDigit

        /// The check digit of the date of birth does not match (ICAO 9303-3, section 4.9).
        case dateOfBirthCheckDigit

        /// The check digit of the date of expiry does not match (ICAO 9303-3, section 4.9).
        case dateOfExpiryCheckDigit

        /// The rule, in English; never the input.
        public var description: String {
            switch self {
            case .notTD1Zone:
                "The machine readable zone must have 90 characters (TD1, three lines of 30), with or without line "
                    + "breaks between the lines."
            case .incompleteTruncatedDocumentNumber:
                "The document number is marked as truncated, but the optional data does not hold its remaining "
                    + "characters, a check digit and a filler."
            case .informationTooShort:
                "The MRZ information must have at least \(Format.minimumInformationLength) characters."
            case .invalidCharacter:
                "The MRZ information must consist of the digits 0 to 9, the letters A to Z and the filler '<' only."
            case .documentNumber(let error):
                error.description
            case .dateOfBirth(let error):
                error.description
            case .dateOfExpiry(let error):
                error.description
            case .incompleteDateOfExpiry:
                "The date of expiry must be complete; only a date of birth may have unknown parts."
            case .documentNumberCheckDigit:
                "The check digit of the document number does not match."
            case .dateOfBirthCheckDigit:
                "The check digit of the date of birth does not match."
            case .dateOfExpiryCheckDigit:
                "The check digit of the date of expiry does not match."
            }
        }
    }

    /// The layout and the characters of the machine readable zone.
    enum Format {
        /// The filler character of the machine readable zone (ICAO 9303-3, sections 4.9 and 4.10).
        static let filler = UInt8(ascii: "<")

        /// Positions of the document number field (ICAO 9303-4 and 9303-6, section 4.2.2.2; 9303-5, section 4.2.2.1).
        static let documentNumberLength = 9

        /// Length of a date `YYMMDD` (ICAO 9303-3, section 4.8).
        static let dateLength = 6

        /// The fields of the MRZ information, each followed by its check digit (ICAO 9303-11, section 4.3.2).
        static let fieldsWithCheckDigit = 3

        /// The shortest MRZ information: a nine-character document number, two dates and three check digits.
        static let minimumInformationLength = documentNumberLength + 2 * dateLength + fieldsWithCheckDigit

        /// Characters after the check digit of the document number: two dates with their check digits.
        static let datesWithCheckDigits = 2 * (dateLength + 1)

        /// The repeated weighting of the check digits (ICAO 9303-3, section 4.9).
        static let checkDigitWeights = [7, 3, 1]

        /// The modulus of the check digits (ICAO 9303-3, section 4.9).
        static let checkDigitModulus = 10

        /// The value of the letter `A` in a check digit (ICAO 9303-3, section 4.9).
        static let firstLetterValue = 10

        /// The letter `A`.
        static let letterA = UInt8(ascii: "A")

        /// The letter `Z`.
        static let letterZ = UInt8(ascii: "Z")

        /// Whether `byte` is a character of the machine readable zone (ICAO 9303-3, section 4.3 and Figure 4).
        static func isZoneCharacter(_ byte: UInt8) -> Bool {
            PasswordCharacters.isDigit(byte) || (letterA...letterZ).contains(byte) || byte == filler
        }

        /// The check digit of `characters` from `start` up to `end` (exclusive), ICAO 9303-3, section 4.9.
        static func checkDigit(of characters: borrowing SecretBytes, from start: Int, to end: Int) -> UInt8 {
            var sum = 0

            for index in start..<end {
                sum +=
                    value(of: characters.byte(at: index)) * checkDigitWeights[(index - start) % checkDigitWeights.count]
            }

            return PasswordCharacters.zero + UInt8(sum % checkDigitModulus)
        }

        /// Digits count as themselves, letters `A` to `Z` as 10 to 35 and the filler as zero (ICAO 9303-3, 4.9).
        private static func value(of byte: UInt8) -> Int {
            if PasswordCharacters.isDigit(byte) {
                return Int(byte - PasswordCharacters.zero)
            }

            if (letterA...letterZ).contains(byte) {
                return Int(byte - letterA) + firstLetterValue
            }

            return 0
        }
    }
}
