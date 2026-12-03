import PACECrypto

extension MRZ {
    /// The complete document number, for the MRZ password.
    ///
    /// Its characters are overwritten when it is released; ``MRZ`` consumes it. Noncopyable and not `Sendable`.
    public struct DocumentNumber: ~Copyable {
        /// The characters of the document number, completed to the nine positions of its field.
        var bytes: SecretBytes

        /// Creates the document number from its ASCII bytes, see ``init(_:)``, and overwrites `number` with zero bytes,
        /// also when it is refused.
        ///
        /// Other copies of the array that share or shared its storage are not overwritten; pass an array that has no
        /// other copies.
        ///
        /// - Parameter number: The document number; overwritten.
        /// - Throws: ``MRZ/DocumentNumberInputError`` if a rule is broken.
        public init(takingOver number: inout [UInt8]) throws(DocumentNumberInputError) {
            try self.init(SecretBytes(takingOver: &number))
        }

        /// Creates the document number from its ASCII bytes as printed on the document, without its check digit.
        ///
        /// Only the characters of the machine readable zone are accepted: the digits `0` to `9`, the letters `A` to `Z`
        /// and the filler `<` (ICAO 9303-3, section 4.3 and Figure 4). Lower-case letters `a` to `z` are converted to
        /// upper case. The number starts with its first character, not with a filler (ICAO 9303-3, section 4.10).
        /// Spaces of the printed number are given as fillers (ICAO 9303-5, section 4.2.2.1; ICAO 9303-6, section
        /// 4.2.2.2), and on a passport special characters as well (ICAO 9303-4, section 4.2.2.2). A number shorter than
        /// nine characters is completed with fillers to the nine positions of the document number field (ICAO 9303-3,
        /// section 4.10; ICAO 9303-4 and ICAO 9303-6, section 4.2.2.2; ICAO 9303-5, section 4.2.2.1). A
        /// longer number is used whole: give the complete number, not the shortened form of a TD1 or TD2 zone with a
        /// filler in place of the first check digit (ICAO 9303-5, note j to section 4.2.2; ICAO 9303-6, note j to
        /// section 4.2.2; ICAO 9303-11, note to Table 14); ICAO 9303-4 provides no longer numbers for passports (TD3).
        ///
        /// - Parameter number: The document number; released, and so overwritten, when the value is built or refused.
        /// - Throws: ``MRZ/DocumentNumberInputError`` if a rule is broken.
        public init(_ number: consuming SecretBytes) throws(DocumentNumberInputError) {
            guard number.count > 0 else {
                throw .empty
            }

            var completed = SecretBytes(count: Swift.max(number.count, Format.documentNumberLength))

            for index in 0..<completed.count {
                completed.setByte(
                    index < number.count ? Self.upperCased(number.byte(at: index)) : Format.filler,
                    at: index
                )
            }

            try Self.validate(completed, from: 0, to: completed.count)
            bytes = completed
        }

        /// Overwrites the characters and ends the value.
        public consuming func wipe() {
            bytes.wipe()
        }

        /// Checks the document number in `characters` from `start` up to `end` (exclusive).
        static func validate(
            _ characters: borrowing SecretBytes,
            from start: Int,
            to end: Int
        ) throws(DocumentNumberInputError) {
            guard (start..<end).allSatisfy({ Format.isZoneCharacter(characters.byte(at: $0)) }) else {
                throw .invalidCharacter
            }

            guard characters.byte(at: start) != Format.filler else {
                throw .startsWithFiller
            }
        }

        /// `byte` with a lower-case letter `a` to `z` converted to upper case.
        private static func upperCased(_ byte: UInt8) -> UInt8 {
            (UInt8(ascii: "a")...UInt8(ascii: "z")).contains(byte) ? byte - UInt8(ascii: "a") + Format.letterA : byte
        }
    }

    /// A rule of the document number that the input breaks.
    public enum DocumentNumberInputError: Error, Hashable, CustomStringConvertible {
        /// The input has no characters.
        case empty

        /// The input has a byte other than the digits `0` to `9`, the letters `A` to `Z` and the filler `<`.
        case invalidCharacter

        /// The input starts with the filler `<`.
        case startsWithFiller

        /// The rule, in English; never the input.
        public var description: String {
            switch self {
            case .empty:
                "The document number must not be empty."
            case .invalidCharacter:
                "The document number must consist of the digits 0 to 9, the letters A to Z and the filler '<' only."
            case .startsWithFiller:
                "The document number must not start with the filler '<'."
            }
        }
    }
}
