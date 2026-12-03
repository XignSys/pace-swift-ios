import PACECrypto

/// The card access number printed or displayed on the document.
///
/// It consists solely of the numerals `0` to `9`, without a check digit (ICAO 9303-4, section 4.1.1.2; ICAO 9303-5,
/// section 3.2.3), so only these digits are accepted.
///
/// Its length is not checked. ICAO 9303 gives six digits for passports (TD3, ICAO 9303-4, section 4.1.1.2) and for TD1
/// documents such as ID cards (ICAO 9303-5, section 3.2.3), and defines no CAN for TD2 documents. TR-03110 Part 1,
/// section 2.3, defines the CAN as a short password without a length, which may be static (printed on the document),
/// semi-static (printed on a label) or dynamic (chosen by the chip and displayed on the document). A CAN of the wrong
/// length fails in PACE, and the CAN is never blocked.
///
/// See ``PACEPassword`` for the ownership of the characters. Noncopyable and not `Sendable`.
public struct CAN: ~Copyable {
    /// `02`, the CAN (TR-03110 Part 3, B.14.1).
    static let passwordReference: UInt8 = 0x02

    /// The digits, the input of the password encoding (TR-03110 Part 3, Table 5).
    var bytes: SecretBytes

    /// Creates the CAN from its digits as US-ASCII bytes and overwrites `digits` with zero bytes, also when they are
    /// refused.
    ///
    /// Other copies of the array that share or shared its storage are not overwritten; pass an array that has no other
    /// copies.
    ///
    /// - Parameter digits: The digits; overwritten.
    /// - Throws: ``InputError`` if a rule is broken.
    public init(takingOver digits: inout [UInt8]) throws(InputError) {
        try self.init(SecretBytes(takingOver: &digits))
    }

    /// Creates the CAN from its digits as US-ASCII bytes; the buffer is released, and so overwritten, when they are
    /// refused.
    ///
    /// - Parameter digits: The digits.
    /// - Throws: ``InputError`` if a rule is broken.
    public init(_ digits: consuming SecretBytes) throws(InputError) {
        guard digits.count > 0 else {
            throw .empty
        }

        guard digits.allBytesSatisfy(PasswordCharacters.isDigit) else {
            throw .invalidCharacter
        }

        bytes = digits
    }

    /// Overwrites the digits and ends the CAN.
    public consuming func wipe() {
        bytes.wipe()
    }

    /// A rule of the CAN that the input breaks.
    public enum InputError: Error, Hashable, CustomStringConvertible {
        /// The input has no digits.
        case empty

        /// The input has a byte other than the digits `0` to `9`.
        case invalidCharacter

        /// The rule, in English; never the input.
        public var description: String {
            switch self {
            case .empty:
                "The CAN must not be empty."
            case .invalidCharacter:
                "The CAN must consist of the digits 0 to 9 only."
            }
        }
    }
}
