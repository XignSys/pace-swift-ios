import PACECrypto

/// The PIN, a secret of the document holder.
///
/// It is a character string (TR-03110 Part 3, Table 5), given here as its ISO/IEC 8859-1 bytes: UTF-8 bytes of a
/// non-ASCII character would be accepted and give a different password. No byte may be one of the unassigned codes
/// `0x00` to `0x1F` and `0x7F` to `0x9F` (TR-03110 Part 3, D.2.1.4). Length and characters are not checked further;
/// they depend on the document, for example six digits on a German ID card.
///
/// See ``PACEPassword`` for the ownership of the characters. Noncopyable and not `Sendable`.
public struct PIN: ~Copyable {
    /// `03`, the PIN (TR-03110 Part 3, B.14.1).
    static let passwordReference: UInt8 = 0x03

    /// The characters, the input of the password encoding (TR-03110 Part 3, Table 5).
    var bytes: SecretBytes

    /// Creates the PIN from its ISO/IEC 8859-1 bytes and overwrites `characters` with zero bytes, also when they are
    /// refused.
    ///
    /// Other copies of the array that share or shared its storage are not overwritten; pass an array that has no other
    /// copies.
    ///
    /// - Parameter characters: The characters; overwritten.
    /// - Throws: ``InputError`` if a rule is broken.
    public init(takingOver characters: inout [UInt8]) throws(InputError) {
        try self.init(SecretBytes(takingOver: &characters))
    }

    /// Creates the PIN from its ISO/IEC 8859-1 bytes; the buffer is released, and so overwritten, when they are
    /// refused.
    ///
    /// - Parameter characters: The characters.
    /// - Throws: ``InputError`` if a rule is broken.
    public init(_ characters: consuming SecretBytes) throws(InputError) {
        guard characters.count > 0 else {
            throw .empty
        }

        guard characters.allBytesSatisfy(PasswordCharacters.isAssigned) else {
            throw .invalidCharacter
        }

        bytes = characters
    }

    /// Overwrites the characters and ends the PIN.
    public consuming func wipe() {
        bytes.wipe()
    }

    /// A rule of the PIN that the input breaks.
    public enum InputError: Error, Hashable, CustomStringConvertible {
        /// The input has no characters.
        case empty

        /// The input has one of the unassigned codes of ISO/IEC 8859-1.
        case invalidCharacter

        /// The rule, in English; never the input.
        public var description: String {
            switch self {
            case .empty:
                "The PIN must not be empty."
            case .invalidCharacter:
                "The PIN must consist of ISO/IEC 8859-1 characters other than 0x00 to 0x1F and 0x7F to 0x9F."
            }
        }
    }
}
