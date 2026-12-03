import PACECrypto

extension SecretBytes {
    /// The byte at `index`, which must be within the buffer.
    func byte(at index: Int) -> UInt8 {
        unsafe withUnsafeBytes { bytes in
            unsafe bytes[index]
        }
    }

    /// Overwrites the byte at `index`, which must be within the buffer.
    mutating func setByte(_ byte: UInt8, at index: Int) {
        unsafe withUnsafeMutableBytes { bytes in
            unsafe bytes[index] = byte
        }
    }

    /// Whether every byte satisfies `predicate`; true for an empty buffer.
    func allBytesSatisfy(_ predicate: (UInt8) -> Bool) -> Bool {
        (0..<count).allSatisfy { predicate(byte(at: $0)) }
    }
}

/// The characters of the passwords, as single bytes.
enum PasswordCharacters {
    /// The numeral `0`.
    static let zero = UInt8(ascii: "0")

    /// The numeral `9`.
    static let nine = UInt8(ascii: "9")

    /// The assigned codes of ISO/IEC 8859-1 below the unassigned block `0x7F` to `0x9F` (TR-03110 Part 3, D.2.1.4).
    static let lowerAssignedCodes: ClosedRange<UInt8> = 0x20...0x7E

    /// The assigned codes of ISO/IEC 8859-1 above the unassigned block `0x7F` to `0x9F` (TR-03110 Part 3, D.2.1.4).
    static let upperAssignedCodes: ClosedRange<UInt8> = 0xA0...0xFF

    /// Whether `byte` is one of the numerals `0` to `9`.
    static func isDigit(_ byte: UInt8) -> Bool {
        (zero...nine).contains(byte)
    }

    /// Whether `byte` is a code of ISO/IEC 8859-1 that a PIN or PUK may use (TR-03110 Part 3, D.2.1.4).
    static func isAssigned(_ byte: UInt8) -> Bool {
        lowerAssignedCodes.contains(byte) || upperAssignedCodes.contains(byte)
    }
}
