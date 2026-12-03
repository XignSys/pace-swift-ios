/// The status word `SW1 SW2` that ends every response APDU, as an unsigned 16-bit value `SW1 * 256 + SW2` (ISO/IEC
/// 7816-4, section 5.6).
public struct StatusWord: Sendable, Hashable, CustomStringConvertible {
    /// Normal processing (ICAO 9303-10, section 3.6, Table 1: `9000`).
    public static let noError = StatusWord(0x9000)

    /// The number of bytes of a status word.
    public static let size = 2

    /// The number of bits of `SW2`.
    private static let byteBits: UInt16 = 8

    /// The value `SW1 * 256 + SW2`.
    public let value: UInt16

    /// The first byte, `SW1`.
    public var sw1: UInt8 {
        UInt8(truncatingIfNeeded: value >> Self.byteBits)
    }

    /// The second byte, `SW2`.
    public var sw2: UInt8 {
        UInt8(truncatingIfNeeded: value)
    }

    /// The status word in four hexadecimal digits.
    public var description: String {
        "StatusWord(\(Hexadecimal.string([sw1, sw2])))"
    }

    /// Creates the status word with `value`, `SW1 * 256 + SW2`.
    ///
    /// - Parameter value: The value.
    public init(_ value: UInt16) {
        self.value = value
    }

    /// Creates the status word of two bytes.
    ///
    /// - Parameters:
    ///   - sw1: The first byte.
    ///   - sw2: The second byte.
    public init(sw1: UInt8, sw2: UInt8) {
        value = UInt16(sw1) << Self.byteBits | UInt16(sw2)
    }
}

/// The hexadecimal form of header bytes and status words in descriptions.
enum Hexadecimal {
    /// The digits, by their value.
    private static let digits = Array("0123456789ABCDEF")

    /// The number of bits of a hexadecimal digit.
    private static let digitBits = 4

    /// The largest value of a hexadecimal digit.
    private static let digitMask: UInt8 = 0x0F

    /// `bytes` in upper-case hexadecimal digits, without separators.
    static func string(_ bytes: [UInt8]) -> String {
        String(bytes.flatMap { [digits[Int($0 >> digitBits)], digits[Int($0 & digitMask)]] })
    }
}
