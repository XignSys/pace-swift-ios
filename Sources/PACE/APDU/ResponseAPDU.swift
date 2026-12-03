/// A response APDU: the response data field, possibly empty, followed by the status word (ISO/IEC 7816-4, section 5.1).
///
/// ``description``, `String(reflecting:)` and the mirror show the length of the data only. A value type, `Sendable`.
public struct ResponseAPDU: Sendable, Hashable {
    /// The response data field, empty if the response has none.
    public let data: [UInt8]

    /// The status word.
    public let statusWord: StatusWord

    /// Creates a response.
    ///
    /// - Parameters:
    ///   - data: The response data field.
    ///   - statusWord: The status word.
    public init(data: [UInt8], statusWord: StatusWord) {
        self.data = data
        self.statusWord = statusWord
    }

    /// Decodes an encoded response.
    ///
    /// - Parameter encoded: The response data field followed by `SW1 SW2`.
    /// - Throws: ``FormatError`` if `encoded` is shorter than a status word.
    public init(encoded: [UInt8]) throws(FormatError) {
        guard encoded.count >= StatusWord.size else {
            throw .noStatusWord
        }

        let dataLength = encoded.count - StatusWord.size

        data = Array(encoded[..<dataLength])
        statusWord = StatusWord(sw1: encoded[dataLength], sw2: encoded[dataLength + 1])
    }

    /// The encoded response: the data field followed by `SW1 SW2`.
    ///
    /// - Returns: The bytes of the response.
    public func encode() -> [UInt8] {
        data + [statusWord.sw1, statusWord.sw2]
    }

    /// A rule of the response APDU that the input breaks.
    public enum FormatError: Error, Hashable, CustomStringConvertible {
        /// The input is shorter than a status word.
        case noStatusWord

        /// The rule, in English; never the input.
        public var description: String {
            switch self {
            case .noStatusWord:
                "A response APDU ends with a two-byte status word."
            }
        }
    }
}

/// The descriptions, which leave out the data.
extension ResponseAPDU: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    /// The response without the data: its length and the status word.
    public var description: String {
        "ResponseAPDU(dataLength=\(data.count), \(statusWord))"
    }

    /// The same text as ``description``.
    public var debugDescription: String {
        description
    }

    /// A mirror without the data.
    public var customMirror: Mirror {
        Mirror(self, children: ["dataLength": data.count, "statusWord": statusWord])
    }
}
