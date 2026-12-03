/// A command APDU: the header `CLA INS P1 P2`, an optional data field of `Nc` bytes and an optional `Le` field that
/// announces `Ne`, the maximum number of response data bytes (ISO/IEC 7816-4, section 5.1).
///
/// The length fields have short or extended form, and one command uses one form for all of them. ``init(encoded:)``
/// keeps the form as received, so that a command is encoded again in the form it came in; which commands may use the
/// extended form is up to the caller (TR-03110 Part 3, B.12.2; ICAO 9303-10, section 3.6.4.2).
///
/// ``description``, `String(reflecting:)` and the mirror show the header and the lengths only. A value type,
/// `Sendable`.
public struct CommandAPDU: Sendable, Hashable {
    /// The value of ``ne`` for a command without `Le` field.
    ///
    /// It does not ask for the largest response: for that, pass ``LengthForm/maxNe`` of the length form.
    public static let noResponseData = 0

    /// The number of bytes of the header.
    private static let headerSize = 4

    /// The number of bits of a byte.
    private static let byteBits = 8

    /// The size of the `00` byte that starts the extended length fields.
    private static let extendedMarkerSize = 1

    /// The size of an extended length field after the marker.
    private static let extendedFieldSize = 2

    /// The class byte.
    public let cla: UInt8

    /// The instruction byte.
    public let ins: UInt8

    /// The first parameter byte.
    public let p1: UInt8

    /// The second parameter byte.
    public let p2: UInt8

    /// The command data field, empty if the command has none.
    public let data: [UInt8]

    /// `Ne`, the maximum number of response data bytes, or ``noResponseData`` if the command has no `Le` field.
    public let ne: Int

    /// The form of the length fields; ``LengthForm/short`` for a command without length fields.
    public let lengthForm: LengthForm

    /// `Nc`, the number of bytes in the data field.
    public var nc: Int {
        data.count
    }

    /// The bytes `CLA INS P1 P2`.
    private var header: [UInt8] {
        [cla, ins, p1, p2]
    }

    /// Creates a command.
    ///
    /// - Parameters:
    ///   - cla: The class byte.
    ///   - ins: The instruction byte.
    ///   - p1: The first parameter byte.
    ///   - p2: The second parameter byte.
    ///   - data: The command data field.
    ///   - ne: The maximum number of response data bytes, or ``noResponseData`` for a command without `Le` field.
    ///   - lengthForm: The form of the length fields.
    /// - Throws: ``FormatError`` if `data` or `ne` does not fit `lengthForm`, or if `lengthForm` is
    ///   ``LengthForm/extended`` for a command without data and `Le`, which has no length fields.
    public init(
        cla: UInt8,
        ins: UInt8,
        p1: UInt8,
        p2: UInt8,
        data: [UInt8] = [],
        ne: Int = CommandAPDU.noResponseData,
        lengthForm: LengthForm = .short
    ) throws(FormatError) {
        guard data.count <= lengthForm.maxNc else {
            throw .dataTooLong
        }

        guard (Self.noResponseData...lengthForm.maxNe).contains(ne) else {
            throw .neOutOfRange
        }

        guard lengthForm == .short || !data.isEmpty || ne != Self.noResponseData else {
            throw .extendedFormWithoutLengthFields
        }

        self.cla = cla
        self.ins = ins
        self.p1 = p1
        self.p2 = p2
        self.data = data
        self.ne = ne
        self.lengthForm = lengthForm
    }

    /// Decodes a command in any of the cases of ISO/IEC 7816-4, section 5.1: without length fields (case 1), with `Le`
    /// only (case 2), with `Lc` and data only (case 3) or with both (case 4), each in short or extended form.
    ///
    /// - Parameter encoded: The bytes of the command.
    /// - Throws: ``FormatError`` if `encoded` is not a command APDU in one of these cases, for example if a length
    ///   field is zero or does not match the length of the command.
    public init(encoded: [UInt8]) throws(FormatError) {
        guard encoded.count >= Self.headerSize else {
            throw .noHeader
        }

        let body = Array(encoded[Self.headerSize...])
        let fields = try Self.lengthFields(of: body)

        cla = encoded[0]
        ins = encoded[1]
        p1 = encoded[2]
        p2 = encoded[3]
        data = fields.data
        ne = fields.ne
        lengthForm = fields.form
    }

    /// The encoded command.
    ///
    /// - Returns: The bytes of the command.
    public func encode() -> [UInt8] {
        let lc = data.isEmpty ? [] : lengthForm.encodeLc(data.count)
        let le = ne == Self.noResponseData ? [] : lengthForm.encodeLe(ne, withoutLc: data.isEmpty)

        return header + lc + data + le
    }

    /// What the bytes after the header of a command hold.
    private struct LengthFields {
        /// The command data field, empty if the command has none.
        let data: [UInt8]

        /// `Ne`, the maximum number of response data bytes.
        let ne: Int

        /// The form of the length fields.
        let form: LengthForm
    }

    /// The data, `Ne` and form of the length fields in `body`, the bytes after the header.
    private static func lengthFields(
        of body: [UInt8]
    ) throws(FormatError) -> LengthFields {
        guard let first = body.first else {
            return LengthFields(data: [], ne: noResponseData, form: .short)
        }

        if body.count == 1 {
            return LengthFields(data: [], ne: shortNe(first), form: .short)
        }

        if first != 0 {
            return try shortFieldsWithData(of: body, nc: Int(first))
        }

        return try extendedFields(of: body)
    }

    /// The fields of a short command with `nc` bytes of data.
    private static func shortFieldsWithData(
        of body: [UInt8],
        nc: Int
    ) throws(FormatError) -> LengthFields {
        switch body.count {
        case 1 + nc:
            LengthFields(data: Array(body[1...]), ne: noResponseData, form: .short)
        case 1 + nc + 1:
            LengthFields(data: Array(body[1..<1 + nc]), ne: shortNe(body[1 + nc]), form: .short)
        default:
            throw .lcMismatch
        }
    }

    /// The fields of an extended command: the marker byte `00`, then `Le` alone or `Lc` and data with an optional `Le`.
    private static func extendedFields(
        of body: [UInt8]
    ) throws(FormatError) -> LengthFields {
        let fieldsEnd = extendedMarkerSize + extendedFieldSize

        guard body.count >= fieldsEnd else {
            throw .incompleteExtendedLength
        }

        let value = twoByteValue(of: body, at: extendedMarkerSize)

        if body.count == fieldsEnd {
            return LengthFields(data: [], ne: extendedNe(value), form: .extended)
        }

        guard value != 0 else {
            throw .zeroLc
        }

        let dataEnd = fieldsEnd + value

        switch body.count {
        case dataEnd:
            return LengthFields(data: Array(body[fieldsEnd..<dataEnd]), ne: noResponseData, form: .extended)
        case dataEnd + extendedFieldSize:
            return LengthFields(
                data: Array(body[fieldsEnd..<dataEnd]),
                ne: extendedNe(twoByteValue(of: body, at: dataEnd)),
                form: .extended
            )
        default:
            throw .lcMismatch
        }
    }

    /// The big-endian value of the two bytes at `offset`.
    private static func twoByteValue(of bytes: [UInt8], at offset: Int) -> Int {
        Int(bytes[offset]) << byteBits | Int(bytes[offset + 1])
    }

    /// `Ne` of a short `Le` field; zero stands for the maximum.
    private static func shortNe(_ le: UInt8) -> Int {
        le == 0 ? LengthForm.short.maxNe : Int(le)
    }

    /// `Ne` of an extended `Le` field; zero stands for the maximum.
    private static func extendedNe(_ le: Int) -> Int {
        le == 0 ? LengthForm.extended.maxNe : le
    }

    /// The form of the length fields `Lc` and `Le` (ISO/IEC 7816-4, section 5.1).
    public enum LengthForm: Sendable, Hashable {
        /// One-byte `Lc` and `Le`; `Le` `00` stands for 256.
        case short

        /// `Lc` and `Le` with two bytes; `Le` `00 00` stands for 65 536 (ICAO 9303-11, Figure 5). The first length
        /// field is preceded by a `00` byte, so `Le` alone is `00` and two bytes.
        case extended

        /// The `00` byte that starts the extended length fields.
        private static let extendedMarker: UInt8 = 0

        /// The largest `Nc` this form can encode.
        public var maxNc: Int {
            switch self {
            case .short:
                255
            case .extended:
                65_535
            }
        }

        /// The largest `Ne` this form can encode; the field value `0` stands for it.
        public var maxNe: Int {
            switch self {
            case .short:
                256
            case .extended:
                65_536
            }
        }

        /// The `Lc` field for `nc` bytes of data.
        func encodeLc(_ nc: Int) -> [UInt8] {
            switch self {
            case .short:
                [UInt8(truncatingIfNeeded: nc)]
            case .extended:
                [Self.extendedMarker] + Self.twoBytes(nc)
            }
        }

        /// The `Le` field for `ne`; a command without `Lc` starts the extended fields with the marker here.
        func encodeLe(_ ne: Int, withoutLc: Bool) -> [UInt8] {
            let value = ne == maxNe ? 0 : ne

            switch self {
            case .short:
                return [UInt8(truncatingIfNeeded: value)]
            case .extended:
                return (withoutLc ? [Self.extendedMarker] : []) + Self.twoBytes(value)
            }
        }

        /// The two big-endian bytes of `value`.
        private static func twoBytes(_ value: Int) -> [UInt8] {
            [UInt8(truncatingIfNeeded: value >> CommandAPDU.byteBits), UInt8(truncatingIfNeeded: value)]
        }
    }

    /// A rule of the command APDU that the input breaks.
    public enum FormatError: Error, Hashable, CustomStringConvertible {
        /// The data field does not fit the length form.
        case dataTooLong

        /// `Ne` does not fit the length form.
        case neOutOfRange

        /// A command without data and `Le` has no length fields and so no extended form.
        case extendedFormWithoutLengthFields

        /// The encoded command is shorter than the four-byte header.
        case noHeader

        /// The extended length field does not have two bytes after the marker byte.
        case incompleteExtendedLength

        /// The extended `Lc` is zero.
        case zeroLc

        /// `Lc` does not match the length of the command.
        case lcMismatch

        /// The rule, in English; never the input.
        public var description: String {
            switch self {
            case .dataTooLong:
                "The data field does not fit the length form."
            case .neOutOfRange:
                "Ne does not fit the length form."
            case .extendedFormWithoutLengthFields:
                "A command without data and Le has no length fields and so no extended form."
            case .noHeader:
                "A command APDU starts with a four-byte header."
            case .incompleteExtendedLength:
                "An extended length field has two bytes after the marker byte."
            case .zeroLc:
                "Lc must not be zero."
            case .lcMismatch:
                "Lc does not match the length of the command."
            }
        }
    }
}

/// The descriptions, which leave out the data.
extension CommandAPDU: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    /// The header and the lengths of the command, without its data.
    public var description: String {
        "CommandAPDU(header=\(Hexadecimal.string(header)), nc=\(nc), ne=\(ne), \(lengthForm))"
    }

    /// The same text as ``description``.
    public var debugDescription: String {
        description
    }

    /// A mirror without the data.
    public var customMirror: Mirror {
        Mirror(self, children: ["header": Hexadecimal.string(header), "nc": nc, "ne": ne, "lengthForm": lengthForm])
    }
}
