import PACECrypto

@testable import PACE

/// The card's side of PACE Secure Messaging with AES (TR-03110 Part 3, F), written apart from the library's code: its
/// own data objects, lengths, padding and counter, on the crypto interface's AES and AES-CMAC.
///
/// The counter is increased before every command it receives and every response it builds. Test code only.
struct SimulatedSecureMessagingCard: Sendable {
    /// A protected command that fails the card's check.
    struct CheckFailure: Error, CustomStringConvertible {
        /// What failed.
        let what: String

        /// The check that failed.
        var description: String {
            "The protected command fails the card's check: \(what)."
        }
    }

    /// A command as the card received it.
    struct PlainCommand: Equatable, Sendable {
        /// The protected header.
        let header: [UInt8]

        /// The decrypted data.
        let data: [UInt8]

        /// `Ne` from `97`; 0 if absent.
        let ne: Int

        /// Whether the protected command has extended length.
        let extended: Bool
    }

    private static let block = 16
    private static let macLength = 8
    private static let headerLength = 4
    private static let indicator: UInt8 = 0x01

    /// The cryptographic primitives.
    private let provider: any CryptoProvider

    /// `K_Enc`.
    private let encryptionKey: [UInt8]

    /// `K_MAC`.
    private let macKey: [UInt8]

    /// The send sequence counter.
    private(set) var ssc: UInt64

    /// A card with `encryptionKey` and `macKey` whose counter is `ssc`.
    init(provider: any CryptoProvider, encryptionKey: [UInt8], macKey: [UInt8], ssc: UInt64) {
        self.provider = provider
        self.encryptionKey = encryptionKey
        self.macKey = macKey
        self.ssc = ssc
    }

    /// Checks and decrypts the protected `command`.
    mutating func receive(_ command: [UInt8]) throws -> PlainCommand {
        let extended = command[Self.headerLength] == 0
        let lcLength = extended ? 3 : 1
        let leLength = extended ? 2 : 1
        let dataLength =
            extended ? Int(command[5]) << 8 | Int(command[6]) : Int(command[Self.headerLength])

        try check(command.count == Self.headerLength + lcLength + dataLength + leLength, "length")
        try check(command.suffix(leLength).allSatisfy { $0 == 0 }, "new Le")

        let header = Array(command.prefix(Self.headerLength))
        let data = Array(command[(Self.headerLength + lcLength)..<(Self.headerLength + lcLength + dataLength)])
        var cryptogram: [UInt8]?
        var protectedLe: [UInt8]?
        var checksum: [UInt8]?
        var offset = 0

        while offset < data.count {
            let (length, lengthBytes) = Self.length(data, offset + 1)
            let end = offset + 1 + lengthBytes + length
            let tlv = Array(data[offset..<end])

            switch data[offset] {
            case 0x87:
                cryptogram = tlv
            case 0x97:
                protectedLe = tlv
            case 0x8E:
                checksum = Self.value(tlv)
            default:
                throw CheckFailure(what: "unexpected data object")
            }

            offset = end
        }

        try check(checksum != nil, "8E")

        ssc += 1

        let counter = counterBlock()
        let objects = (cryptogram ?? []) + (protectedLe ?? [])
        let macInput = counter + Self.pad(header) + (objects.isEmpty ? [] : Self.pad(objects))

        try check(try cmac(macInput) == checksum, "MAC")

        var plainData: [UInt8] = []

        if let cryptogram {
            let value = Self.value(cryptogram)

            try check(value.first == Self.indicator, "padding-content indicator")
            plainData = try Self.unpad(cbc(encrypt: false, counter: counter, input: Array(value.dropFirst())))
        }

        return PlainCommand(
            header: header,
            data: plainData,
            ne: protectedLe.map { Self.le(Self.value($0)) } ?? 0,
            extended: extended
        )
    }

    /// Protects a response with `data` (possibly empty) and `statusWord`.
    mutating func respond(data: [UInt8], statusWord: UInt16) throws -> [UInt8] {
        try respondRaw(
            plaintext: data.isEmpty ? nil : Self.pad(data),
            indicator: Self.indicator,
            statusWord: statusWord
        )
    }

    /// Protects a response whose `plaintext` is taken as given (whole blocks, padding not checked), with `indicator`;
    /// for responses that are wrong behind a valid MAC. `plaintext` `nil` gives a response without data.
    mutating func respondRaw(plaintext: [UInt8]?, indicator: UInt8, statusWord: UInt16) throws -> [UInt8] {
        ssc += 1

        let counter = counterBlock()
        let cryptogram =
            try plaintext.map { Self.tlv(0x87, [indicator] + (try cbc(encrypt: true, counter: counter, input: $0))) }
            ?? []
        let status = [UInt8(statusWord >> 8), UInt8(statusWord & 0xFF)]
        let objects = cryptogram + Self.tlv(0x99, status)

        return objects + Self.tlv(0x8E, try cmac(counter + Self.pad(objects))) + status
    }

    private func counterBlock() -> [UInt8] {
        (0..<Self.block).map { index in
            let shift = (Self.block - 1 - index) * 8

            return shift < 64 ? UInt8(truncatingIfNeeded: ssc >> UInt64(shift)) : 0
        }
    }

    private func cbc(encrypt: Bool, counter: [UInt8], input: [UInt8]) throws -> [UInt8] {
        let iv = try provider.encryptBlock(counter, key: provider.aesKey(SecretBytes(copying: encryptionKey)))
        let key = try provider.aesKey(SecretBytes(copying: encryptionKey))

        if encrypt {
            return try provider.encryptCBC(input, iv: iv, key: key)
        }

        let plain = try provider.decryptCBC(input, iv: iv, key: key)

        return unsafe plain.withUnsafeBytes { unsafe [UInt8]($0) }
    }

    private func cmac(_ input: [UInt8]) throws -> [UInt8] {
        Array(try provider.cmac(input, key: provider.aesKey(SecretBytes(copying: macKey))).prefix(Self.macLength))
    }

    private func check(_ condition: Bool, _ what: String) throws {
        guard condition else {
            throw CheckFailure(what: what)
        }
    }

    private static func value(_ tlv: [UInt8]) -> [UInt8] {
        Array(tlv.dropFirst(1 + length(tlv, 1).bytes))
    }

    private static func le(_ value: [UInt8]) -> Int {
        let le = value.count == 1 ? Int(value[0]) : Int(value[0]) << 8 | Int(value[1])

        if le != 0 {
            return le
        }

        return value.count == 1 ? 256 : 65_536
    }

    /// The BER length at `offset` and the number of its bytes.
    private static func length(_ bytes: [UInt8], _ offset: Int) -> (value: Int, bytes: Int) {
        switch bytes[offset] {
        case 0..<0x80:
            (Int(bytes[offset]), 1)
        case 0x81:
            (Int(bytes[offset + 1]), 2)
        default:
            (Int(bytes[offset + 1]) << 8 | Int(bytes[offset + 2]), 3)
        }
    }

    private static func tlv(_ tag: UInt8, _ value: [UInt8]) -> [UInt8] {
        let length: [UInt8] =
            switch value.count {
            case 0..<0x80:
                [UInt8(value.count)]
            case 0x80...0xFF:
                [0x81, UInt8(value.count)]
            default:
                [0x82, UInt8(value.count >> 8), UInt8(value.count & 0xFF)]
            }

        return [tag] + length + value
    }

    private static func pad(_ data: [UInt8]) -> [UInt8] {
        var padded = data + [0x80]

        while padded.count % block != 0 {
            padded.append(0)
        }

        return padded
    }

    private static func unpad(_ padded: [UInt8]) throws -> [UInt8] {
        var end = padded.count - 1

        while padded[end] == 0 {
            end -= 1
        }

        guard padded[end] == 0x80 else {
            throw CheckFailure(what: "padding")
        }

        return Array(padded[..<end])
    }
}
