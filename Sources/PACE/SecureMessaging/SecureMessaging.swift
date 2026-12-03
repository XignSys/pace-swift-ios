import PACECrypto
internal import SwiftASN1

/// The PACE session keys: `K_Enc` and `K_MAC` (TR-03110 Part 3, A.2.3), overwritten when they are released.
struct PACESessionKeys: ~Copyable {
    /// `K_Enc`.
    let encryption: AESKey

    /// `K_MAC`.
    let mac: AESKey
}

/// PACE Secure Messaging with AES (TR-03110 Part 3, F; ICAO 9303-11, section 9.8): protects command APDUs and checks
/// and unprotects the card's responses with the session keys and the send sequence counter (SSC).
///
/// The cryptographic operations are those of the crypto interface: AES-CBC with the IV `E(K_Enc, SSC)` (F.4.2.1) and
/// the AES-CMAC over the SSC and the padded data, truncated to 8 bytes (F.4.2.2). This type only puts them together as
/// F defines: a command becomes `[87] [97] 8E` with a new `Le` (F.3.1); a response must be exactly `[87] 99 8E` in DER,
/// followed by the status word of `99` (F.3.2, Table 32). The MAC of a response is checked before anything is
/// decrypted. A response without these data objects, such as `69 87` or `69 88` from a card that has aborted Secure
/// Messaging (F.6), fails like any other.
///
/// A command keeps its length form: a short command whose protected form does not fit short length is refused (see
/// ``refusal(of:)``); the caller that built it chooses the form, because it knows which commands may use extended
/// length (TR-03110 Part 3, B.12.2).
///
/// The SSC starts at 0 after PACE (ICAO 9303-11, section 9.8.7.3) and is increased before every command and every
/// response (F.5). Owns the session keys; they are overwritten when the value is released.
struct SecureMessaging: ~Copyable {
    /// The block size of AES in bytes, also the size of the SSC (F.5).
    private static let blockSize = AESKey.blockByteCount

    /// The length of the MAC in bytes (F.4.2.2).
    static let macLength = 8

    /// CLA bits that indicate Secure Messaging with the header authenticated (F.3).
    private static let secureMessagingCLA: UInt8 = 0x0C

    /// CLA bits a command to protect may carry: command chaining (`10`) and the logical channel (`03`).
    ///
    /// Only the first interindustry class has these bits; anything else (other classes, Secure Messaging already
    /// indicated) is refused.
    private static let protectableCLABits: UInt8 = 0x13

    /// The tag number of `87`, padding-content indicator and cryptogram (Table 32).
    private static let cryptogramTag: UInt = 0x07

    /// The tag number of `97`, protected `Le` (Table 32).
    private static let protectedLeTag: UInt = 0x17

    /// The tag number of `99`, processing status (Table 32).
    private static let processingStatusTag: UInt = 0x19

    /// The tag number of `8E`, cryptographic checksum (Table 32).
    private static let checksumTag: UInt = 0x0E

    /// The padding-content indicator of `87`: ISO/IEC 7816-4 padding (F.3.3).
    private static let paddingContentIndicator: UInt8 = 0x01

    /// The number of bits of a byte.
    private static let byteBits = 8

    /// The session keys.
    private let keys: PACESessionKeys

    /// The cryptographic primitives.
    private let provider: any CryptoProvider

    /// The send sequence counter after the last command or response.
    private(set) var ssc: UInt64

    /// Starts Secure Messaging with `keys` and the SSC `ssc`.
    init(keys: consuming PACESessionKeys, provider: any CryptoProvider, ssc: UInt64 = 0) {
        self.keys = keys
        self.provider = provider
        self.ssc = ssc
    }

    /// Why `command` cannot be protected, or `nil` if it can.
    ///
    /// It cannot if its class byte is not of the first interindustry class with at most command chaining and a logical
    /// channel, its INS is odd (F.3 covers even INS only), or its protected form does not fit its length form. Only
    /// lengths are computed.
    static func refusal(of command: CommandAPDU) -> SecureMessagingResult.Refusal? {
        if command.cla & ~protectableCLABits != 0 {
            return .unsupportedClass
        }

        if command.ins & 1 != 0 {
            return .oddInstruction
        }

        let length = protectedDataLength(of: command)

        return length > command.lengthForm.maxNc ? .tooLongForShortLength(protectedDataLength: length) : nil
    }

    /// The length of the data field of the protected form of `command`, `Lc'`, from the lengths alone.
    static func protectedDataLength(of command: CommandAPDU) -> Int {
        // The data objects of protect(_:), with placeholder values of the lengths that padding and MAC produce.
        let cryptogram =
            command.data.isEmpty
            ? [] : dataObject(cryptogramTag, [UInt8](repeating: 0, count: 1 + paddedSize(command.data.count)))

        return cryptogram.count + protectedLe(of: command).count
            + dataObject(checksumTag, [UInt8](repeating: 0, count: macLength)).count
    }

    /// Protects `command` (F.3.1, F.4.2) in its length form, with the new `Le` `00` for short and `00 00` for extended
    /// length (ICAO 9303-11, Figure 5), and returns the encoded protected command.
    ///
    /// `command` must be one that ``refusal(of:)`` accepts.
    ///
    /// - Throws: ``CryptoError`` if the cryptographic library failed.
    mutating func protect(_ command: CommandAPDU) throws(CryptoError) -> [UInt8] {
        precondition(Self.refusal(of: command) == nil, "The command cannot be protected.")

        let sscBlock = nextSSCBlock()
        let cla = command.cla | Self.secureMessagingCLA
        let header = [cla, command.ins, command.p1, command.p2]
        let cryptogram = command.data.isEmpty ? [] : try cryptogramObject(sscBlock: sscBlock, data: command.data)
        let dataObjects = cryptogram + Self.protectedLe(of: command)
        let authenticated = ISO7816Padding.pad(header) + (dataObjects.isEmpty ? [] : ISO7816Padding.pad(dataObjects))
        let checksum = try mac(sscBlock: sscBlock, authenticated: authenticated)

        guard
            let protected = try? CommandAPDU(
                cla: cla,
                ins: command.ins,
                p1: command.p1,
                p2: command.p2,
                data: dataObjects + Self.dataObject(Self.checksumTag, checksum),
                ne: command.lengthForm.maxNe,
                lengthForm: command.lengthForm
            )
        else {
            preconditionFailure("The refusal checks that the protected command fits its length form.")
        }

        return protected.encode()
    }

    /// Checks and unprotects `response`, the response APDU as received (F.3.2, F.4.2): structure first, then the MAC in
    /// constant time, then the status word, then decryption and padding.
    ///
    /// - Returns: The plain response with the status word of `99`, or `nil` if `response` does not pass Secure
    ///   Messaging.
    /// - Throws: ``CryptoError`` if the cryptographic library failed.
    mutating func unprotect(_ response: [UInt8]) throws(CryptoError) -> ResponseAPDU? {
        let sscBlock = nextSSCBlock()

        guard let received = try? ResponseAPDU(encoded: response), let objects = Self.dataObjects(received.data) else {
            return nil
        }

        let tags = objects.map(\.tag)
        let hasCryptogram: Bool

        switch tags {
        case [Self.processingStatusTag, Self.checksumTag]:
            hasCryptogram = false
        case [Self.cryptogramTag, Self.processingStatusTag, Self.checksumTag]:
            hasCryptogram = true
        default:
            return nil
        }

        let processingStatus = objects[objects.count - 2].value
        let checksum = objects[objects.count - 1].value
        let authenticated = objects.dropLast().flatMap(\.encoded)

        guard
            processingStatus.count == StatusWord.size,
            checksum.count == Self.macLength,
            provider.constantTimeEquals(
                checksum,
                try mac(sscBlock: sscBlock, authenticated: ISO7816Padding.pad(authenticated))
            ),
            StatusWord(sw1: processingStatus[0], sw2: processingStatus[1]) == received.statusWord
        else {
            return nil
        }

        guard hasCryptogram else {
            return ResponseAPDU(data: [], statusWord: received.statusWord)
        }

        guard let data = try decrypt(sscBlock: sscBlock, cryptogram: objects[0].value) else {
            return nil
        }

        return ResponseAPDU(data: data, statusWord: received.statusWord)
    }

    /// Increases the SSC and returns it as a block (F.5).
    private mutating func nextSSCBlock() -> [UInt8] {
        precondition(ssc != UInt64.max, "The send sequence counter is exhausted.")

        ssc += 1

        let counterBytes = MemoryLayout<UInt64>.size

        return [UInt8](repeating: 0, count: Self.blockSize - counterBytes)
            + (0..<counterBytes).reversed().map { UInt8(truncatingIfNeeded: ssc >> ($0 * Self.byteBits)) }
    }

    /// The first 8 bytes of the AES-CMAC with `K_MAC` over the SSC block and `authenticated`, which is already padded
    /// (F.4.2.2).
    private func mac(sscBlock: [UInt8], authenticated: [UInt8]) throws(CryptoError) -> [UInt8] {
        Array(try provider.cmac(sscBlock + authenticated, key: keys.mac).prefix(Self.macLength))
    }

    /// `87` with the padding-content indicator and `data`, padded and encrypted with `K_Enc` and the IV `E(K_Enc, SSC)`
    /// (F.3.3, F.4.2.1).
    private func cryptogramObject(sscBlock: [UInt8], data: [UInt8]) throws(CryptoError) -> [UInt8] {
        let iv = try provider.encryptBlock(sscBlock, key: keys.encryption)
        let encrypted = try provider.encryptCBC(ISO7816Padding.pad(data), iv: iv, key: keys.encryption)

        return Self.dataObject(Self.cryptogramTag, [Self.paddingContentIndicator] + encrypted)
    }

    /// The decrypted data of the value of `87`, or `nil` if its indicator, length or padding is not valid.
    private func decrypt(sscBlock: [UInt8], cryptogram: [UInt8]) throws(CryptoError) -> [UInt8]? {
        guard
            cryptogram.count > Self.blockSize,
            cryptogram[0] == Self.paddingContentIndicator,
            (cryptogram.count - 1).isMultiple(of: Self.blockSize)
        else {
            return nil
        }

        let iv = try provider.encryptBlock(sscBlock, key: keys.encryption)
        let padded = try provider.decryptCBC(Array(cryptogram.dropFirst()), iv: iv, key: keys.encryption)

        return ISO7816Padding.unpad(unsafe padded.withUnsafeBytes { unsafe [UInt8]($0) })
    }

    /// The size of `size` bytes after padding.
    private static func paddedSize(_ size: Int) -> Int {
        (size / blockSize + 1) * blockSize
    }

    /// `97` with the `Le` field of `command`: one byte for short and two for extended length, the largest `Ne` encoded
    /// as zero; empty if the command expects no response data.
    private static func protectedLe(of command: CommandAPDU) -> [UInt8] {
        guard command.ne != CommandAPDU.noResponseData else {
            return []
        }

        let le = command.ne == command.lengthForm.maxNe ? 0 : command.ne
        let value: [UInt8] =
            switch command.lengthForm {
            case .short:
                [UInt8(truncatingIfNeeded: le)]
            case .extended:
                [UInt8(truncatingIfNeeded: le >> byteBits), UInt8(truncatingIfNeeded: le)]
            }

        return dataObject(protectedLeTag, value)
    }

    /// A context-specific primitive data object in DER.
    private static func dataObject(_ tag: UInt, _ value: [UInt8]) -> [UInt8] {
        var serializer = DER.Serializer()

        serializer.appendContextPrimitive(tag: tag, value: value)

        return serializer.serializedBytes
    }

    /// The data objects of `body`, or `nil` if `body` is not a sequence of context-specific primitive data objects in
    /// DER, without anything before, between or after them.
    private static func dataObjects(_ body: [UInt8]) -> [DataObject]? {
        // The objects are parsed as the content of a SEQUENCE, so that the strict DER parser reads all of them.
        var wrapper = DER.Serializer()

        wrapper.appendConstructedNode(identifier: .sequence) { coder in
            coder.serializeRawBytes(body)
        }

        guard let root = try? DER.parse(wrapper.serializedBytes), case .constructed(let children) = root.content else {
            return nil
        }

        var objects: [DataObject] = []

        for child in children {
            guard child.identifier.tagClass == .contextSpecific, case .primitive(let value) = child.content else {
                return nil
            }

            // Encoded again, so that only the one DER encoding of each data object passes.
            var reencoded = DER.Serializer()

            reencoded.serialize(child)

            guard reencoded.serializedBytes == Array(child.encodedBytes) else {
                return nil
            }

            objects.append(
                DataObject(tag: child.identifier.tagNumber, value: Array(value), encoded: Array(child.encodedBytes))
            )
        }

        return objects
    }

    /// One data object of a response.
    private struct DataObject {
        /// The tag number; `7` stands for `87`.
        let tag: UInt

        /// The value.
        let value: [UInt8]

        /// The whole encoded data object, as received.
        let encoded: [UInt8]
    }
}
