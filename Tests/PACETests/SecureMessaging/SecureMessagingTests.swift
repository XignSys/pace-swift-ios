import PACECrypto
import Testing

@testable import PACE

/// PACE Secure Messaging (TR-03110 Part 3, F) on the protected APDUs of the BSI EAC2 Worked Example v1.02, sections 4.1,
/// 4.2, 4.6, 5.1 and 5.2 (keys of section 3.4), the other command cases against ``SimulatedSecureMessagingCard``, and
/// every way a response can fail.
@Suite("SecureMessaging")
struct SecureMessagingTests {
    /// The counter before MSE:Set AT of section 5.1; ``card()`` and ``responseCard()`` start from it.
    private static let ssc = WorkedExample.smSSCBeforeChipAuthentication

    /// The counter before Get Challenge of section 4.6, the sixth command after PACE: five commands and responses.
    private static let getChallengeSSC: UInt64 = 10

    private static let provider: any CryptoProvider = {
        do {
            return try makeTestCryptoProvider()
        } catch {
            preconditionFailure("The crypto library could not be loaded.")
        }
    }()

    @Test("protects and unprotects the first exchange after PACE")
    func protectsAndUnprotectsTheFirstExchangeAfterPACE() throws {
        // Section 4.1: the first command after PACE, so SSC 1 for the command and 2 for the response (F.5).
        var secureMessaging = try Self.secureMessaging()

        #expect(
            try secureMessaging.protect(CommandAPDU(encoded: WorkedExample.smMseSetDst))
                == WorkedExample.smMseSetDstProtected
        )

        let response = try secureMessaging.unprotect(WorkedExample.smMseSetDstResponseProtected)

        #expect(response == ResponseAPDU(data: [], statusWord: .noError))
        #expect(secureMessaging.ssc == 2)
    }

    @Test("protects an extended command in extended length")
    func protectsAnExtendedCommandInExtendedLength() throws {
        // Section 4.2, PSO:Verify Certificate, the second command after PACE (SSC 3 and 4): extended Lc 00 01 66 becomes
        // 00 01 7F, and the new Le is 00 00 (ICAO 9303-11, Figure 5). The published protected command encrypts another
        // certificate than the plain dump shows: the same for the first 43 data bytes, then another public key and
        // signature; its MAC verifies at SSC 3. The protected command is the reference, so the plain command is built
        // from its decrypted data.
        let published = WorkedExample.psoVerifyCertificateProtected
        let plain = WorkedExample.psoVerifyCertificatePlain
        let decryptedData = try Self.decryptedCryptogram(published, ssc: 3, dataLength: plain.count - 7)
        let command = try CommandAPDU(encoded: Array(plain.prefix(7)) + decryptedData)
        var secureMessaging = try Self.secureMessaging(ssc: 2)

        #expect(Array(decryptedData.prefix(43)) == Array(plain[7..<(7 + 43)]))
        #expect(command.lengthForm == .extended)
        #expect(try secureMessaging.protect(command) == published)
        #expect(
            try secureMessaging.unprotect(WorkedExample.smPsoVerifyCertificateResponseProtected)?.statusWord == .noError
        )
    }

    @Test("protects a command with only Le and decrypts its response")
    func protectsACommandWithOnlyLeAndDecryptsItsResponse() throws {
        // Section 4.6, Get Challenge: DO 97 with Le 08, a response with DO 87.
        var secureMessaging = try Self.secureMessaging(ssc: Self.getChallengeSSC)

        #expect(
            try secureMessaging.protect(CommandAPDU(encoded: WorkedExample.smGetChallenge))
                == WorkedExample.smGetChallengeProtected
        )
        #expect(
            try secureMessaging.unprotect(WorkedExample.smGetChallengeResponseProtected)?.data
                == WorkedExample.smGetChallengeResponseData
        )
    }

    @Test("protects and unprotects the Chip Authentication exchanges")
    func protectsAndUnprotectsTheChipAuthenticationExchanges() throws {
        // Sections 5.1 and 5.2: the MACs verify with SSC 39 to 42.
        var secureMessaging = try Self.secureMessaging(ssc: Self.ssc)

        #expect(
            try secureMessaging.protect(CommandAPDU(encoded: WorkedExample.smCaMseSetAt))
                == WorkedExample.smCaMseSetAtProtected
        )

        let mseResponse = try secureMessaging.unprotect(WorkedExample.smCaMseSetAtResponseProtected)

        #expect(
            try secureMessaging.protect(CommandAPDU(encoded: WorkedExample.smCaGeneralAuthenticate))
                == WorkedExample.smCaGeneralAuthenticateProtected
        )

        let gaResponse = try secureMessaging.unprotect(WorkedExample.smCaGeneralAuthenticateResponseProtected)

        #expect(mseResponse == ResponseAPDU(data: [], statusWord: .noError))
        #expect(
            gaResponse == ResponseAPDU(data: WorkedExample.smCaGeneralAuthenticateResponseData, statusWord: .noError)
        )
        #expect(secureMessaging.ssc == Self.ssc + 4)
    }

    @Test("protects a command without data and Le")
    func protectsACommandWithoutDataAndLe() throws {
        // F.3.1 case 1: only DO 8E (Figure 5).
        var secureMessaging = try Self.secureMessaging(ssc: Self.ssc)
        var card = Self.card()
        let protected = try secureMessaging.protect(CommandAPDU(cla: 0x00, ins: 0x84, p1: 0x00, p2: 0x00))
        let received = try card.receive(protected)

        #expect(protected.count == 4 + 1 + 10 + 1)
        #expect(Array(protected.prefix(7)) == hex("0C 84 00 00 0A 8E 08"))
        #expect(received.data.isEmpty)
        #expect(received.ne == 0)
    }

    @Test("keeps short length with the new Le")
    func keepsShortLengthWithTheNewLe() throws {
        var secureMessaging = try Self.secureMessaging(ssc: Self.ssc)
        var card = Self.card()
        let protected = try secureMessaging.protect(CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00, ne: 223))
        let received = try card.receive(protected)
        let decoded = try CommandAPDU(encoded: protected)

        #expect(decoded.lengthForm == .short)
        #expect(decoded.ne == 256)
        #expect(received.ne == 223)
        #expect(!received.extended)
    }

    @Test("keeps extended length with the new Le and the protected Le")
    func keepsExtendedLengthWithTheNewLeAndTheProtectedLe() throws {
        // ICAO 9303-11, Figure 5: new Le 00 00 for extended length; DO 97 carries both Le bytes.
        var secureMessaging = try Self.secureMessaging(ssc: Self.ssc)
        var card = Self.card()
        let command = try CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00, ne: 65_536, lengthForm: .extended)
        let protected = try secureMessaging.protect(command)
        let received = try card.receive(protected)

        #expect(Array(protected.suffix(2)) == hex("00 00"))
        #expect(received.extended)
        #expect(received.ne == 65_536)
    }

    @Test("protects extended data in extended length")
    func protectsExtendedDataInExtendedLength() throws {
        let data = [UInt8](repeating: 0x5A, count: 240)
        var secureMessaging = try Self.secureMessaging(ssc: Self.ssc)
        var card = Self.card()
        let command = try CommandAPDU(cla: 0x00, ins: 0x2A, p1: 0x00, p2: 0xBE, data: data, lengthForm: .extended)
        let received = try card.receive(secureMessaging.protect(command))

        #expect(received.data == data)
        #expect(received.extended)
    }

    @Test("refuses a short command whose protected form needs extended length")
    func refusesAShortCommandWhoseProtectedFormNeedsExtendedLength() throws {
        // 240 data bytes need Lc' 4 + 1 + 256 + 10 = 271 once protected (87 with a three-byte length, the indicator, the
        // padded data, 8E): more than short length allows. The caller that built the command chooses the length form
        // (TR-03110 Part 3, B.12.2), so it is refused with that length.
        let command = try CommandAPDU(cla: 0x00, ins: 0x2A, p1: 0x00, p2: 0xBE, data: [UInt8](repeating: 0, count: 240))

        #expect(SecureMessaging.refusal(of: command) == .tooLongForShortLength(protectedDataLength: 271))
    }

    @Test("protects the largest short command that still fits")
    func protectsTheLargestShortCommandThatStillFits() throws {
        // 239 bytes: 3 + 1 + 240 + 10 = 254; with Le the protected Le 97 01 00 adds 3, which no longer fits.
        let data = [UInt8](repeating: 0, count: 239)
        let fits = try CommandAPDU(cla: 0x00, ins: 0x2A, p1: 0x00, p2: 0xBE, data: data)
        let withLe = try CommandAPDU(cla: 0x00, ins: 0x2A, p1: 0x00, p2: 0xBE, data: data, ne: 256)
        var secureMessaging = try Self.secureMessaging(ssc: Self.ssc)

        #expect(SecureMessaging.refusal(of: fits) == nil)
        #expect(try secureMessaging.protect(fits).count == 4 + 1 + 254 + 1)
        #expect(SecureMessaging.refusal(of: withLe) == .tooLongForShortLength(protectedDataLength: 257))
    }

    @Test("refuses an extended command whose protected form exceeds extended length")
    func refusesAnExtendedCommandWhoseProtectedFormExceedsExtendedLength() throws {
        // 65 535 data bytes: 87 with a four-byte length (83 01 00 01), the indicator and 65 536 padded bytes, then 8E:
        // 1 + 4 + 65 537 + 10 = 65 552.
        let data = [UInt8](repeating: 0, count: 65_535)
        let command = try CommandAPDU(cla: 0x00, ins: 0x2A, p1: 0x00, p2: 0xBE, data: data, lengthForm: .extended)

        #expect(SecureMessaging.refusal(of: command) == .tooLongForShortLength(protectedDataLength: 65_552))
    }

    @Test("keeps the chaining bit and the logical channel")
    func keepsTheChainingBitAndTheLogicalChannel() throws {
        var secureMessaging = try Self.secureMessaging(ssc: Self.ssc)
        let protected = try secureMessaging.protect(CommandAPDU(cla: 0x11, ins: 0x2A, p1: 0x00, p2: 0x00, data: [1]))

        #expect(protected[0] == 0x1D)
    }

    @Test(
        "refuses class bytes outside the first interindustry class",
        arguments: [0x0C, 0x04, 0x08, 0x80, 0x40, 0xFF] as [UInt8]
    )
    func refusesClassBytesOutsideTheFirstInterindustryClass(cla: UInt8) throws {
        let command = try CommandAPDU(cla: cla, ins: 0xB0, p1: 0x00, p2: 0x00, ne: 1)

        #expect(SecureMessaging.refusal(of: command) == .unsupportedClass)
    }

    @Test("refuses odd instructions")
    func refusesOddInstructions() throws {
        // TR-03110 Part 3, F.3 covers even INS only.
        let command = try CommandAPDU(cla: 0x00, ins: 0xB1, p1: 0x00, p2: 0x00, ne: 1)

        #expect(SecureMessaging.refusal(of: command) == .oddInstruction)
    }

    @Test("rejects a changed MAC, processing status or cryptogram")
    func rejectsAChangedMACProcessingStatusOrCryptogram() throws {
        try expectRejected(Self.changed(WorkedExample.smCaMseSetAtResponseProtected, at: 8))
        try expectRejected(Self.changed(WorkedExample.smCaMseSetAtResponseProtected, at: 3))

        var secureMessaging = try Self.secureMessaging(ssc: Self.ssc + 3)

        #expect(
            try secureMessaging.unprotect(Self.changed(WorkedExample.smCaGeneralAuthenticateResponseProtected, at: 10))
                == nil
        )
    }

    @Test("rejects a response for another counter")
    func rejectsAResponseForAnotherCounter() throws {
        var secureMessaging = try Self.secureMessaging(ssc: Self.ssc + 2)

        #expect(try secureMessaging.unprotect(WorkedExample.smCaMseSetAtResponseProtected) == nil)
    }

    @Test("rejects a status word outside the MAC that differs from the protected one")
    func rejectsAStatusWordOutsideTheMACThatDiffersFromTheProtectedOne() throws {
        let response = WorkedExample.smCaMseSetAtResponseProtected.dropLast(2) + hex("6A 82")

        try expectRejected(Array(response))
    }

    @Test("rejects plain responses", arguments: ["6987", "6988", "6A82", "9000", "", "90"])
    func rejectsPlainResponses(response: String) throws {
        // TR-03110 Part 3, F.6 and ICAO 9303-11, 9.8.5: a card that aborts Secure Messaging answers without it.
        try expectRejected(hex(response))
    }

    @Test(
        "rejects missing, extra, reordered and trailing data objects and other encodings",
        arguments: [
            "99029000 9000",
            "8E08283CF667655C33A6 99029000 9000",
            "99029000 8E08283CF667655C33A6 800100 9000",
            "99029000 8E08283CF667655C33A6 00 9000",
            "99029000 8E07283CF667655C33 9000",
            "9981029000 8E08283CF667655C33A6 9000",
            "B9029000 8E08283CF667655C33A6 9000",
            "9F190290 00 8E08283CF667655C33A6 9000"
        ]
    )
    func rejectsMissingExtraReorderedAndTrailingDataObjects(response: String) throws {
        // The data objects must be exactly [87] 99 8E in DER (TR-03110 Part 3, F.3 and Table 32): a constructed 99 or
        // a tag in high-tag-number form is not 99.
        try expectRejected(hex(response))
    }

    @Test("rejects wrong padding and indicator behind a valid MAC")
    func rejectsWrongPaddingAndIndicatorBehindAValidMAC() throws {
        var card = Self.responseCard()

        try expectRejected(
            card.respondRaw(plaintext: [UInt8](repeating: 0x11, count: 16), indicator: 0x01, statusWord: 0x9000)
        )

        card = Self.responseCard()
        try expectRejected(
            card.respondRaw(plaintext: [UInt8](repeating: 0, count: 16), indicator: 0x01, statusWord: 0x9000)
        )

        card = Self.responseCard()
        try expectRejected(
            card.respondRaw(
                plaintext: hex("41 80") + [UInt8](repeating: 0, count: 30),
                indicator: 0x01,
                statusWord: 0x9000
            )
        )

        card = Self.responseCard()
        try expectRejected(
            card.respondRaw(plaintext: hex("41800000000000000000000000000000"), indicator: 0x02, statusWord: 0x9000)
        )
    }

    @Test("accepts a response of the simulated card")
    func acceptsAResponseOfTheSimulatedCard() throws {
        var card = Self.responseCard()
        var secureMessaging = try Self.secureMessaging(ssc: Self.ssc + 1)
        let response = try secureMessaging.unprotect(card.respond(data: hex("01 02 03 04 05"), statusWord: 0x6282))

        #expect(response == ResponseAPDU(data: hex("01 02 03 04 05"), statusWord: StatusWord(0x6282)))
    }

    /// The first `dataLength` bytes of the plain data in the cryptogram of the extended protected command `command`
    /// (`87 82 01 71 01` at offset 7), decrypted with the IV of `ssc`.
    private static func decryptedCryptogram(_ command: [UInt8], ssc: UInt8, dataLength: Int) throws -> [UInt8] {
        let key = try provider.aesKey(SecretBytes(copying: WorkedExample.paceEncryptionKey))
        let counter = [UInt8](repeating: 0, count: 15) + [ssc]
        let cryptogramLength = (Int(command[9]) << 8 | Int(command[10])) - 1
        let iv = try provider.encryptBlock(counter, key: key)
        let plain = try provider.decryptCBC(Array(command[12..<(12 + cryptogramLength)]), iv: iv, key: key)

        return unsafe plain.withUnsafeBytes { unsafe Array($0.prefix(dataLength)) }
    }

    private func expectRejected(_ response: [UInt8], sourceLocation: SourceLocation = #_sourceLocation) throws {
        var secureMessaging = try Self.secureMessaging(ssc: Self.ssc + 1)

        #expect(try secureMessaging.unprotect(response) == nil, sourceLocation: sourceLocation)
    }

    /// Secure Messaging with the keys of the Worked Example, section 3.4, at `ssc`.
    private static func secureMessaging(ssc: UInt64 = 0) throws -> SecureMessaging {
        SecureMessaging(keys: try sessionKeys(), provider: provider, ssc: ssc)
    }

    /// The session keys of the Worked Example, section 3.4.
    static func sessionKeys() throws -> PACESessionKeys {
        PACESessionKeys(
            encryption: try provider.aesKey(SecretBytes(copying: WorkedExample.paceEncryptionKey)),
            mac: try provider.aesKey(SecretBytes(copying: WorkedExample.paceMacKey))
        )
    }

    /// The card's side of a command, for Secure Messaging at ``ssc``.
    private static func card() -> SimulatedSecureMessagingCard {
        SimulatedSecureMessagingCard(
            provider: provider,
            encryptionKey: WorkedExample.paceEncryptionKey,
            macKey: WorkedExample.paceMacKey,
            ssc: ssc
        )
    }

    /// The card's side of a response, for Secure Messaging at ``ssc`` + 1.
    private static func responseCard() -> SimulatedSecureMessagingCard {
        SimulatedSecureMessagingCard(
            provider: provider,
            encryptionKey: WorkedExample.paceEncryptionKey,
            macKey: WorkedExample.paceMacKey,
            ssc: ssc + 1
        )
    }

    /// `bytes` with the lowest bit of the byte at `index` flipped.
    private static func changed(_ bytes: [UInt8], at index: Int) -> [UInt8] {
        var changed = bytes

        changed[index] ^= 0x01

        return changed
    }
}
