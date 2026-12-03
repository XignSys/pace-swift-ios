import PACECrypto
import Testing

@testable import PACE

/// The commands, data objects, key derivation, password encoding and tokens of PACE.
@Suite("PACE components")
struct PACEComponentsTests {
    private static let provider: any CryptoProvider = {
        do {
            return try makeTestCryptoProvider()
        } catch {
            preconditionFailure("The crypto library could not be loaded.")
        }
    }()

    private static let variant = ImplementedPACE.Variant(curve: .brainpoolP256r1, hash: .sha1, keyLength: 16)

    @Test("builds MSE:Set AT without a CHAT")
    func buildsMSESetATWithoutCHAT() throws {
        // ICAO 9303-11, Appendix G.1, with 84 01 0D added.
        let command = try PACECommands.mseSetAT(
            protocol: .ecdhGMAES128,
            passwordReference: 0x01,
            domainParameterReference: 13,
            chat: nil,
            certificateExtensions: nil
        )

        #expect(command.encode() == IcaoPaceExample.mseSetAtWithDomainParameterReference)
    }

    @Test("builds MSE:Set AT with a CHAT")
    func buildsMSESetATWithCHAT() throws {
        // Worked Example section 3.1 with the PIN, password reference 03. The Worked Example puts 84 after the CHAT;
        // TR-03110 Part 3, B.1, and ICAO 9303-11, section 4.4.4.1, list it before the CHAT.
        let example = WorkedExample.mseSetAt
        let chat = Array(example[20..<example.count - 3])
        let reference = Array(example[(example.count - 3)...])
        let command = try PACECommands.mseSetAT(
            protocol: .ecdhGMAES128,
            passwordReference: 0x03,
            domainParameterReference: 13,
            chat: WorkedExample.paceChat,
            certificateExtensions: nil
        )

        #expect(chat == WorkedExample.paceChat)
        #expect(reference == hex("84 01 0D"))
        #expect(command.encode() == Array(example[..<20]) + reference + chat)
    }

    @Test("appends the certificate extensions after the CHAT")
    func appendsTheCertificateExtensionsAfterTheCHAT() throws {
        // TR-03110 Part 3, B.1: 80, 83, 84, 7F4C, 65.
        let extensions = CertificateExtensionsMother.eIDAccessAndSpecialFunctions
        let data =
            hex("80 0A 04 00 7F 00 07 02 02 04 02 02 83 01 03 84 01 0D") + WorkedExample.paceChat + extensions
        let command = try PACECommands.mseSetAT(
            protocol: .ecdhGMAES128,
            passwordReference: 0x03,
            domainParameterReference: 13,
            chat: WorkedExample.paceChat,
            certificateExtensions: extensions
        )

        #expect(command.encode() == hex("00 22 C1 A4") + [UInt8(data.count)] + data)
    }

    @Test("keeps MSE:Set AT short also when protected")
    func keepsMSESetATShortAlsoWhenProtected() {
        // TR-03110 Part 3, B.12.2: MSE:Set AT never uses extended length. 18 bytes of 80, 83 and 84 and the 21 bytes of
        // the CHAT leave 200 bytes for the extensions: 239 plain bytes pad to 240, so 87 81 F1 01 with the cryptogram
        // (244 bytes) and 8E 08 with the MAC (10) give 254; one more plain byte pads to 256 (F.3, F.4).
        let chat = WorkedExample.paceChat

        #expect(chat.count == 21)
        #expect(
            PACECommands.mseSetATFitsShortLength(
                protocol: .ecdhGMAES128,
                chat: chat,
                certificateExtensions: CertificateExtensionsMother.ofSize(200)
            )
        )
        #expect(
            !PACECommands.mseSetATFitsShortLength(
                protocol: .ecdhGMAES128,
                chat: chat,
                certificateExtensions: CertificateExtensionsMother.ofSize(201)
            )
        )
        #expect(PACECommands.mseSetATFitsShortLength(protocol: .ecdhGMAES128, chat: nil, certificateExtensions: nil))
    }

    @Test("puts the object identifier of the protocol into the mechanism reference")
    func putsTheObjectIdentifier() throws {
        // TR-03110 Part 3, A.1.1.1: id-PACE-ECDH-IM-AES-CBC-CMAC-256 is 0.4.0.127.0.7.2.2.4.4.4.
        let command = try PACECommands.mseSetAT(
            protocol: .ecdhIMAES256,
            passwordReference: 0x02,
            domainParameterReference: 13,
            chat: nil,
            certificateExtensions: nil
        )

        #expect(command.encode() == hex("00 22 C1 A4 12 80 0A 04 00 7F 00 07 02 02 04 04 04 83 01 02 84 01 0D"))
    }

    @Test("chains every General Authenticate but the last")
    func chainsGeneralAuthenticate() throws {
        // ICAO 9303-11, Appendix G.1: CLA 10 for steps 1 to 3, CLA 00 for step 4, Le 00 for every step.
        let token = DynamicAuthenticationData.encode([
            .init(tag: DynamicAuthenticationData.terminalToken, value: hex("C2B0BD78 D94BA866"))
        ])

        #expect(
            try PACECommands.generalAuthenticate(data: DynamicAuthenticationData.encode([]), isLast: false).encode()
                == IcaoPaceExample.encryptedNonce
        )
        #expect(
            try PACECommands.generalAuthenticate(data: token, isLast: true).encode()
                == IcaoPaceExample.mutualAuthentication
        )
    }

    @Test("encodes the empty object of step 1")
    func encodesTheEmptyObject() {
        // TR-03110 Part 3, B.1, footnote 5: an empty dynamic authentication data object.
        #expect(DynamicAuthenticationData.encode([]) == hex("7C 00"))
    }

    @Test("decodes the response of step 4 of the Worked Example")
    func decodesStep4() throws {
        let response = WorkedExample.paceMutualAuthenticationResponse
        let objects = try #require(DynamicAuthenticationData.decode(Array(response[..<(response.count - 2)])))

        #expect(objects.map(\.tag) == [0x06, 0x07])
        #expect(objects[0].value == hex("A2 65 8C 2F 38 60 0B 0F"))
        #expect(String(decoding: objects[1].value, as: UTF8.self) == "DECVCAAT00001")
    }

    @Test("encodes and decodes in order")
    func encodesAndDecodesInOrder() {
        let encoded = DynamicAuthenticationData.encode([
            .init(tag: 0x07, value: hex("41")),
            .init(tag: 0x06, value: hex("01 02"))
        ])

        #expect(encoded == hex("7C 07 87 01 41 86 02 01 02"))
        #expect(DynamicAuthenticationData.decode(encoded)?.map(\.tag) == [0x07, 0x06])
    }

    @Test(
        "refuses what is not DER dynamic authentication data",
        arguments: [
            "",
            // Another outer tag: a SEQUENCE, a context-specific object, a primitive application object.
            "30 03 80 01 00",
            "BC 03 80 01 00",
            "5C 03 80 01 00",
            // Trailing bytes, a truncated object.
            "7C 03 80 01 00 00",
            "7C 03 80 02 00",
            // Inner objects that are not context-specific primitive objects.
            "7C 03 04 01 00",
            "7C 05 A0 03 04 01 00",
            "7C 03 40 01 00",
            // A length that is not DER.
            "7C 81 03 80 01 00",
            "7C 04 80 81 01 00"
        ]
    )
    func refusesNonDER(encoded: String) {
        #expect(DynamicAuthenticationData.decode(hex(encoded)) == nil)
    }

    @Test("encodes the public key data object of ICAO Appendix G.1")
    func encodesThePublicKeyDataObject() throws {
        // ICAO 9303-11, Appendix G.1: the input data for T_IFD.
        #expect(
            try AuthenticationToken.publicKeyDataObject(
                protocol: .ecdhGMAES128,
                publicPoint: IcaoPaceExample.chipPublicKey
            ) == hex("7F 49 4F 06 0A 04 00 7F 00 07 02 02 04 02 02 86 41") + IcaoPaceExample.chipPublicKey
        )
    }

    @Test("computes the tokens of ICAO Appendix G.1")
    func computesTheICAOTokens() throws {
        // ICAO 9303-11, Appendix G.1: T_IFD C2B0BD78 D94BA866 and T_IC 3ABB9674 BCE93C08.
        let key = try Self.provider.aesKey(SecretBytes(copying: IcaoPaceExample.macKey))

        #expect(try token(key, over: IcaoPaceExample.chipPublicKey) == hex("C2B0BD78 D94BA866"))
        #expect(try token(key, over: IcaoPaceExample.terminalPublicKey) == hex("3ABB9674 BCE93C08"))
    }

    @Test("computes the tokens of the Worked Example")
    func computesTheWorkedExampleTokens() throws {
        // Worked Example section 3.5: the terminal sends A2 7A ..., the chip answers A2 65 ... (the labels T_PICC and
        // T_PCD of the example are swapped against the APDUs).
        let key = try Self.provider.aesKey(SecretBytes(copying: WorkedExample.paceMacKey))
        let chipKey = Array(WorkedExample.paceKeyAgreementResponse[4..<69])
        let terminalKey = Array(WorkedExample.paceKeyAgreement[9..<74])

        #expect(try token(key, over: chipKey) == hex("A2 7A E7 B3 65 73 C1 D9"))
        #expect(try token(key, over: terminalKey) == hex("A2 65 8C 2F 38 60 0B 0F"))
    }

    @Test("hashes the MRZ information of ICAO Appendix G")
    func hashesTheMRZ() throws {
        var information = ascii(IcaoPaceExample.mrzInformation)
        let password = PACEPassword.mrz(try MRZ(takingOverInformation: &information))
        let encoded = try PasswordEncoding.encode(password, provider: Self.provider)

        #expect(bytes(encoded) == IcaoPaceExample.encodedPassword)
        #expect(try mac(of: passwordKey(encoded)) == mac(of: key(IcaoPaceExample.passwordKey)))
    }

    @Test("encodes the PIN as its characters")
    func encodesThePIN() throws {
        // Worked Example section 3: K_pi of the PIN 123456.
        var characters = ascii("123456")
        let password = PACEPassword.pin(try PIN(takingOver: &characters))
        let encoded = try PasswordEncoding.encode(password, provider: Self.provider)

        #expect(bytes(encoded) == hex("31 32 33 34 35 36"))
        #expect(try mac(of: passwordKey(encoded)) == mac(of: key(WorkedExample.pacePasswordKey)))
    }

    @Test("encodes the CAN and the PUK as their characters")
    func encodesTheCANAndPUK() throws {
        // TR-03110 Part 3, Table 5: the CAN and the PUK are character strings like the PIN.
        var can = ascii("123456")
        var puk = ascii("1234567890")

        #expect(
            bytes(try PasswordEncoding.encode(.can(try CAN(takingOver: &can)), provider: Self.provider))
                == hex("31 32 33 34 35 36")
        )
        #expect(
            bytes(try PasswordEncoding.encode(.puk(try PUK(takingOver: &puk)), provider: Self.provider))
                == hex("31 32 33 34 35 36 37 38 39 30")
        )
    }

    @Test("derives the session keys of the ICAO example")
    func derivesTheSessionKeys() throws {
        // ICAO 9303-11, Appendix G.1: the shared secret of the key agreement and the session keys KS_Enc and KS_MAC.
        let secret = SecretBytes(copying: IcaoPaceExample.sharedSecret)
        let encryption = try KeyDerivation.key(
            from: secret,
            counter: KeyDerivation.encryptionKeyCounter,
            variant: Self.variant,
            provider: Self.provider
        )
        let macKey = try KeyDerivation.key(
            from: secret,
            counter: KeyDerivation.macKeyCounter,
            variant: Self.variant,
            provider: Self.provider
        )

        #expect(try mac(of: encryption) == mac(of: key(IcaoPaceExample.encryptionKey)))
        #expect(try mac(of: macKey) == mac(of: key(IcaoPaceExample.macKey)))
    }

    @Test("uses the counters of the specification")
    func usesTheCounters() {
        // TR-03110 Part 3, A.2.3: KDF_Enc uses c = 1, KDF_MAC c = 2, KDF_pi c = 3.
        #expect(KeyDerivation.encryptionKeyCounter == 1)
        #expect(KeyDerivation.macKeyCounter == 2)
        #expect(KeyDerivation.passwordKeyCounter == 3)
    }

    /// The token over `point`.
    private func token(_ key: borrowing AESKey, over point: [UInt8]) throws -> [UInt8] {
        try AuthenticationToken.compute(key: key, protocol: .ecdhGMAES128, publicPoint: point, provider: Self.provider)
    }

    /// `K_pi` from the encoded password.
    private func passwordKey(_ encoded: borrowing SecretBytes) throws -> AESKey {
        try KeyDerivation.key(
            from: encoded,
            counter: KeyDerivation.passwordKeyCounter,
            variant: Self.variant,
            provider: Self.provider
        )
    }

    /// The key with the published bytes.
    private func key(_ bytes: [UInt8]) throws -> AESKey {
        try Self.provider.aesKey(SecretBytes(copying: bytes))
    }

    /// The MAC over a fixed block, which identifies a key that does not expose its bytes.
    private func mac(of key: borrowing AESKey) throws -> [UInt8] {
        try Self.provider.cmac([UInt8](repeating: 0, count: 16), key: key)
    }
}
