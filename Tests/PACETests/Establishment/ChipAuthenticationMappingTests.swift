import PACECrypto
import Testing

@testable import PACE

/// PACE with Chip Authentication Mapping against ICAO 9303-11, sections 4.4.3.3.3, 4.4.3.5 and 4.4.4, and Appendix I.1.
@Suite("Chip Authentication Mapping")
struct ChipAuthenticationMappingTests {
    private typealias Example = IcaoCamExample

    private static let provider: any CryptoProvider = {
        do {
            return try makeTestCryptoProvider()
        } catch {
            preconditionFailure("The crypto library could not be loaded.")
        }
    }()

    @Test("runs ICAO Appendix I.1 with the MRZ")
    func runsTheICAOExample() async throws {
        // ICAO 9303-11, Appendix I.1, every byte; only 84 01 0D is added to MSE:Set AT. The appendix has no Secure
        // Messaging, so a simulated card with its session keys checks the channel's first command.
        let card = SimulatedSecureMessagingCard(
            provider: Self.provider,
            encryptionKey: Example.encryptionKey,
            macKey: Example.macKey,
            ssc: 0
        )
        let transport = FakeCardTransport(icaoExchanges(), then: card)
        let result = try await run(transport)
        let command = try CommandAPDU(cla: 0x00, ins: 0x22, p1: 0x81, p2: 0xB6, data: hex("83 01 01"), ne: 256)

        switch consume result {
        case .failed(let failure):
            Issue.record("PACE failed: \(failure)")
        case .established(let channel, let established):
            #expect(established.chipEphemeralPublicKey == Example.chipPublicKey)
            #expect(established.certificationAuthorityReferences.isEmpty)
            #expect(established.chipAuthentication?.verify(chipPublicKey: Example.chipStaticPublicKey) == true)
            #expect(
                try await channel.transceive(command)
                    == .response(ResponseAPDU(data: hex("83 01 01"), statusWord: .noError))
            )
            channel.close()
        }

        #expect(await transport.isExhausted)
        #expect(await transport.plainCommands.map(\.data) == [hex("83 01 01")])
    }

    @Test("takes the published PK_IC from the published ChipAuthenticationPublicKeyInfo")
    func takesThePublishedKeyFromTheKeyInfo() throws {
        // ICAO 9303-11, Appendix I.1: the BIT STRING 03 42 00 holds PK_IC, and the key ID 13 is the parameterId of the
        // PACEInfo (section 9.2.1).
        let info = Example.chipAuthenticationPublicKeyInfo

        #expect(Array(info[29..<32]) == hex("03 42 00"))
        #expect(Array(info[32..<97]) == Example.chipStaticPublicKey)
        #expect(Array(info[97...]) == hex("02 01 0D"))
        #expect(Array(Example.paceInfo.suffix(3)) == hex("02 01 0D"))
    }

    @Test("decrypts the published A_IC with the IV E(KS_Enc, -1)")
    func decryptsThePublishedData() throws {
        // ICAO 9303-11, sections 4.4.3.5.3 and 4.4.3.5.4, and Appendix I.1.
        let key = try encryptionKey()
        let decrypted = try EncryptedChipAuthenticationData.decrypt(
            Example.encryptedChipAuthenticationData,
            key: key,
            orderByteCount: 32,
            provider: Self.provider
        )

        #expect(try Self.provider.encryptBlock([UInt8](repeating: 0xFF, count: 16), key: key) == Example.iv)
        #expect(bytes(of: decrypted) == Example.chipAuthenticationData)
    }

    @Test("refuses A_IC that is not whole blocks, not padded or not as long as the order")
    func refusesMalformedData() throws {
        // ICAO 9303-11, sections 4.4.3.5.3 and 4.4.5.6: FE2OS(CA_IC) has as many bytes as the order, 32 here.
        let key = try encryptionKey()
        let data = Example.chipAuthenticationData
        var brokenPadding = Example.encryptedChipAuthenticationData

        // CBC: a changed byte of the second block changes the same byte of the third, the padding block.
        brokenPadding[16] ^= 1

        let malformed = [
            [],
            Array(Example.encryptedChipAuthenticationData.prefix(47)),
            Example.encryptedChipAuthenticationData + [0],
            brokenPadding,
            try encrypt(data),
            try encrypt(ISO7816Padding.pad(Array(data.prefix(31)))),
            try encrypt(ISO7816Padding.pad(data + [0])),
            try encrypt(ISO7816Padding.pad([0] + data))
        ]

        for encrypted in malformed {
            let decrypted = try EncryptedChipAuthenticationData.decrypt(
                encrypted,
                key: key,
                orderByteCount: 32,
                provider: Self.provider
            )

            #expect(bytes(of: decrypted) == nil, "\(encrypted.count) bytes")
        }
    }

    @Test("requires 8A with Chip Authentication Mapping")
    func requiresTheEncryptedData() async throws {
        // ICAO 9303-11, section 4.4.4: 8A MUST be present if Chip Authentication Mapping is used.
        #expect(
            failure(of: try await run(failingAt(4, response([token()]))))
                == .malformedResponse(step: .mutualAuthentication)
        )
    }

    @Test("refuses 8A out of order and twice")
    func refusesTheEncryptedDataOutOfOrder() async throws {
        let encrypted = tlv(0x8A, Example.encryptedChipAuthenticationData)

        for objects in [[encrypted, token()], [encrypted, token(), encrypted], [token(), encrypted, encrypted]] {
            #expect(
                failure(of: try await run(failingAt(4, response(objects))))
                    == .malformedResponse(step: .mutualAuthentication)
            )
        }
    }

    @Test("takes the CA references before 8A")
    func takesTheReferencesBefore8A() async throws {
        // ICAO 9303-11, section 4.4.4, Table 4: 86, 87, 88, then 8A.
        let references = [tlv(0x87, ascii("DECVCAeID00102")), tlv(0x88, ascii("DECVCAeID00101"))]
        let encrypted = tlv(0x8A, Example.encryptedChipAuthenticationData)
        let result = try await run(failingAt(4, response([token()] + references + [encrypted])))

        switch consume result {
        case .failed(let failure):
            Issue.record("PACE failed: \(failure)")
        case .established(let channel, let established):
            #expect(
                established.certificationAuthorityReferences == [
                    Array("DECVCAeID00102".utf8), Array("DECVCAeID00101".utf8)
                ]
            )
            #expect(established.chipAuthentication?.verify(chipPublicKey: Example.chipStaticPublicKey) == true)
            channel.close()
        }

        #expect(
            failure(of: try await run(failingAt(4, response([token(), encrypted] + references))))
                == .malformedResponse(step: .mutualAuthentication)
        )
    }

    @Test("refuses A_IC that does not decrypt to padded data of the order's length")
    func refusesUndecryptableData() async throws {
        var brokenPadding = Example.encryptedChipAuthenticationData

        brokenPadding[16] ^= 1

        for encrypted in [brokenPadding, Array(brokenPadding.prefix(40)), try encrypt(Example.chipAuthenticationData)] {
            #expect(
                failure(of: try await run(failingAt(4, response([token(), tlv(0x8A, encrypted)]))))
                    == .malformedResponse(step: .mutualAuthentication)
            )
        }
    }

    @Test("checks the chip's token before 8A")
    func checksTheTokenFirst() async throws {
        var wrongToken = token()

        wrongToken[9] ^= 1

        #expect(
            failure(
                of: try await run(
                    failingAt(4, response([wrongToken, tlv(0x8A, Example.encryptedChipAuthenticationData)]))
                )
            ) == .invalidChipToken
        )
    }

    @Test("refuses 8A with Generic Mapping")
    func refusesTheEncryptedDataWithGenericMapping() async throws {
        // ICAO 9303-11, section 4.4.4: 8A MUST NOT be present otherwise. ICAO Appendix G.1 with 8A added.
        let published = IcaoPaceExample.mutualAuthenticationResponse
        let chipToken = Array(published[2..<12])
        let objects = chipToken + tlv(0x8A, Example.encryptedChipAuthenticationData)
        var exchanges = genericMappingExchanges()

        exchanges[4] = .respond(command: exchanges[4].command, response: tlv(0x7C, objects) + hex("90 00"))

        let result = try await PACETerminal(provider: Self.provider) { (step, curve) throws(CryptoError) in
            try Self.provider.scalar(
                from: SecretBytes(
                    copying: step == .mapNonce
                        ? IcaoPaceExample.mappingPrivateKey : IcaoPaceExample.agreementPrivateKey
                ),
                on: curve
            )
        }
        .establish(
            transport: FakeCardTransport(exchanges),
            cardAccess: CardAccess(encoded: CardAccessMother.cardAccess(IcaoExamples.paceInfoEcdhGm)),
            parameters: PACEParameters(protocol: .ecdhGMAES128, domainParameterID: 13),
            password: password(IcaoPaceExample.mrzInformation)
        )

        #expect(failure(of: result) == .malformedResponse(step: .mutualAuthentication))
    }

    @Test("verifies only the chip's static public key")
    func verifiesOnlyTheStaticKey() throws {
        // ICAO 9303-11, section 4.4.3.5.2: PK_Map,IC = KA(CA_IC, PK_IC, D_IC).
        let data = chipAuthenticationData()
        let staticKey = Example.chipStaticPublicKey
        let generator = try Self.provider.encode(Self.provider.generator(of: .brainpoolP256r1))
        var offCurve = staticKey
        let compressed = [0x02 | (staticKey[64] & 1)] + Array(staticKey[1..<33])

        offCurve[64] ^= 1

        #expect(data.verify(chipPublicKey: staticKey))

        for other in [Example.chipMappingKey, generator, Example.chipPublicKey, compressed, offCurve, [], [0x00]] {
            #expect(!data.verify(chipPublicKey: other), "\(other.count) bytes")
        }

        #expect(data.verify(chipPublicKey: staticKey), "verify can be called again")
    }

    @Test("refuses other Chip Authentication Data")
    func refusesOtherData() {
        var other = Example.chipAuthenticationData

        other[31] ^= 1

        let data = ChipAuthenticationData(
            provider: Self.provider,
            curve: .brainpoolP256r1,
            chipMappingKey: Example.chipMappingKey,
            data: SecretBytes(copying: other)
        )

        #expect(!data.verify(chipPublicKey: Example.chipStaticPublicKey))
    }

    @Test("shows no data and is equal only to itself")
    func showsNoData() {
        let data = chipAuthenticationData()
        let same = chipAuthenticationData()

        #expect(String(describing: data) == "ChipAuthenticationData")
        #expect(data == data)
        #expect(data != same)
    }

    /// A copy of the bytes of `secret`, or `nil`.
    private func bytes(of secret: consuming SecretBytes?) -> [UInt8]? {
        switch consume secret {
        case .none:
            nil
        case .some(let secret):
            unsafe secret.withUnsafeBytes { unsafe [UInt8]($0) }
        }
    }

    /// The Chip Authentication Data of the example.
    private func chipAuthenticationData() -> ChipAuthenticationData {
        ChipAuthenticationData(
            provider: Self.provider,
            curve: .brainpoolP256r1,
            chipMappingKey: Example.chipMappingKey,
            data: SecretBytes(copying: Example.chipAuthenticationData)
        )
    }

    /// `KS_Enc` of the example.
    private func encryptionKey() throws -> AESKey {
        try Self.provider.aesKey(SecretBytes(copying: Example.encryptionKey))
    }

    /// `plain` encrypted with `KS_Enc` and the IV of the example.
    private func encrypt(_ plain: [UInt8]) throws -> [UInt8] {
        try Self.provider.encryptCBC(plain, iv: Example.iv, key: encryptionKey())
    }

    /// The chip's token `86` of the example.
    private func token() -> [UInt8] {
        Array(Example.mutualAuthenticationResponse[2..<12])
    }

    /// The response `7C` with `objects`, then `90 00`.
    private func response(_ objects: [[UInt8]]) -> [UInt8] {
        tlv(0x7C, objects.flatMap { $0 }) + hex("90 00")
    }

    /// A data object with a one-byte `tag`.
    private func tlv(_ tag: UInt8, _ value: [UInt8]) -> [UInt8] {
        CertificateExtensionsMother.tlv(tag, value)
    }

    /// The failure of `result`, or `nil` if PACE succeeded.
    private func failure(of result: consuming PACEResult) -> PACEResult.Failure? {
        switch consume result {
        case .established(let channel, _):
            channel.close()
            return nil
        case .failed(let failure):
            return failure
        }
    }

    /// The example's run on `transport`, with the example's private keys.
    private func run(_ transport: any CardTransport) async throws -> sending PACEResult {
        let terminal = PACETerminal(provider: Self.provider) { (step, curve) throws(CryptoError) in
            try Self.provider.scalar(
                from: SecretBytes(copying: step == .mapNonce ? Example.mappingPrivateKey : Example.agreementPrivateKey),
                on: curve
            )
        }

        return try await terminal.establish(
            transport: transport,
            cardAccess: CardAccess(encoded: CardAccessMother.cardAccess(Example.paceInfo)),
            parameters: PACEParameters(protocol: .ecdhCAMAES128, domainParameterID: 13),
            password: password(Example.mrzInformation)
        )
    }

    /// The example until the exchange at `index`, which the card answers with `response`.
    private func failingAt(_ index: Int, _ response: [UInt8]) -> FakeCardTransport {
        let exchanges = icaoExchanges()

        return FakeCardTransport(
            exchanges[..<index] + [.respond(command: exchanges[index].command, response: response)]
        )
    }

    /// The exchanges of the example.
    private func icaoExchanges() -> [Exchange] {
        [
            .respond(command: Example.mseSetAtWithDomainParameterReference, response: hex("90 00")),
            .respond(command: Example.encryptedNonce, response: Example.encryptedNonceResponse),
            .respond(command: Example.mapNonce, response: Example.mapNonceResponse),
            .respond(command: Example.keyAgreement, response: Example.keyAgreementResponse),
            .respond(command: Example.mutualAuthentication, response: Example.mutualAuthenticationResponse)
        ]
    }

    /// The exchanges of ICAO Appendix G.1, Generic Mapping.
    private func genericMappingExchanges() -> [Exchange] {
        [
            .respond(command: IcaoPaceExample.mseSetAtWithDomainParameterReference, response: hex("90 00")),
            .respond(command: IcaoPaceExample.encryptedNonce, response: IcaoPaceExample.encryptedNonceResponse),
            .respond(command: IcaoPaceExample.mapNonce, response: IcaoPaceExample.mapNonceResponse),
            .respond(command: IcaoPaceExample.keyAgreement, response: IcaoPaceExample.keyAgreementResponse),
            .respond(
                command: IcaoPaceExample.mutualAuthentication,
                response: IcaoPaceExample.mutualAuthenticationResponse
            )
        ]
    }

    /// The MRZ password with `information`.
    private func password(_ information: String) -> sending PACEPassword {
        var bytes = ascii(information)

        do {
            return .mrz(try MRZ(takingOverInformation: &bytes))
        } catch {
            preconditionFailure("The example MRZ information is valid.")
        }
    }
}
