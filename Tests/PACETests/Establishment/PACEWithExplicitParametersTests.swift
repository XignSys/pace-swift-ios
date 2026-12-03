import PACECrypto
import Testing

@testable import PACE

/// PACE on explicit domain parameters of EF.CardAccess (TR-03110 Part 3, A.1.1.1, A.2.1, A.2.1.2 and A.2.1.3; ICAO
/// 9303-11, sections 9.2.1, 9.2.2 and 9.5.2; TR-03111, section 5.1.1): a local ID of 32 or more, a
/// `PACEDomainParameterInfo` with it, and parameters that are one of the library's standardized curves.
@Suite("PACE with explicit domain parameters")
struct PACEWithExplicitParametersTests {
    private typealias Example = IcaoPaceExample

    /// Explicit parameters the library must refuse, by name.
    struct Refused: Sendable, CustomTestStringConvertible {
        let name: String
        let info: [UInt8]

        var testDescription: String {
            name
        }
    }

    private static let provider: any CryptoProvider = {
        do {
            return try makeTestCryptoProvider()
        } catch {
            preconditionFailure("The crypto library could not be loaded.")
        }
    }()

    private static let p256r1 = provider.parameters(of: .brainpoolP256r1)

    /// brainpoolP256t1, the twisted curve of brainpoolP256r1: the same prime and order, another `a`, `b` and generator
    /// (RFC 5639, section 3.4).
    private static let brainpoolP256t1 = CardAccessMother.ecAlgorithmIdentifier(
        prime: p256r1.prime,
        a: CardAccessMother.octetString(
            hex("A9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5374")
        ),
        b: CardAccessMother.octetString(
            hex("662C61C430D84EA4FE66A7733D0B76B7BF93EBC4AF2F49256AE58101FEE92B04")
        ),
        generator: hex(
            """
            04
            A3E8EB3CC1CFE7B7732213B23A656149AFA142C47AAFBC2B79A191562E1305F4
            2D996C823439C56D7F7B22E14644417E69BCB6DE39D027001DABE8F35B25C9BE
            """
        ),
        order: p256r1.order,
        cofactor: [1]
    )

    /// Every implemented curve, given explicitly with and without its cofactor.
    static let explicitCurves: [(Curve, Bool)] = Curve.allCases.flatMap { [($0, true), ($0, false)] }

    /// brainpoolP256r1 with one field changed, or encoded in a form that must be refused.
    static let refused: [Refused] = {
        let p = p256r1
        let x = Array(p.generator[1...p.fieldByteCount])
        let y = Array(p.generator[(p.fieldByteCount + 1)...])
        let a = CardAccessMother.octetString(p.a)
        let b = CardAccessMother.octetString(p.b)

        func changed(_ bytes: [UInt8]) -> [UInt8] {
            bytes.dropLast() + [bytes[bytes.count - 1] ^ 0x01]
        }

        func ec(
            algorithm: [UInt8] = CardAccessMother.ecPublicKey,
            version: Int64 = 1,
            fieldType: [UInt8] = CardAccessMother.primeField,
            prime: [UInt8] = p.prime,
            a: [UInt8] = a,
            b: [UInt8] = b,
            seed: [UInt8]? = nil,
            generator: [UInt8] = p.generator,
            order: [UInt8] = p.order,
            cofactor: [UInt8]? = [1]
        ) -> [UInt8] {
            CardAccessMother.ecAlgorithmIdentifier(
                algorithm: algorithm,
                version: version,
                fieldType: fieldType,
                prime: prime,
                a: a,
                b: b,
                seed: seed,
                generator: generator,
                order: order,
                cofactor: cofactor
            )
        }

        func info(_ algorithmIdentifier: [UInt8], family: [UInt8] = CardAccessMother.ecdhGM) -> [UInt8] {
            CardAccessMother.paceDomainParameterInfo(family: family, algorithmIdentifier: algorithmIdentifier)
        }

        let doubled: [UInt8]

        do {
            let generator = try provider.generator(of: .brainpoolP256r1)

            doubled = try provider.encode(provider.add(generator, generator))
        } catch {
            preconditionFailure("2G is a point of brainpoolP256r1.")
        }

        // TR-03110 Part 3, A.2.1.3: only parameters known to be secure; A.2.1.2: explicit ECParameters only; TR-03111,
        // section 5.1.1: version 1, Prime-p for a prime field; ICAO 9303-11, section 4.4.3.2: uncompressed points.
        return [
            Refused(name: "another prime", info: info(ec(prime: changed(p.prime)))),
            Refused(name: "another a", info: info(ec(a: CardAccessMother.octetString(changed(p.a))))),
            Refused(name: "another b", info: info(ec(b: CardAccessMother.octetString(changed(p.b))))),
            Refused(name: "the generator 2G", info: info(ec(generator: doubled))),
            Refused(name: "another order", info: info(ec(order: changed(p.order)))),
            Refused(name: "cofactor 2", info: info(ec(cofactor: [2]))),
            Refused(name: "brainpoolP256t1", info: info(brainpoolP256t1)),
            Refused(name: "a compressed generator", info: info(ec(generator: [0x02 | (y[y.count - 1] & 1)] + x))),
            Refused(name: "a hybrid generator", info: info(ec(generator: [0x06 | (y[y.count - 1] & 1)] + x + y))),
            Refused(name: "version 2", info: info(ec(version: 2))),
            Refused(
                name: "a characteristic-two field",
                info: info(ec(fieldType: CardAccessMother.characteristicTwoField))
            ),
            Refused(
                name: "a seed that is no BIT STRING",
                info: info(ec(a: a, b: b + CardAccessMother.octetString([1])))
            ),
            Refused(
                name: "a named curve",
                info: info(CardAccessMother.sequence([CardAccessMother.ecPublicKey, CardAccessMother.brainpoolP256r1]))
            ),
            Refused(
                name: "implicit parameters",
                info: info(CardAccessMother.sequence([CardAccessMother.ecPublicKey, CardAccessMother.null]))
            ),
            Refused(name: "dhpublicnumber", info: info(ec(algorithm: CardAccessMother.dhPublicNumber))),
            Refused(name: "a DH family", info: info(ec(), family: CardAccessMother.dhGM))
        ]
    }()

    @Test("encodes brainpoolP256r1 as ICAO Appendix G.1 prints it")
    func encodesTheICAOParameters() {
        // Checks the encoder of the other tests against the published encoding.
        #expect(CardAccessMother.ecAlgorithmIdentifier(Self.p256r1) == IcaoExamples.brainpoolP256r1AlgorithmIdentifier)
    }

    @Test("runs ICAO Appendix G.1 on its curve given explicitly")
    func runsTheICAOExampleOnExplicitParameters() async throws {
        // ICAO 9303-11, Appendix G.1, with brainpoolP256r1 as the explicit parameters the appendix prints, under the
        // local ID 32 (0x20) in 84; every other byte is the example's.
        let transport = FakeCardTransport(
            icaoExchanges(mseSetAt: hex("00 22 C1 A4 12 80 0A 04 00 7F 00 07 02 02 04 02 02 83 01 01 84 01 20"))
        )
        let cardAccess = try cardAccess(paceInfo(32), CardAccessMother.paceDomainParameterInfo(parameterID: 32))
        let result = try await establish(transport, cardAccess, 32)

        switch consume result {
        case .failed(let failure):
            Issue.record("PACE failed: \(failure)")
        case .established(let channel, let established):
            #expect(established.chipEphemeralPublicKey == Example.chipPublicKey)
            channel.close()
        }

        #expect(await transport.isExhausted)
    }

    @Test("recognizes every curve given explicitly", arguments: explicitCurves)
    func recognizesEveryCurve(curve: Curve, withCofactor: Bool) async throws {
        let parameterID = 32 + (Curve.allCases.firstIndex(of: curve) ?? 0)
        let card = SimulatedPACECard(
            provider: Self.provider,
            variant: SimulatedPACECard.Variant(
                protocolOID: hex("04 00 7F 00 07 02 02 04 02 02"),
                parameterID: UInt8(parameterID),
                curve: curve,
                hash: .sha1,
                keyLength: 16
            ),
            password: ascii("123456"),
            passwordReference: 0x02,
            nonceLength: 16
        )
        let cardAccess = try cardAccess(
            paceInfo(Int64(parameterID)),
            CardAccessMother.paceDomainParameterInfo(
                parameterID: Int64(parameterID),
                algorithmIdentifier: CardAccessMother.ecAlgorithmIdentifier(
                    Self.provider.parameters(of: curve),
                    withCofactor: withCofactor
                )
            )
        )
        var can = ascii("123456")
        let result = try await PACETerminal(provider: makeTestCryptoProvider()).establish(
            transport: card,
            cardAccess: cardAccess,
            parameters: PACEParameters(protocol: .ecdhGMAES128, domainParameterID: parameterID),
            password: .can(CAN(takingOver: &can))
        )

        #expect(failure(of: result) == nil)
        #expect(await card.isEstablished)
    }

    @Test("runs Chip Authentication Mapping on explicit parameters")
    func runsChipAuthenticationMappingOnExplicitParameters() async throws {
        // ICAO 9303-11, section 9.2.2: a PACEDomainParameterInfo of id-PACE-ECDH-CAM.
        let card = SimulatedPACECard(
            provider: Self.provider,
            variant: SimulatedPACECard.Variant(
                protocolOID: hex("04 00 7F 00 07 02 02 04 06 04"),
                parameterID: 40,
                curve: .brainpoolP256r1,
                hash: .sha256,
                keyLength: 32
            ),
            password: ascii("123456"),
            passwordReference: 0x02,
            nonceLength: 32
        )
        let cardAccess = try cardAccess(
            CardAccessMother.paceInfo(protocol: CardAccessMother.ecdhCAMAES256, parameterID: 40),
            CardAccessMother.paceDomainParameterInfo(parameterID: 40, family: CardAccessMother.ecdhCAM)
        )
        var can = ascii("123456")
        let result = try await PACETerminal(provider: makeTestCryptoProvider()).establish(
            transport: card,
            cardAccess: cardAccess,
            parameters: PACEParameters(protocol: .ecdhCAMAES256, domainParameterID: 40),
            password: .can(CAN(takingOver: &can))
        )

        switch consume result {
        case .failed(let failure):
            Issue.record("PACE failed: \(failure)")
        case .established(let channel, let established):
            let chipAuthentication = try #require(established.chipAuthentication)

            #expect(chipAuthentication.verify(chipPublicKey: await card.staticPublicKey))
            channel.close()
        }
    }

    @Test("reads the parameters by value and in BER")
    func readsTheParametersByValueAndInBER() throws {
        // TR-03111, section 5.1.1: FieldElement is an OCTET STRING, here with a leading zero byte; the seed is not
        // compared, and extension additions after the cofactor are skipped (X.680, clause 52.1). EF.CardAccess may be
        // BER, here with an indefinite length and a long length form.
        let p = Self.p256r1
        let forms = [
            CardAccessMother.ecAlgorithmIdentifier(
                prime: p.prime,
                a: CardAccessMother.octetString([0] + p.a),
                b: CardAccessMother.octetString([0, 0] + p.b),
                seed: [0x5A, 0xA5],
                generator: p.generator,
                order: p.order,
                cofactor: [1],
                extensions: [CardAccessMother.null]
            ),
            [0x30, 0x80] + Array(IcaoExamples.brainpoolP256r1AlgorithmIdentifier.dropFirst(3)) + [0x00, 0x00],
            [0x30, 0x82, 0x00, 0xEC] + Array(IcaoExamples.brainpoolP256r1AlgorithmIdentifier.dropFirst(3))
        ]

        for form in forms {
            let cardAccess = try cardAccess(
                paceInfo(32),
                CardAccessMother.paceDomainParameterInfo(algorithmIdentifier: form)
            )
            let info = try #require(cardAccess.paceDomainParameterInfos.first)

            #expect(
                ImplementedPACE.variant(of: .ecdhGMAES128, explicit: info, provider: Self.provider)
                    == ImplementedPACE.variant(of: .ecdhGMAES128, parameterID: 13)
            )
        }
    }

    @Test("sends nothing for explicit parameters that are not known", arguments: refused)
    func sendsNothingForUnknownParameters(refused: Refused) async throws {
        let transport = FakeCardTransport([])
        let cardAccess = try cardAccess(paceInfo(32), refused.info)
        let result = try await establish(transport, cardAccess, 32)

        #expect(failure(of: result) == .parametersNotSupported)
        #expect(await transport.commands.isEmpty)
    }

    @Test("sends nothing for an ID that does not fit one byte")
    func sendsNothingForALargeID() async throws {
        // TR-03110 Part 3, B.14.1, does not say how 84 encodes an ID above 255.
        let transport = FakeCardTransport([])
        let cardAccess = try cardAccess(paceInfo(256), CardAccessMother.paceDomainParameterInfo(parameterID: 256))
        let result = try await establish(transport, cardAccess, 256)

        #expect(failure(of: result) == .parametersNotSupported)
        #expect(await transport.commands.isEmpty)
    }

    @Test("sends nothing without the parameters of the ID")
    func sendsNothingWithoutTheParameters() async throws {
        // A PACEInfo with ID 32 but no PACEDomainParameterInfo with it, and a PACEInfo without an ID (ICAO 9303-11,
        // section 9.2.1, allows that for a single explicit set), which PACEParameters cannot name.
        let offers = [
            try cardAccess(paceInfo(32), CardAccessMother.paceDomainParameterInfo(parameterID: 33)),
            try cardAccess(paceInfo(32)),
            try cardAccess(paceInfo(nil), CardAccessMother.paceDomainParameterInfo(parameterID: nil))
        ]

        for cardAccess in offers {
            let transport = FakeCardTransport([])
            let result = try await establish(transport, cardAccess, 32)

            #expect(failure(of: result) == .parametersNotOffered)
            #expect(await transport.commands.isEmpty)
        }
    }

    @Test("never chooses explicit parameters by default")
    func neverChoosesExplicitParametersByDefault() throws {
        // TR-03110 Part 3, A.2.1.1: standardized domain parameters SHOULD be used.
        let cardAccess = try cardAccess(paceInfo(32), CardAccessMother.paceDomainParameterInfo(parameterID: 32))

        #expect(try PACEParameters.defaultChoice(for: cardAccess) == nil)
    }

    /// The ICAO example's run with the parameter ID `parameterID` on `transport`.
    private func establish(
        _ transport: FakeCardTransport,
        _ cardAccess: CardAccess,
        _ parameterID: Int
    ) async throws -> PACEResult {
        var information = ascii(Example.mrzInformation)
        let terminal = PACETerminal(provider: Self.provider) { (step, curve) throws(CryptoError) in
            try Self.provider.scalar(
                from: SecretBytes(
                    copying: step == .mapNonce ? Example.mappingPrivateKey : Example.agreementPrivateKey
                ),
                on: curve
            )
        }

        return try await terminal.establish(
            transport: transport,
            cardAccess: cardAccess,
            parameters: PACEParameters(protocol: .ecdhGMAES128, domainParameterID: parameterID),
            password: .mrz(MRZ(takingOverInformation: &information))
        )
    }

    /// A `PACEInfo` of ECDH, Generic Mapping and AES-128 with the parameter ID `parameterID`.
    private func paceInfo(_ parameterID: Int64?) -> [UInt8] {
        CardAccessMother.paceInfo(protocol: CardAccessMother.ecdhGMAES128, parameterID: parameterID)
    }

    /// EF.CardAccess with `securityInfos`.
    private func cardAccess(_ securityInfos: [UInt8]...) throws -> CardAccess {
        try CardAccess(encoded: CardAccessMother.element(tag: 0x31, content: securityInfos.flatMap { $0 }))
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

    /// The exchanges of ICAO 9303-11, Appendix G.1, with `mseSetAt` first.
    private func icaoExchanges(mseSetAt: [UInt8]) -> [Exchange] {
        [
            .respond(command: mseSetAt, response: hex("90 00")),
            .respond(command: Example.encryptedNonce, response: Example.encryptedNonceResponse),
            .respond(command: Example.mapNonce, response: Example.mapNonceResponse),
            .respond(command: Example.keyAgreement, response: Example.keyAgreementResponse),
            .respond(command: Example.mutualAuthentication, response: Example.mutualAuthenticationResponse)
        ]
    }
}
