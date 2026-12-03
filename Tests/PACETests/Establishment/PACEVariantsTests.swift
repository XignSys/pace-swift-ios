import PACECrypto
import Testing

@testable import PACE

/// PACE with ECDH, Generic Mapping or Chip Authentication Mapping and AES-128, AES-192 or AES-256 on the Brainpool and
/// NIST curves (TR-03110 Part 3, Table 4, A.2.3.2; ICAO 9303-11, sections 4.4.3.2 and 4.4.3.5; RFC 5639; RFC 5114).
///
/// No published PACE example covers any variant but AES-128 on brainpoolP256r1, so every variant runs against a
/// simulated card written from TR-03110 Part 3.
@Suite("PACE variants")
struct PACEVariantsTests {
    /// A curve of Table 4 and the length of its order `q` in bytes (RFC 5639, sections 3.2 to 3.7; RFC 5114, sections
    /// 2.4 to 2.8).
    struct TestCurve: Sendable, CustomTestStringConvertible {
        let parameterID: Int
        let curve: Curve
        let orderLength: Int

        var testDescription: String {
            "ID \(parameterID)"
        }
    }

    /// A protocol, the last two arcs of its object identifier and its key derivation (TR-03110 Part 3, A.1.1.1,
    /// A.2.3.2; ICAO 9303-11, section 9.2.1).
    struct TestProtocol: Sendable, CustomTestStringConvertible {
        let paceProtocol: PACEProtocol
        let familyArc: UInt8
        let lastArc: UInt8
        let hash: HashAlgorithm
        let keyLength: Int

        var isChipAuthenticationMapping: Bool {
            familyArc == 0x06
        }

        var testDescription: String {
            "\(paceProtocol)"
        }
    }

    /// One run: a protocol on a curve with a nonce of some length.
    struct Run: Sendable, CustomTestStringConvertible {
        let testProtocol: TestProtocol
        let testCurve: TestCurve
        let nonceLength: Int

        var testDescription: String {
            "\(testProtocol.paceProtocol) on ID \(testCurve.parameterID), nonce of \(nonceLength) bytes"
        }
    }

    private static let provider: any CryptoProvider = {
        do {
            return try makeTestCryptoProvider()
        } catch {
            preconditionFailure("The crypto library could not be loaded.")
        }
    }()

    private static let block = 16

    static let curves = [
        TestCurve(parameterID: 8, curve: .nistP192, orderLength: 24),
        TestCurve(parameterID: 9, curve: .brainpoolP192r1, orderLength: 24),
        TestCurve(parameterID: 10, curve: .nistP224, orderLength: 28),
        TestCurve(parameterID: 11, curve: .brainpoolP224r1, orderLength: 28),
        TestCurve(parameterID: 12, curve: .nistP256, orderLength: 32),
        TestCurve(parameterID: 13, curve: .brainpoolP256r1, orderLength: 32),
        TestCurve(parameterID: 14, curve: .brainpoolP320r1, orderLength: 40),
        TestCurve(parameterID: 15, curve: .nistP384, orderLength: 48),
        TestCurve(parameterID: 16, curve: .brainpoolP384r1, orderLength: 48),
        TestCurve(parameterID: 17, curve: .brainpoolP512r1, orderLength: 64),
        TestCurve(parameterID: 18, curve: .nistP521, orderLength: 66)
    ]

    static let protocols = [
        TestProtocol(paceProtocol: .ecdhGMAES128, familyArc: 0x02, lastArc: 0x02, hash: .sha1, keyLength: 16),
        TestProtocol(paceProtocol: .ecdhGMAES192, familyArc: 0x02, lastArc: 0x03, hash: .sha256, keyLength: 24),
        TestProtocol(paceProtocol: .ecdhGMAES256, familyArc: 0x02, lastArc: 0x04, hash: .sha256, keyLength: 32),
        TestProtocol(paceProtocol: .ecdhCAMAES128, familyArc: 0x06, lastArc: 0x02, hash: .sha1, keyLength: 16),
        TestProtocol(paceProtocol: .ecdhCAMAES192, familyArc: 0x06, lastArc: 0x03, hash: .sha256, keyLength: 24),
        TestProtocol(paceProtocol: .ecdhCAMAES256, familyArc: 0x06, lastArc: 0x04, hash: .sha256, keyLength: 32)
    ]

    /// AES-256 on brainpoolP512r1 and on P-521, the longest commands, with each mapping.
    static let largestVariants: [Run] = protocols.filter { $0.keyLength == 32 }.flatMap { testProtocol in
        curves.filter { [17, 18].contains($0.parameterID) }.map {
            Run(testProtocol: testProtocol, testCurve: $0, nonceLength: $0.orderLength / block * block)
        }
    }

    /// Every protocol on every curve with every nonce of whole blocks up to the length of the order (A.3.3).
    static let runs: [Run] = protocols.flatMap { testProtocol in
        curves.flatMap { testCurve in
            stride(from: block, through: testCurve.orderLength, by: block).map {
                Run(testProtocol: testProtocol, testCurve: testCurve, nonceLength: $0)
            }
        }
    }

    @Test("implements both mappings with AES on every ECDH ID of Table 4, nothing else")
    func implementsTheECDHVariants() {
        for paceProtocol in PACEProtocol.allCases {
            for parameterID in 0...31 {
                let expectedProtocol = Self.protocols.first { $0.paceProtocol == paceProtocol }
                let expectedCurve = Self.curves.first { $0.parameterID == parameterID }
                let variant = ImplementedPACE.variant(of: paceProtocol, parameterID: parameterID)

                if let expectedProtocol, let expectedCurve {
                    #expect(
                        variant
                            == ImplementedPACE.Variant(
                                curve: expectedCurve.curve,
                                hash: expectedProtocol.hash,
                                keyLength: expectedProtocol.keyLength
                            )
                    )
                } else {
                    #expect(variant == nil, "\(paceProtocol) on ID \(parameterID)")
                }
            }
        }
    }

    @Test("knows the length of every order")
    func knowsTheLengthOfEveryOrder() {
        for testCurve in Self.curves {
            #expect(Self.provider.parameters(of: testCurve.curve).orderByteCount == testCurve.orderLength)
        }
    }

    @Test("prefers the baseline, then Generic Mapping, the longer keys and the larger curves, never IDs 8 and 9")
    func prefersTheBaselineThenLongerKeysAndLargerCurves() {
        // BSI TR-03116-2: AES-128 on brainpoolP256r1 first; TR-03110 Part 3, note to Table 4: IDs 8 and 9 are
        // deprecated.
        let larger = [18, 17, 16, 15, 14, 13, 12, 11, 10]
        let genericMapping =
            [(PACEProtocol.ecdhGMAES128, 13)] + larger.map { (PACEProtocol.ecdhGMAES256, $0) }
            + larger.map { (PACEProtocol.ecdhGMAES192, $0) }
            + larger.filter { $0 != 13 }.map { (PACEProtocol.ecdhGMAES128, $0) }
        let chipAuthenticationMapping = [PACEProtocol.ecdhCAMAES256, .ecdhCAMAES192, .ecdhCAMAES128].flatMap {
            paceProtocol in larger.map { (paceProtocol, $0) }
        }
        let expected = genericMapping + chipAuthenticationMapping

        #expect(ImplementedPACE.preferredVariants.map(\.0) == expected.map(\.0))
        #expect(ImplementedPACE.preferredVariants.map(\.1) == expected.map(\.1))
    }

    @Test("chooses the deprecated IDs 8 and 9 only when asked", arguments: [8, 9])
    func choosesTheDeprecatedIDsOnlyWhenAsked(parameterID: Int64) throws {
        let cardAccess = try CardAccess(
            encoded: CardAccessMother.cardAccess(
                CardAccessMother.paceInfo(protocol: CardAccessMother.ecdhGMAES256, parameterID: parameterID)
            )
        )

        #expect(try PACEParameters.defaultChoice(for: cardAccess) == nil)
        #expect(
            try PACEParameters.defaultChoice(
                for: try CardAccess(
                    encoded: CardAccessMother.cardAccess(
                        CardAccessMother.paceInfo(protocol: CardAccessMother.ecdhGMAES256, parameterID: parameterID),
                        CardAccessMother.paceInfo(protocol: CardAccessMother.ecdhGMAES192, parameterID: 11)
                    )
                )
            ) == PACEParameters(protocol: .ecdhGMAES192, domainParameterID: 11)
        )
    }

    @Test("chooses Chip Authentication Mapping only if the card offers no Generic Mapping")
    func choosesChipAuthenticationMappingLast() throws {
        let camOnly = try CardAccess(
            encoded: CardAccessMother.cardAccess(
                CardAccessMother.paceInfo(protocol: CardAccessMother.ecdhCAMAES128, parameterID: 13)
            )
        )
        let both = try CardAccess(
            encoded: CardAccessMother.cardAccess(
                CardAccessMother.paceInfo(protocol: CardAccessMother.ecdhCAMAES256, parameterID: 17),
                CardAccessMother.paceInfo(protocol: CardAccessMother.ecdhGMAES128, parameterID: 11)
            )
        )

        #expect(
            try PACEParameters.defaultChoice(for: camOnly)
                == PACEParameters(protocol: .ecdhCAMAES128, domainParameterID: 13)
        )
        #expect(
            try PACEParameters.defaultChoice(for: both)
                == PACEParameters(protocol: .ecdhGMAES128, domainParameterID: 11)
        )
    }

    @Test("derives AES-192 and AES-256 keys with SHA-256 and AES-128 keys with SHA-1")
    func derivesTheKeysWithTheRightHash() throws {
        // TR-03110 Part 3, A.2.3.2: SHA-1, octets 1 to 16; SHA-256, octets 1 to 24; SHA-256, all 32 octets.
        let secret: [UInt8] = Array(0..<32)
        let block = [UInt8](repeating: 0x5A, count: Self.block)

        for testProtocol in Self.protocols {
            let variant = ImplementedPACE.Variant(
                curve: .brainpoolP256r1,
                hash: testProtocol.hash,
                keyLength: testProtocol.keyLength
            )
            let key = try KeyDerivation.key(
                from: SecretBytes(copying: secret),
                counter: KeyDerivation.macKeyCounter,
                variant: variant,
                provider: Self.provider
            )
            let hash = try Self.provider.hash(testProtocol.hash, of: SecretBytes(copying: secret + [0, 0, 0, 2]))
            let expected = try Self.provider.aesKey(hash.prefix(testProtocol.keyLength))

            #expect(key.byteCount == testProtocol.keyLength)
            #expect(
                try Self.provider.encryptBlock(block, key: key) == Self.provider.encryptBlock(block, key: expected)
            )
        }
    }

    @Test("runs every variant with every nonce up to the order", arguments: runs)
    func runsEveryVariant(run: Run) async throws {
        let card = Self.card(run.testProtocol, run.testCurve, nonceLength: run.nonceLength)
        let result = try await Self.establish(card, run.testProtocol, run.testCurve)

        switch consume result {
        case .failed(let failure):
            Issue.record("PACE failed: \(failure)")
        case .established(let channel, let established):
            // The session keys of the variant protect the next command (TR-03110 Part 3, F).
            #expect(
                try await channel.transceive(CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x81, p2: 0x00, ne: 256))
                    == .response(ResponseAPDU(data: SimulatedPACECard.responseData, statusWord: .noError))
            )
            try await Self.expectChipAuthentication(established, card, run.testProtocol, run.testCurve)
        }

        #expect(await card.isEstablished)
    }

    @Test("refuses a nonce longer than the order", arguments: curves)
    func refusesANonceLongerThanTheOrder(testCurve: TestCurve) async throws {
        // The whole blocks after the longest one that fits the order.
        let nonceLength = (testCurve.orderLength / Self.block + 1) * Self.block
        let card = Self.card(Self.protocols[0], testCurve, nonceLength: nonceLength)
        let result = try await Self.establish(card, Self.protocols[0], testCurve)

        #expect(Self.failure(of: result) == .malformedResponse(step: .encryptedNonce))
        #expect(await card.commands.count == 2)
    }

    @Test("runs AES-256 on brainpoolP512r1 and P-521 through a channel in short length", arguments: largestVariants)
    func runsTheLargestVariantsThroughAChannel(run: Run) async throws {
        // TR-03110 Part 3, B.12.2 and F.5: every command of the second run is protected with the keys of the first and
        // stays short; the longest, General Authenticate with a 129-byte or 133-byte point, has 161 protected bytes.
        let testProtocol = run.testProtocol
        let testCurve = run.testCurve
        let earlierRun = SimulatedSecureMessagingCard(
            provider: Self.provider,
            encryptionKey: IcaoPaceExample.encryptionKey,
            macKey: IcaoPaceExample.macKey,
            ssc: 0
        )
        let card = Self.card(testProtocol, testCurve, nonceLength: run.nonceLength, earlierRun: earlierRun)
        let outer = SecureMessagingChannel(
            transport: card,
            secureMessaging: SecureMessaging(
                keys: PACESessionKeys(
                    encryption: try Self.provider.aesKey(SecretBytes(copying: IcaoPaceExample.encryptionKey)),
                    mac: try Self.provider.aesKey(SecretBytes(copying: IcaoPaceExample.macKey))
                ),
                provider: Self.provider
            )
        )
        var can = ascii("123456")
        let result = try await PACETerminal(provider: makeTestCryptoProvider()).establish(
            through: outer,
            cardAccess: Self.cardAccess(testProtocol, testCurve),
            parameters: PACEParameters(protocol: testProtocol.paceProtocol, domainParameterID: testCurve.parameterID),
            password: .can(CAN(takingOver: &can))
        )

        switch consume result {
        case .failed(let failure):
            Issue.record("PACE failed: \(failure)")
        case .established(let channel, let established):
            #expect(
                try await channel.transceive(CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x81, p2: 0x00, ne: 256))
                    == .response(ResponseAPDU(data: SimulatedPACECard.responseData, statusWord: .noError))
            )
            try await Self.expectChipAuthentication(established, card, testProtocol, testCurve)
        }

        let lengths = await card.commands.prefix(5).map(\.count)

        #expect(lengths.max() == 4 + 1 + 161 + 1)
    }

    /// A simulated card for `testProtocol` on `testCurve` with the CAN `123456`.
    private static func card(
        _ testProtocol: TestProtocol,
        _ testCurve: TestCurve,
        nonceLength: Int,
        earlierRun: SimulatedSecureMessagingCard? = nil
    ) -> SimulatedPACECard {
        SimulatedPACECard(
            provider: provider,
            variant: SimulatedPACECard.Variant(
                protocolOID: hex("04 00 7F 00 07 02 02 04") + [testProtocol.familyArc, testProtocol.lastArc],
                parameterID: UInt8(testCurve.parameterID),
                curve: testCurve.curve,
                hash: testProtocol.hash,
                keyLength: testProtocol.keyLength
            ),
            password: ascii("123456"),
            passwordReference: 0x02,
            nonceLength: nonceLength,
            earlierRun: earlierRun
        )
    }

    /// Expects Chip Authentication Data after Chip Authentication Mapping only, which verifies against the card's
    /// static public key and not against another point (ICAO 9303-11, section 4.4.3.5.2).
    private static func expectChipAuthentication(
        _ established: PACEResult.Established,
        _ card: SimulatedPACECard,
        _ testProtocol: TestProtocol,
        _ testCurve: TestCurve
    ) async throws {
        guard testProtocol.isChipAuthenticationMapping else {
            #expect(established.chipAuthentication == nil)
            return
        }

        let chipAuthentication = try #require(established.chipAuthentication)
        let generator = try provider.encode(provider.generator(of: testCurve.curve))

        #expect(chipAuthentication.verify(chipPublicKey: await card.staticPublicKey))
        #expect(!chipAuthentication.verify(chipPublicKey: generator))
    }

    /// EF.CardAccess with one `PACEInfo` for `testProtocol` on `testCurve`.
    private static func cardAccess(_ testProtocol: TestProtocol, _ testCurve: TestCurve) throws -> CardAccess {
        try CardAccess(
            encoded: CardAccessMother.cardAccess(
                CardAccessMother.paceInfo(
                    protocol: hex("06 0A 04 00 7F 00 07 02 02 04") + [testProtocol.familyArc, testProtocol.lastArc],
                    parameterID: Int64(testCurve.parameterID)
                )
            )
        )
    }

    /// PACE with the CAN `123456` against `card`.
    private static func establish(
        _ card: SimulatedPACECard,
        _ testProtocol: TestProtocol,
        _ testCurve: TestCurve
    ) async throws -> PACEResult {
        var can = ascii("123456")

        return try await PACETerminal(provider: makeTestCryptoProvider()).establish(
            transport: card,
            cardAccess: cardAccess(testProtocol, testCurve),
            parameters: PACEParameters(protocol: testProtocol.paceProtocol, domainParameterID: testCurve.parameterID),
            password: .can(CAN(takingOver: &can))
        )
    }

    /// The failure of `result`, or `nil` if PACE succeeded.
    private static func failure(of result: consuming PACEResult) -> PACEResult.Failure? {
        switch consume result {
        case .established:
            nil
        case .failed(let failure):
            failure
        }
    }
}
