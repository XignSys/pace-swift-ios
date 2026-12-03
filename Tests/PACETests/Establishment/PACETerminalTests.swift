import PACECrypto
import Testing

@testable import PACE

/// PACE against the published examples and every failure of a run (TR-03110 Part 3, A.3, B.1 and B.14; ICAO 9303-11,
/// section 4.4 and Appendix G.1).
@Suite("PACETerminal")
struct PACETerminalTests {
    private typealias Example = IcaoPaceExample

    private static let provider: any CryptoProvider = {
        do {
            return try makeTestCryptoProvider()
        } catch {
            preconditionFailure("The crypto library could not be loaded.")
        }
    }()

    private static let cardAccess: CardAccess = {
        do {
            return try CardAccess(encoded: CardAccessMother.cardAccess(IcaoExamples.paceInfoEcdhGm))
        } catch {
            preconditionFailure("The example EF.CardAccess is valid.")
        }
    }()

    private static let parameters: PACEParameters = {
        do {
            return try PACEParameters(protocol: .ecdhGMAES128, domainParameterID: 13)
        } catch {
            preconditionFailure("The example parameters are valid.")
        }
    }()

    @Test("runs ICAO Appendix G.1 with the MRZ")
    func runsTheICAOExample() async throws {
        // ICAO 9303-11, Appendix G.1, every byte; only 84 01 0D is added to MSE:Set AT. The appendix has no Secure
        // Messaging, so a simulated card with its session keys checks the channel's first command.
        let card = SimulatedSecureMessagingCard(
            provider: Self.provider,
            encryptionKey: Example.encryptionKey,
            macKey: Example.macKey,
            ssc: 0
        )
        let transport = FakeCardTransport(icaoExchanges(), then: card)
        let result = try await run(transport, icaoPassword())
        let command = try CommandAPDU(cla: 0x00, ins: 0x22, p1: 0x81, p2: 0xB6, data: hex("83 01 01"), ne: 256)

        switch consume result {
        case .failed(let failure):
            Issue.record("PACE failed: \(failure)")
        case .established(let channel, let established):
            #expect(established.chipEphemeralPublicKey == Example.chipPublicKey)
            #expect(established.certificationAuthorityReferences.isEmpty)
            #expect(
                try await channel.transceive(command)
                    == .response(ResponseAPDU(data: hex("83 01 01"), statusWord: .noError))
            )
            channel.close()
        }

        #expect(await transport.isExhausted)
        #expect(await transport.plainCommands.map(\.data) == [hex("83 01 01")])
    }

    @Test("runs the Worked Example with the PIN and a CHAT")
    func runsTheWorkedExample() async throws {
        // The Worked Example puts 84 after the CHAT; the library sends the data objects in the order TR-03110 Part 3,
        // B.1, and ICAO 9303-11, section 4.4.4.1, list them: 80, 83, 84, 7F4C. Every other byte is the example's.
        let example = WorkedExample.mseSetAt
        let mseSetAT = Array(example[..<20]) + hex("84 01 0D") + WorkedExample.paceChat
        let transport = FakeCardTransport([
            .respond(command: mseSetAT, response: hex("90 00")),
            .respond(
                command: WorkedExample.generalAuthenticateGetNonce,
                response: WorkedExample.generalAuthenticateGetNonceResponse
            ),
            .respond(command: WorkedExample.paceMapNonce, response: WorkedExample.paceMapNonceResponse),
            .respond(command: WorkedExample.paceKeyAgreement, response: WorkedExample.paceKeyAgreementResponse),
            .respond(
                command: WorkedExample.paceMutualAuthentication,
                response: WorkedExample.paceMutualAuthenticationResponse
            ),
            .respond(command: WorkedExample.smMseSetDstProtected, response: WorkedExample.smMseSetDstResponseProtected)
        ])
        var generator = Self.workedExampleKeys()
        var pin = ascii("123456")
        let result = try await PACETerminal(provider: makeTestCryptoProvider()).establish(
            transport: transport,
            cardAccess: CardAccess(encoded: WorkedExample.efCardAccess),
            parameters: PACEParameters(
                protocol: .ecdhGMAES128,
                domainParameterID: 13,
                chat: WorkedExample.paceChat
            ),
            password: .pin(PIN(takingOver: &pin)),
            using: &generator
        )

        #expect(Array(example[20..<20 + WorkedExample.paceChat.count]) == WorkedExample.paceChat)

        switch consume result {
        case .failed(let failure):
            Issue.record("PACE failed: \(failure)")
        case .established(let channel, let established):
            // Section 4.1, the first command after PACE, protected with the session keys of section 3.4 at SSC 1.
            #expect(established.certificationAuthorityReferences == [Array("DECVCAAT00001".utf8)])
            #expect(established.chipEphemeralPublicKey == Array(WorkedExample.paceKeyAgreementResponse[4..<69]))
            #expect(
                try await channel.transceive(CommandAPDU(encoded: WorkedExample.smMseSetDst))
                    == .response(ResponseAPDU(data: [], statusWord: .noError))
            )
        }

        #expect(await transport.isExhausted)
    }

    @Test("sends the certificate extensions after the CHAT")
    func sendsTheCertificateExtensionsAfterTheCHAT() async throws {
        // TR-03110 Part 3, B.1 and B.14.1: 65 follows the CHAT. The Worked Example has no 65; its responses do not
        // depend on MSE:Set AT, so the run completes.
        let extensions = CertificateExtensionsMother.eIDAccessAndSpecialFunctions
        let data = Array(WorkedExample.mseSetAt[5..<20]) + hex("84 01 0D") + WorkedExample.paceChat + extensions
        let transport = FakeCardTransport([
            .respond(command: hex("00 22 C1 A4") + [UInt8(data.count)] + data, response: hex("90 00")),
            .respond(
                command: WorkedExample.generalAuthenticateGetNonce,
                response: WorkedExample.generalAuthenticateGetNonceResponse
            ),
            .respond(command: WorkedExample.paceMapNonce, response: WorkedExample.paceMapNonceResponse),
            .respond(command: WorkedExample.paceKeyAgreement, response: WorkedExample.paceKeyAgreementResponse),
            .respond(
                command: WorkedExample.paceMutualAuthentication,
                response: WorkedExample.paceMutualAuthenticationResponse
            )
        ])
        var generator = Self.workedExampleKeys()
        var pin = ascii("123456")
        let result = try await PACETerminal(provider: makeTestCryptoProvider()).establish(
            transport: transport,
            cardAccess: CardAccess(encoded: WorkedExample.efCardAccess),
            parameters: PACEParameters(
                protocol: .ecdhGMAES128,
                domainParameterID: 13,
                chat: WorkedExample.paceChat,
                certificateExtensions: extensions
            ),
            password: .pin(PIN(takingOver: &pin)),
            using: &generator
        )

        switch consume result {
        case .failed(let failure):
            Issue.record("PACE failed: \(failure)")
        case .established(let channel, let established):
            #expect(established.certificationAuthorityReferences == [Array("DECVCAAT00001".utf8)])
            channel.close()
        }

        #expect(await transport.isExhausted)
    }

    @Test("can be called from an actor")
    @MainActor
    func canBeCalledFromAnActor() async throws {
        // Compiles only if the password can be sent to the run and the result back to the caller's actor.
        let result = try await run(FakeCardTransport(icaoExchanges()), icaoPassword())

        #expect(failure(of: result) == nil)
    }

    @Test("works with random ephemeral keys")
    func worksWithRandomEphemeralKeys() async throws {
        // The first command with data that depends on the terminal's key is step 2; its response is refused here.
        let exchanges = icaoExchanges()
        let transport = RecordingTransport(responses: [hex("90 00"), Example.encryptedNonceResponse, hex("6A 80")])
        var password = ascii(Example.mrzInformation)
        let result = try await PACETerminal(provider: makeTestCryptoProvider()).establish(
            transport: transport,
            cardAccess: Self.cardAccess,
            parameters: Self.parameters,
            password: .mrz(MRZ(takingOverInformation: &password))
        )
        let commands = await transport.commands

        #expect(failure(of: result) == .cardError(step: .mapNonce, statusWord: StatusWord(0x6A80)))
        #expect(commands.count == 3)
        #expect(commands[2].count == exchanges[2].command.count)
        #expect(commands[2] != exchanges[2].command)
    }

    @Test("reports the status word of every step")
    func reportsTheStatusWordOfEveryStep() async throws {
        // TR-03110 Part 3, B.14.1 and B.14.2: 6A 80, incorrect parameters, and 69 82, which may stand for a password
        // that cannot be used but also for a terminal that is not authorized, have no meaning of their own here.
        for (index, step) in PACEStep.allCases.enumerated() {
            #expect(
                failure(of: try await run(failingAt(index, hex("6A 80")), icaoPassword()))
                    == .cardError(step: step, statusWord: StatusWord(0x6A80))
            )
            #expect(
                failure(of: try await run(failingAt(index, hex("69 82")), icaoPassword()))
                    == .cardError(step: step, statusWord: StatusWord(0x6982))
            )
        }
    }

    @Test("goes on after the retry counter warning of MSE:Set AT", arguments: ["63 C2", "63 C3", "63 CF"])
    func goesOnAfterTheWarning(statusWord: String) async throws {
        // TR-03110 Part 3, B.14.1: with 63 CX the password has been selected; X tries are left. X = 1 and X = 0 are the
        // suspended and the blocked password, tested below.
        var exchanges = icaoExchanges()

        exchanges[0] = .respond(command: exchanges[0].command, response: hex(statusWord))

        let transport = FakeCardTransport(exchanges)

        #expect(failure(of: try await run(transport, icaoPassword())) == nil)
        #expect(await transport.isExhausted)
    }

    @Test(
        "stops at MSE:Set AT for a password that cannot be used",
        arguments: [
            // TR-03110 Part 3, B.14.1: 63 C1 suspended, 63 C0 blocked, 62 83 deactivated. Without a channel of an earlier
            // run, nothing has resumed a suspended password, so the run ends at 63 C1 as well.
            ("63 C1", PACEResult.PasswordState.suspended),
            ("63 C0", .blocked),
            ("62 83", .deactivated)
        ]
    )
    func stopsAtMSESetAT(statusWord: String, state: PACEResult.PasswordState) async throws {
        let transport = failingAt(0, hex(statusWord))

        #expect(
            failure(of: try await run(transport, icaoPassword()))
                == .passwordNotUsable(step: .setAuthenticationTemplate, state: state)
        )
        #expect(await transport.commands.count == 1)
    }

    @Test(
        "reports a failed authentication in every General Authenticate step",
        arguments: [
            // TR-03110 Part 3, B.14.2: 63 00 without, 63 CX with the number of tries left.
            ("63 00", nil),
            ("63 C2", 2),
            ("63 C1", 1),
            ("63 C0", 0)
        ] as [(String, Int?)]
    )
    func reportsAFailedAuthentication(statusWord: String, remainingTries: Int?) async throws {
        for (index, step) in PACEStep.allCases.enumerated().dropFirst() {
            #expect(
                failure(of: try await run(failingAt(index, hex(statusWord)), icaoPassword()))
                    == .authenticationFailed(step: step, remainingTries: remainingTries)
            )
        }
    }

    @Test(
        "reports a password that cannot be used in every General Authenticate step",
        arguments: [
            // TR-03110 Part 3, B.14.2: 69 85 suspended, 69 83 blocked, 69 84 deactivated.
            ("69 85", PACEResult.PasswordState.suspended),
            ("69 83", .blocked),
            ("69 84", .deactivated)
        ]
    )
    func reportsAPasswordThatCannotBeUsed(statusWord: String, state: PACEResult.PasswordState) async throws {
        for (index, step) in PACEStep.allCases.enumerated().dropFirst() {
            #expect(
                failure(of: try await run(failingAt(index, hex(statusWord)), icaoPassword()))
                    == .passwordNotUsable(step: step, state: state)
            )
        }
    }

    @Test("keeps the status words of one command to that command")
    func keepsTheStatusWordsToTheirCommand() async throws {
        // B.14.1 lists 63 00 and the 69 8X words for General Authenticate only, B.14.2 lists 62 83 for MSE:Set AT only.
        for value: UInt16 in [0x6300, 0x6983, 0x6984, 0x6985] {
            let statusWord = StatusWord(value)

            #expect(
                failure(of: try await run(failingAt(0, [statusWord.sw1, statusWord.sw2]), icaoPassword()))
                    == .cardError(step: .setAuthenticationTemplate, statusWord: statusWord)
            )
        }

        #expect(
            failure(of: try await run(failingAt(1, hex("62 83")), icaoPassword()))
                == .cardError(step: .encryptedNonce, statusWord: StatusWord(0x6283))
        )
    }

    @Test(
        "refuses malformed responses",
        arguments: [
            // No status word.
            (0, hex("90"), PACEStep.setAuthenticationTemplate),
            // Step 1: an empty nonce, one that is not whole blocks, another tag, no data at all.
            (1, hex("7C 02 80 00 90 00"), .encryptedNonce),
            (1, hex("7C 0A 80 08 01 02 03 04 05 06 07 08 90 00"), .encryptedNonce),
            (1, hex("7C 13 80 11") + [UInt8](repeating: 0, count: 17) + hex("90 00"), .encryptedNonce),
            (1, hex("7C 12 81 10") + [UInt8](repeating: 0, count: 16) + hex("90 00"), .encryptedNonce),
            (1, hex("90 00"), .encryptedNonce),
            // Step 2: two objects instead of one.
            (2, hex("7C 06 82 01 04 82 01 04 90 00"), .mapNonce),
            // Step 3: not 7C, and 7C with a length that is not DER.
            (3, hex("30 00 90 00"), .keyAgreement),
            (3, hex("7C 81 43") + Array(IcaoPaceExample.keyAgreementResponse[2..<71]), .keyAgreement),
            // Step 4: 88 without 87, 87 before 86, and a third CA reference (TR-03110 Part 3, B.1 and B.1.4).
            (4, hex("7C 0D 86 08 3A BB 96 74 BC E9 3C 08 88 01 41 90 00"), .mutualAuthentication),
            (4, hex("7C 0D 87 01 41 86 08 3A BB 96 74 BC E9 3C 08 90 00"), .mutualAuthentication),
            (
                4, hex("7C 13 86 08 3A BB 96 74 BC E9 3C 08 87 01 41 88 01 42 88 01 43 90 00"),
                .mutualAuthentication
            ),
            // ICAO 9303-11, section 4.4.4: 8A MUST NOT be present without Chip Authentication Mapping.
            (4, hex("7C 0E 86 08 3A BB 96 74 BC E9 3C 08 8A 02 00 00 90 00"), .mutualAuthentication)
        ] as [(Int, [UInt8], PACEStep)]
    )
    func refusesMalformedResponses(index: Int, response: [UInt8], step: PACEStep) async throws {
        #expect(
            failure(of: try await run(failingAt(index, response), icaoPassword())) == .malformedResponse(step: step)
        )
    }

    @Test("returns the CA references as the octets the chip sent")
    func returnsTheCAReferencesAsOctets() async throws {
        // TR-03110 Part 3, B.1.4: the values of 87 and 88 in card order. They are neither decoded nor checked: A0 is a
        // character of ISO/IEC 8859-1 that UTF-8 would change, 1F and 7F are unassigned codes (D.2, Table 27 and
        // D.2.1.4), and the second value is longer than the 16 characters of a reference.
        let token = hex("86 08 3A BB 96 74 BC E9 3C 08")
        let first = hex("A0 1F 7F 41")
        let second = [UInt8](repeating: 0x42, count: 17)
        let response = hex("7C 23") + token + hex("87 04") + first + hex("88 11") + second + hex("90 00")
        let result = try await run(failingAt(4, response), icaoPassword())

        switch consume result {
        case .failed(let failure):
            Issue.record("PACE failed: \(failure)")
        case .established(let channel, let established):
            #expect(established.certificationAuthorityReferences == [first, second])
            channel.close()
        }
    }

    @Test("accepts a nonce of two blocks")
    func acceptsANonceOfTwoBlocks() async throws {
        // TR-03110 Part 3, A.3.3, and ICAO 9303-11, section 4.4.3.3: the nonce is a multiple of the block size. The map
        // nonce command depends on the terminal's mapping key only, so a run with another nonce reaches step 2.
        let exchanges = icaoExchanges()
        let transport = FakeCardTransport([
            exchanges[0],
            .respond(command: Example.encryptedNonce, response: try encryptedNonceResponse(length: 32)),
            .respond(command: Example.mapNonce, response: hex("6A 80"))
        ])

        #expect(
            failure(of: try await run(transport, icaoPassword()))
                == .cardError(step: .mapNonce, statusWord: StatusWord(0x6A80))
        )
    }

    @Test("refuses a nonce longer than the group order", arguments: [48, 64])
    func refusesALongNonce(length: Int) async throws {
        // A.3.3 sets no upper bound, but the constant-time multiplication refuses scalars longer than the group order,
        // 32 bytes for brainpoolP256r1.
        let transport = FakeCardTransport([
            icaoExchanges()[0],
            .respond(command: Example.encryptedNonce, response: try encryptedNonceResponse(length: length))
        ])

        #expect(failure(of: try await run(transport, icaoPassword())) == .malformedResponse(step: .encryptedNonce))
    }

    @Test("refuses invalid chip keys")
    func refusesInvalidChipKeys() async throws {
        var mapping = Example.mapNonceResponse
        var agreement = Example.keyAgreementResponse

        mapping[68] ^= 1
        agreement[34] ^= 1

        // TR-03110 Part 3, A.2.2.1 and D.2.1.2: a point that is not on the curve, a compressed point.
        #expect(
            failure(of: try await run(failingAt(2, mapping), icaoPassword())) == .invalidChipKey(step: .mapNonce)
        )
        #expect(
            failure(
                of: try await run(
                    failingAt(2, hex("7C 23 82 21 02") + Array(Example.mapNonceResponse[5..<37]) + hex("90 00")),
                    icaoPassword()
                )
            ) == .invalidChipKey(step: .mapNonce)
        )
        #expect(
            failure(of: try await run(failingAt(3, agreement), icaoPassword())) == .invalidChipKey(step: .keyAgreement)
        )
        // TR-03110 Part 2, section 3.2.1; ICAO 9303-11, section 4.4.1 d): the terminal's own key sent back.
        #expect(
            failure(
                of: try await run(
                    failingAt(3, hex("7C 43 84 41") + Example.terminalPublicKey + hex("90 00")),
                    icaoPassword()
                )
            ) == .invalidChipKey(step: .keyAgreement)
        )
    }

    @Test("refuses a wrong chip token")
    func refusesAWrongChipToken() async throws {
        var response = Example.mutualAuthenticationResponse

        response[11] ^= 1

        #expect(failure(of: try await run(failingAt(4, response), icaoPassword())) == .invalidChipToken)
    }

    @Test("passes the transport failure on")
    func passesTheTransportFailureOn() async throws {
        let exchanges = icaoExchanges()
        let transport = FakeCardTransport([exchanges[0], exchanges[1], .fail(command: Example.mapNonce)])

        await #expect(throws: LostConnection()) {
            _ = try await run(transport, icaoPassword())
        }
        #expect(await transport.isExhausted)
    }

    @Test("sends nothing when the task is already cancelled")
    func sendsNothingWhenCancelled() async throws {
        let transport = FakeCardTransport([])
        let task = Task {
            unsafe withUnsafeCurrentTask { unsafe $0?.cancel() }

            return failure(of: try await run(transport, icaoPassword()))
        }

        await #expect(throws: CancellationError.self) {
            _ = try await task.value
        }
        #expect(await transport.commands.isEmpty)
    }

    @Test("stops between commands when the task is cancelled")
    func stopsBetweenCommands() async throws {
        let transport = CancellingTransport()
        let task = Task {
            failure(of: try await run(transport, icaoPassword()))
        }

        await #expect(throws: CancellationError.self) {
            _ = try await task.value
        }
        #expect(await transport.commandCount == 1)
    }

    @Test("sends nothing for parameters the library does not implement")
    func sendsNothingForUnimplementedParameters() async throws {
        // ICAO 9303-11, Appendix G.2 offers DH with the 1024-bit MODP group, ID 0; Integrated Mapping and ID 19 (RFU,
        // Table 4) are not implemented either.
        let cardAccess = try CardAccess(
            encoded: CardAccessMother.cardAccess(
                IcaoExamples.paceInfoEcdhGm,
                IcaoExamples.paceInfoDhGm,
                CardAccessMother.paceInfo(parameterID: 19),
                CardAccessMother.paceInfo(protocol: CardAccessMother.ecdhIMAES256)
            )
        )
        let parameters = [
            try PACEParameters(protocol: .dhGMAES128, domainParameterID: 0),
            try PACEParameters(protocol: .ecdhGMAES128, domainParameterID: 19),
            try PACEParameters(protocol: .ecdhIMAES256, domainParameterID: 13)
        ]

        for choice in parameters {
            let transport = FakeCardTransport([])
            let result = try await terminal().establish(
                transport: transport,
                cardAccess: cardAccess,
                parameters: choice,
                password: icaoPassword()
            )

            #expect(failure(of: result) == .parametersNotSupported)
            #expect(await transport.commands.isEmpty)
        }
    }

    @Test("sends nothing for a PACEInfo of another version")
    func sendsNothingForAnotherVersion() async throws {
        // ICAO 9303-11, section 9.2.1: the version MUST be 2.
        let cardAccess = try CardAccess(encoded: CardAccessMother.cardAccess(CardAccessMother.paceInfo(version: 1)))
        let transport = FakeCardTransport([])
        let result = try await terminal().establish(
            transport: transport,
            cardAccess: cardAccess,
            parameters: Self.parameters,
            password: icaoPassword()
        )

        #expect(failure(of: result) == .parametersNotSupported)
        #expect(await transport.commands.isEmpty)
    }

    @Test("sends nothing for parameters the card does not offer")
    func sendsNothingForParametersNotOffered() async throws {
        // ICAO 9303-11, Appendix I.1: Chip Authentication Mapping on ID 13 only.
        let cardAccess = try CardAccess(encoded: CardAccessMother.cardAccess(IcaoExamples.paceInfoEcdhCam))
        let transport = FakeCardTransport([])
        let result = try await terminal().establish(
            transport: transport,
            cardAccess: cardAccess,
            parameters: Self.parameters,
            password: icaoPassword()
        )

        #expect(failure(of: result) == .parametersNotOffered)
        #expect(await transport.commands.isEmpty)
    }

    /// The failure of `result`, or `nil` if PACE succeeded.
    private func failure(of result: consuming PACEResult) -> PACEResult.Failure? {
        switch consume result {
        case .established:
            nil
        case .failed(let failure):
            failure
        }
    }

    /// The ICAO example's run on `transport`, with the example's ephemeral private keys drawn from a generator.
    private func run(
        _ transport: any CardTransport,
        _ password: consuming PACEPassword
    ) async throws -> PACEResult {
        var generator = FixedRandomNumberGenerator(Example.mappingPrivateKey + Example.agreementPrivateKey)

        return try await PACETerminal(provider: makeTestCryptoProvider()).establish(
            transport: transport,
            cardAccess: Self.cardAccess,
            parameters: Self.parameters,
            password: password,
            using: &generator
        )
    }

    /// A terminal with the cryptographic library's random keys.
    private func terminal() throws -> PACETerminal {
        try PACETerminal(provider: makeTestCryptoProvider())
    }

    /// A generator with the ephemeral private keys of the Worked Example, section 3: the mapping key, then the key of
    /// the key agreement.
    private static func workedExampleKeys() -> FixedRandomNumberGenerator {
        FixedRandomNumberGenerator(WorkedExample.paceMappingPrivateKey + WorkedExample.paceAgreementPrivateKey)
    }

    /// The ICAO example until the exchange at `index`, which the card answers with `response`.
    private func failingAt(_ index: Int, _ response: [UInt8]) -> FakeCardTransport {
        let exchanges = icaoExchanges()

        return FakeCardTransport(
            exchanges[..<index] + [.respond(command: exchanges[index].command, response: response)]
        )
    }

    /// A response to step 1 with a nonce of `length` bytes, encrypted with the `K_pi` of the ICAO example.
    private func encryptedNonceResponse(length: Int) throws -> [UInt8] {
        let key = try Self.provider.aesKey(SecretBytes(copying: Example.passwordKey))
        let nonce = (0..<length).map { UInt8($0 + 1) }
        let encrypted = try Self.provider.encryptCBC(nonce, iv: [UInt8](repeating: 0, count: 16), key: key)

        return [0x7C, UInt8(length + 2), 0x80, UInt8(length)] + encrypted + hex("90 00")
    }

    /// The exchanges of the ICAO example.
    private func icaoExchanges() -> [Exchange] {
        [
            .respond(command: Example.mseSetAtWithDomainParameterReference, response: hex("90 00")),
            .respond(command: Example.encryptedNonce, response: Example.encryptedNonceResponse),
            .respond(command: Example.mapNonce, response: Example.mapNonceResponse),
            .respond(command: Example.keyAgreement, response: Example.keyAgreementResponse),
            .respond(command: Example.mutualAuthentication, response: Example.mutualAuthenticationResponse)
        ]
    }

    /// The password of the ICAO example.
    private func icaoPassword() -> sending PACEPassword {
        var information = ascii(Example.mrzInformation)

        do {
            return .mrz(try MRZ(takingOverInformation: &information))
        } catch {
            preconditionFailure("The example MRZ information is valid.")
        }
    }
}

/// A card that answers with the given responses, whatever the commands.
private actor RecordingTransport: CardTransport {
    /// The responses still to come.
    private var responses: [[UInt8]]

    /// The commands received, in order.
    private(set) var commands: [[UInt8]] = []

    /// Scripts the card.
    init(responses: [[UInt8]]) {
        self.responses = responses
    }

    func transceive(_ command: [UInt8]) async throws -> [UInt8] {
        commands.append(command)

        return responses.removeFirst()
    }
}

/// A card that accepts the first command and cancels the task of the caller while it does.
private actor CancellingTransport: CardTransport {
    /// The number of commands received.
    private(set) var commandCount = 0

    func transceive(_ command: [UInt8]) async throws -> [UInt8] {
        commandCount += 1
        unsafe withUnsafeCurrentTask { unsafe $0?.cancel() }

        return hex("90 00")
    }
}
