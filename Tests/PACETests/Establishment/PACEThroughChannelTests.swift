import PACECrypto
import Testing

@testable import PACE

/// A second PACE run through the channel of a first one, as TR-03110 Part 2, sections 2.4.1 and 3.2.2, uses it to
/// resume a suspended PIN.
///
/// No published example covers it, so two are combined: the session keys of ICAO 9303-11, Appendix G.1, are the first
/// run's channel, and the BSI EAC2 Worked Example v1.02, section 3 (PIN, CHAT), is the second run, whose commands and
/// responses the simulated card protects with the first run's keys (TR-03110 Part 3, F.5: the commands of the key
/// agreement are protected with the old keys and the old send sequence counter). Section 4.1 then shows that the new
/// channel uses the Worked Example's keys with the send sequence counter 0.
@Suite("PACE through a channel")
struct PACEThroughChannelTests {
    private static let provider = throughChannelProvider

    @Test("runs PACE with the old keys and switches to the new ones")
    func runsPACEWithTheOldKeysAndSwitchesToTheNewOnes() async throws {
        let exchanges = Self.workedExampleExchanges()
        let card = ScriptedSecureMessagingCard(
            exchanges.map { .protected(command: $0.command, response: $0.response) }
                + [
                    .raw(
                        command: WorkedExample.smMseSetDstProtected,
                        response: WorkedExample.smMseSetDstResponseProtected
                    )
                ]
        )
        let outer = try Self.outerChannel(card)
        var generator = Self.workedExampleKeys()
        let result = try await Self.terminal().establish(
            through: outer,
            cardAccess: CardAccess(encoded: WorkedExample.efCardAccess),
            parameters: Self.parameters(),
            password: Self.pin(),
            using: &generator
        )
        let outerIsOpen = outer.isOpen

        #expect(!outerIsOpen)

        switch consume result {
        case .failed(let failure):
            Issue.record("PACE failed: \(failure)")
        case .established(let channel, let established):
            #expect(established.certificationAuthorityReferences == [Array("DECVCAAT00001".utf8)])
            #expect(await card.ssc == UInt64(2 * exchanges.count))
            // Section 4.1, the first command after PACE: the new keys with SSC 1, sent as they are.
            #expect(
                try await channel.transceive(CommandAPDU(encoded: WorkedExample.smMseSetDst))
                    == .response(ResponseAPDU(data: [], statusWord: .noError))
            )
        }

        #expect(await card.isExhausted)
    }

    @Test("keeps the old channel when the card refuses")
    func keepsTheOldChannelWhenTheCardRefuses() async throws {
        // TR-03110 Part 2, section 3.2.2: if the second run fails, Secure Messaging goes on with the old keys.
        let exchanges = Self.workedExampleExchanges()
        let card = ScriptedSecureMessagingCard(
            exchanges.dropLast().map { .protected(command: $0.command, response: $0.response) }
                + [
                    .protected(command: exchanges[exchanges.count - 1].command, response: hex("63 C2")),
                    .protected(command: WorkedExample.smMseSetDst, response: hex("90 00"))
                ]
        )
        let outer = try Self.outerChannel(card)

        #expect(
            try await Self.failure(through: outer)
                == .authenticationFailed(step: .mutualAuthentication, remainingTries: 2)
        )

        let outerIsOpen = outer.isOpen

        #expect(outerIsOpen)
        #expect(
            try await outer.transceive(CommandAPDU(encoded: WorkedExample.smMseSetDst))
                == .response(ResponseAPDU(data: [], statusWord: .noError))
        )
        #expect(await card.isExhausted)
    }

    @Test("goes on after the suspended warning of MSE:Set AT")
    func goesOnAfterTheSuspendedWarning() async throws {
        // TR-03110 Part 3, B.14.1: X of 63 CX is the number of tries left. Part 2, section 2.2.3: it stays 1 until the
        // suspended password has been entered correctly, so a card whose PIN the first run has temporarily resumed
        // (section 2.4.1) still answers MSE:Set AT with 63 C1.
        let exchanges = Self.workedExampleExchanges()
        let card = ScriptedSecureMessagingCard(
            [.protected(command: exchanges[0].command, response: hex("63 C1"))]
                + exchanges.dropFirst().map { .protected(command: $0.command, response: $0.response) }
        )
        let outer = try Self.outerChannel(card)

        #expect(try await Self.failure(through: outer) == nil)

        let outerIsOpen = outer.isOpen

        #expect(!outerIsOpen)
        #expect(await card.isExhausted)
    }

    @Test("reports a password the card has not resumed")
    func reportsAPasswordTheCardHasNotResumed() async throws {
        // TR-03110 Part 3, B.14.2: a card that has not resumed the password refuses General Authenticate with 69 85.
        let exchanges = Self.workedExampleExchanges()
        let card = ScriptedSecureMessagingCard([
            .protected(command: exchanges[0].command, response: hex("63 C1")),
            .protected(command: exchanges[1].command, response: hex("69 85"))
        ])
        let outer = try Self.outerChannel(card)

        #expect(
            try await Self.failure(through: outer) == .passwordNotUsable(step: .encryptedNonce, state: .suspended)
        )

        let outerIsOpen = outer.isOpen

        #expect(outerIsOpen)
        #expect(await card.isExhausted)
    }

    @Test(
        "stops at MSE:Set AT for a blocked or deactivated password",
        arguments: [
            // TR-03110 Part 3, B.14.1: a blocked or deactivated password ends the run through a channel as well.
            ("63 C0", PACEResult.PasswordState.blocked),
            ("62 83", .deactivated)
        ]
    )
    func stopsAtMSESetATForABlockedOrDeactivatedPassword(
        statusWord: String,
        state: PACEResult.PasswordState
    ) async throws {
        let card = ScriptedSecureMessagingCard([
            .protected(command: Self.workedExampleExchanges()[0].command, response: hex(statusWord))
        ])
        let outer = try Self.outerChannel(card)

        #expect(
            try await Self.failure(through: outer) == .passwordNotUsable(step: .setAuthenticationTemplate, state: state)
        )

        let outerIsOpen = outer.isOpen

        #expect(outerIsOpen)
        #expect(await card.isExhausted)
    }

    @Test("protects the longest MSE:Set AT in short length")
    func protectsTheLongestMSESetATInShortLength() async throws {
        // TR-03110 Part 3, B.12.2: MSE:Set AT stays short. A 221-byte CHAT is the longest that PACEParameters accepts;
        // protected, the data field has 254 bytes.
        let chat = hex("7F 4C 81 D9 04 81 D6") + [UInt8](repeating: 0, count: 214)
        let plainData = Array(WorkedExample.mseSetAt[5..<20]) + hex("84 01 0D") + chat
        let card = ScriptedSecureMessagingCard([
            .protected(command: hex("00 22 C1 A4") + [UInt8(plainData.count)] + plainData, response: hex("6A 80"))
        ])
        let outer = try Self.outerChannel(card)
        let result = try await Self.terminal().establish(
            through: outer,
            cardAccess: CardAccess(encoded: WorkedExample.efCardAccess),
            parameters: PACEParameters(protocol: .ecdhGMAES128, domainParameterID: 13, chat: chat),
            password: Self.pin()
        )

        #expect(chat.count == 221)
        #expect(
            Self.failure(of: result) == .cardError(step: .setAuthenticationTemplate, statusWord: StatusWord(0x6A80))
        )
        // Header, Lc, 254 data bytes, Le.
        #expect(await card.commands.map(\.count) == [4 + 1 + 254 + 1])

        let outerIsOpen = outer.isOpen

        #expect(outerIsOpen)
    }

    @Test("protects the longest MSE:Set AT with certificate extensions in short length")
    func protectsTheLongestMSESetATWithCertificateExtensions() async throws {
        // TR-03110 Part 3, B.12.2: MSE:Set AT stays short. With the Worked Example CHAT, 200 bytes of certificate
        // extensions are the most that PACEParameters accepts; protected, the data field has 254 bytes.
        let extensions = CertificateExtensionsMother.ofSize(200)
        let plainData = Array(WorkedExample.mseSetAt[5..<20]) + hex("84 01 0D") + WorkedExample.paceChat + extensions
        let card = ScriptedSecureMessagingCard([
            .protected(command: hex("00 22 C1 A4") + [UInt8(plainData.count)] + plainData, response: hex("6A 80"))
        ])
        let outer = try Self.outerChannel(card)
        let result = try await Self.terminal().establish(
            through: outer,
            cardAccess: CardAccess(encoded: WorkedExample.efCardAccess),
            parameters: PACEParameters(
                protocol: .ecdhGMAES128,
                domainParameterID: 13,
                chat: WorkedExample.paceChat,
                certificateExtensions: extensions
            ),
            password: Self.pin()
        )

        #expect(plainData.count == 239)
        #expect(
            Self.failure(of: result) == .cardError(step: .setAuthenticationTemplate, statusWord: StatusWord(0x6A80))
        )
        // Header, Lc, 254 data bytes, Le.
        #expect(await card.commands.map(\.count) == [4 + 1 + 254 + 1])

        let outerIsOpen = outer.isOpen

        #expect(outerIsOpen)
    }

    @Test("closes the old channel when a response fails Secure Messaging")
    func closesTheOldChannelWhenAResponseFailsSecureMessaging() async throws {
        // TR-03110 Part 3, F.6: a card that has aborted Secure Messaging answers without it, here 69 88.
        let card = ScriptedSecureMessagingCard([.plainAfterReceiving(hex("69 88"))])
        let outer = try Self.outerChannel(card)

        #expect(try await Self.failure(through: outer) == .secureMessagingFailed(step: .setAuthenticationTemplate))

        let outerIsOpen = outer.isOpen

        #expect(!outerIsOpen)
    }

    @Test("closes the old channel when the transport fails")
    func closesTheOldChannelWhenTheTransportFails() async throws {
        let card = ScriptedSecureMessagingCard([.fail])
        let outer = try Self.outerChannel(card)

        await #expect(throws: LostConnection()) {
            try await Self.failure(through: outer)
        }

        let outerIsOpen = outer.isOpen

        #expect(!outerIsOpen)
    }

    @Test("refuses a channel that has closed, before anything is sent")
    func refusesAChannelThatHasClosed() async throws {
        let card = ScriptedSecureMessagingCard([.plainAfterReceiving(hex("69 87"))])
        let outer = try Self.outerChannel(card)

        #expect(try await outer.transceive(CommandAPDU(encoded: WorkedExample.smMseSetDst)) == .failed)

        await #expect(throws: SecureMessagingChannel.ClosedError()) {
            try await Self.failure(through: outer)
        }
        #expect(await card.commands.count == 1)
    }

    @Test("refuses a channel that is waiting for the card, before anything is sent")
    func refusesABusyChannel() async throws {
        let transport = GatedTransport(response: hex("69 88"))
        let holder = try ChannelHolder(channel: Self.outerChannel(transport))

        async let first = holder.transceive(CommandAPDU(encoded: WorkedExample.smMseSetDst))

        await transport.waitUntilCalled()

        await #expect(throws: SecureMessagingChannel.BusyError()) {
            try await holder.establish(
                terminal: Self.terminal(),
                cardAccess: CardAccess(encoded: WorkedExample.efCardAccess),
                parameters: Self.parameters(),
                password: Self.pin()
            )
        }

        await transport.release()

        #expect(try await first == .failed)
        #expect(await transport.commands.count == 1)
    }

    @Test("sends nothing for a cancelled task and keeps the old channel")
    func sendsNothingForACancelledTask() async throws {
        let card = ScriptedSecureMessagingCard([])
        let outer = try Self.outerChannel(card)

        unsafe withUnsafeCurrentTask { unsafe $0?.cancel() }

        await #expect(throws: CancellationError.self) {
            try await Self.failure(through: outer)
        }

        let outerIsOpen = outer.isOpen

        #expect(outerIsOpen)
        #expect(await card.commands.isEmpty)
    }

    @Test("can be called by an actor on the channel it keeps")
    func canBeCalledByAnActor() async throws {
        // Compiles only if PACE through the channel runs on the caller's actor.
        let card = ScriptedSecureMessagingCard([
            .protected(command: Self.workedExampleExchanges()[0].command, response: hex("6A 80"))
        ])
        let holder = try ChannelHolder(channel: Self.outerChannel(card))

        #expect(
            try await holder.establish(
                terminal: Self.terminal(),
                cardAccess: CardAccess(encoded: WorkedExample.efCardAccess),
                parameters: Self.parameters(),
                password: Self.pin()
            ) == .cardError(step: .setAuthenticationTemplate, statusWord: StatusWord(0x6A80))
        )
    }

    /// The first run's channel: the session keys of ICAO 9303-11, Appendix G.1, at SSC 0.
    private static func outerChannel(_ transport: any CardTransport) throws -> SecureMessagingChannel {
        SecureMessagingChannel(
            transport: transport,
            secureMessaging: SecureMessaging(
                keys: PACESessionKeys(
                    encryption: try provider.aesKey(SecretBytes(copying: IcaoPaceExample.encryptionKey)),
                    mac: try provider.aesKey(SecretBytes(copying: IcaoPaceExample.macKey))
                ),
                provider: provider
            )
        )
    }

    /// The failure of PACE with the Worked Example through `channel`, or `nil` if PACE succeeded.
    private static func failure(through channel: borrowing SecureMessagingChannel) async throws -> PACEResult.Failure? {
        var generator = workedExampleKeys()
        let result = try await terminal().establish(
            through: channel,
            cardAccess: CardAccess(encoded: WorkedExample.efCardAccess),
            parameters: parameters(),
            password: pin(),
            using: &generator
        )

        return failure(of: result)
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

    /// A terminal with the cryptographic library's random keys.
    private static func terminal() throws -> PACETerminal {
        try PACETerminal(provider: makeTestCryptoProvider())
    }

    /// A generator with the ephemeral private keys of the Worked Example, section 3: the mapping key, then the key of
    /// the key agreement.
    private static func workedExampleKeys() -> FixedRandomNumberGenerator {
        FixedRandomNumberGenerator(WorkedExample.paceMappingPrivateKey + WorkedExample.paceAgreementPrivateKey)
    }

    /// The parameters of the Worked Example, section 3: ID 13 and its CHAT.
    private static func parameters() throws -> PACEParameters {
        try PACEParameters(protocol: .ecdhGMAES128, domainParameterID: 13, chat: WorkedExample.paceChat)
    }

    /// The PIN of the Worked Example, section 3.
    private static func pin() throws -> sending PACEPassword {
        var digits = ascii("123456")

        return .pin(try PIN(takingOver: &digits))
    }

    /// The PACE exchanges of the Worked Example, section 3, with `84` where the library sends it (see
    /// ``PACETerminalTests``).
    private static func workedExampleExchanges() -> [(command: [UInt8], response: [UInt8])] {
        [
            (Array(WorkedExample.mseSetAt.prefix(20)) + hex("84 01 0D") + WorkedExample.paceChat, hex("90 00")),
            (WorkedExample.generalAuthenticateGetNonce, WorkedExample.generalAuthenticateGetNonceResponse),
            (WorkedExample.paceMapNonce, WorkedExample.paceMapNonceResponse),
            (WorkedExample.paceKeyAgreement, WorkedExample.paceKeyAgreementResponse),
            (WorkedExample.paceMutualAuthentication, WorkedExample.paceMutualAuthenticationResponse)
        ]
    }
}

/// The cryptographic primitives of these tests.
private let throughChannelProvider: any CryptoProvider = {
    do {
        return try makeTestCryptoProvider()
    } catch {
        preconditionFailure("The crypto library could not be loaded.")
    }
}()

/// A card that protects its side of a scripted exchange with the session keys of ICAO 9303-11, Appendix G.1.
private actor ScriptedSecureMessagingCard: CardTransport {
    /// One scripted command and the card's reaction.
    enum Step: Sendable {
        /// Expects `command` protected and answers with `response`, data and status word, protected.
        case protected(command: [UInt8], response: [UInt8])

        /// Expects exactly `command` and answers with exactly `response`.
        case raw(command: [UInt8], response: [UInt8])

        /// Checks the protected command and answers with `response` without Secure Messaging.
        case plainAfterReceiving([UInt8])

        /// The connection fails.
        case fail
    }

    /// The Secure Messaging bits of the class byte (TR-03110 Part 3, F.3).
    private static let secureMessagingCLA: UInt8 = 0x0C

    /// The card's side of Secure Messaging.
    private var card: SimulatedSecureMessagingCard

    /// The steps still to come.
    private var steps: [Step]

    /// The commands received, in order.
    private(set) var commands: [[UInt8]] = []

    /// The card's send sequence counter.
    var ssc: UInt64 {
        card.ssc
    }

    /// Whether every step has taken place.
    var isExhausted: Bool {
        steps.isEmpty
    }

    /// Scripts the card.
    init(_ steps: [Step]) {
        self.steps = steps
        card = SimulatedSecureMessagingCard(
            provider: throughChannelProvider,
            encryptionKey: IcaoPaceExample.encryptionKey,
            macKey: IcaoPaceExample.macKey,
            ssc: 0
        )
    }

    func transceive(_ command: [UInt8]) async throws -> [UInt8] {
        commands.append(command)

        guard !steps.isEmpty else {
            Issue.record("Unexpected command \(commands.count).")
            throw LostConnection()
        }

        switch steps.removeFirst() {
        case .protected(let plainCommand, let plainResponse):
            let expected = try CommandAPDU(encoded: plainCommand)
            let received = try card.receive(command)

            #expect(
                received.header == [expected.cla | Self.secureMessagingCLA, expected.ins, expected.p1, expected.p2]
            )
            #expect(received.data == expected.data)
            #expect(received.ne == expected.ne)

            let response = try ResponseAPDU(encoded: plainResponse)

            return try card.respond(data: response.data, statusWord: response.statusWord.value)
        case .raw(let expected, let response):
            #expect(command == expected)

            return response
        case .plainAfterReceiving(let response):
            _ = try card.receive(command)

            return response
        case .fail:
            throw LostConnection()
        }
    }
}
