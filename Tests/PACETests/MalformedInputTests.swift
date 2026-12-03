import PACECrypto
import Testing

@testable import PACE

/// Every parser answers malformed input with its documented result.
///
/// Bytes that come from the card or the caller may be anything, and a parser must not stop the program on them, for
/// example with an index out of range. Each test feeds one
/// parser valid inputs changed at random (bytes replaced, removed, inserted, the input cut off, lengths changed) and
/// random bytes, from a fixed seed, so that a failure can be repeated. EF.CardAccess is not protected (TR-03110 Part 3,
/// A.2.1.3), so anyone between the terminal and the card can send such bytes.
///
/// Serialized, so that the suite takes one core at a time.
@Suite("Malformed input", .serialized)
struct MalformedInputTests {
    /// A fixed seed, so that every run tries the same inputs.
    private static let seed: UInt64 = 20_261_118

    /// Changed inputs per parser.
    private static let mutations = 20_000

    /// PACE runs with a changed answer of the card.
    private static let paceRuns = 300

    /// At most this many changes per input.
    private static let maximumChanges = 3

    /// The kinds of change: replace, remove, insert, cut off, random bytes.
    private static let changes = 5

    /// The longest input of random bytes.
    private static let maximumRandomLength = 64

    /// Bytes that change the structure of a data object more often than a random byte does: lengths of zero and of
    /// the long forms, the tags of SEQUENCE, SET, INTEGER and OBJECT IDENTIFIER and constructed context-specific and
    /// application tags; `nil` stands for a random byte.
    private static let interestingBytes: [UInt8?] =
        [0x00, 0x80, 0x81, 0x82, 0x84, 0xFF, 0x30, 0x31, 0x02, 0x06, 0xA0, 0xA7, 0x7C, 0x7F] + [nil, nil, nil, nil]

    private static let provider: any CryptoProvider = {
        do {
            return try makeTestCryptoProvider()
        } catch {
            preconditionFailure("The crypto library could not be loaded.")
        }
    }()

    @Test("parses EF.CardAccess or refuses it as malformed")
    func parsesCardAccessOrRefusesIt() {
        let valid = [
            WorkedExample.efCardAccess,
            CardAccessMother.cardAccess(
                CardAccessMother.paceInfo(parameterID: 32),
                CardAccessMother.paceDomainParameterInfo(),
                CardAccessMother.terminalAuthenticationInfo()
            )
        ]

        Self.forEachMutation(of: valid) { input in
            // Explicit domain parameters are read when PACE runs, so they are read here as well.
            guard let cardAccess = try? CardAccess(encoded: input) else {
                return
            }

            for info in cardAccess.paceDomainParameterInfos {
                _ = ImplementedPACE.variant(of: .ecdhGMAES128, explicit: info, provider: Self.provider)
            }
        }
    }

    @Test("decodes the dynamic authentication data or refuses it")
    func decodesTheDynamicAuthenticationDataOrRefusesIt() {
        let valid = [
            WorkedExample.generalAuthenticateGetNonceResponse,
            WorkedExample.paceMapNonceResponse,
            WorkedExample.paceMutualAuthenticationResponse
        ].map { Array($0.dropLast(2)) }

        Self.forEachMutation(of: valid) { input in
            _ = DynamicAuthenticationData.decode(input)
        }
    }

    @Test("unprotects a protected response or refuses it")
    func unprotectsAProtectedResponseOrRefusesIt() throws {
        let keys = try SecureMessagingTests.sessionKeys()
        var secureMessaging = SecureMessaging(keys: keys, provider: Self.provider)
        let valid = [
            WorkedExample.smMseSetDstResponseProtected,
            WorkedExample.smGetChallengeResponseProtected,
            // Constructed data objects, whose content a parser may read late.
            hex("A7 06 30 04 02 02 00 01 99 02 90 00 8E 08 01 02 03 04 05 06 07 08 90 00"),
            hex("B9 04 30 02 05 00 AE 0A 30 08 01 02 03 04 05 06 07 08 90 00")
        ]

        Self.forEachMutation(of: valid) { input in
            _ = try? secureMessaging.unprotect(input)
        }
    }

    @Test("accepts or refuses the CHAT and the certificate extensions")
    func acceptsOrRefusesTheCHATAndTheCertificateExtensions() {
        let valid = [
            WorkedExample.paceChat,
            CertificateExtensionsMother.eIDAccess,
            CertificateExtensionsMother.eIDAccessAndSpecialFunctions
        ]

        Self.forEachMutation(of: valid) { input in
            _ = CertificateHolderAuthorizationTemplate.isOneDataObject(input)
            _ = CertificateExtensions.isValid(input)
            _ = try? PACEParameters(protocol: .ecdhGMAES128, domainParameterID: 13, chat: input)
            _ = try? PACEParameters(
                protocol: .ecdhGMAES128,
                domainParameterID: 13,
                chat: WorkedExample.paceChat,
                certificateExtensions: input
            )
        }
    }

    @Test("decodes a command or a response APDU or refuses it")
    func decodesAnAPDUOrRefusesIt() {
        let valid = [
            WorkedExample.smMseSetDstProtected,
            WorkedExample.smGetChallengeProtected,
            WorkedExample.smMseSetDstResponseProtected,
            WorkedExample.generalAuthenticateGetNonceResponse,
            hex("00 B0 81 00 00 01 00")
        ]

        Self.forEachMutation(of: valid) { input in
            _ = try? CommandAPDU(encoded: input)
            _ = try? ResponseAPDU(encoded: input)
        }
    }

    @Test("ends PACE with a failure whatever the card answers")
    func endsPACEWithAFailureWhateverTheCardAnswers() async throws {
        let cardAccess = try CardAccess(encoded: WorkedExample.efCardAccess)
        let parameters = try PACEParameters(protocol: .ecdhGMAES128, domainParameterID: 13)
        let answers = [
            hex("90 00"),
            WorkedExample.generalAuthenticateGetNonceResponse,
            WorkedExample.paceMapNonceResponse,
            WorkedExample.paceKeyAgreementResponse,
            WorkedExample.paceMutualAuthenticationResponse
        ]
        let terminal = try PACETerminal(provider: makeTestCryptoProvider())
        var generator = SeededRandomNumberGenerator(seed: Self.seed)

        for _ in 0..<Self.paceRuns {
            // The answers of a real run up to a random step, then a changed one, then anything.
            let intact = Int.random(in: 0..<answers.count, using: &generator)
            let transport = ChangingTransport(answers: answers, intact: intact, generator: generator)
            var digits = ascii("123456")
            let result = try await terminal.establish(
                transport: transport,
                cardAccess: cardAccess,
                parameters: parameters,
                password: .can(CAN(takingOver: &digits))
            )

            generator = await transport.generator

            switch consume result {
            case .established(let channel, _):
                channel.close()
                Issue.record("PACE succeeded with changed answers of the card.")
            case .failed:
                break
            }
        }
    }

    /// Calls `parse` with every input of `valid`, then with inputs of `valid` changed at random, many times, and with
    /// random bytes.
    private static func forEachMutation(of valid: [[UInt8]], _ parse: ([UInt8]) -> Void) {
        var generator = SeededRandomNumberGenerator(seed: seed)

        for input in valid {
            parse(input)
        }

        for _ in 0..<mutations {
            parse(mutate(valid[Int.random(in: 0..<valid.count, using: &generator)], using: &generator))
        }
    }

    /// `input` with one to three random changes: a byte replaced, removed or inserted, the input cut off or replaced.
    static func mutate(_ input: [UInt8], using generator: inout SeededRandomNumberGenerator) -> [UInt8] {
        var bytes = input

        for _ in 0...Int.random(in: 0..<maximumChanges, using: &generator) {
            let at = bytes.isEmpty ? 0 : Int.random(in: 0..<bytes.count, using: &generator)
            let byte =
                interestingBytes[Int.random(in: 0..<interestingBytes.count, using: &generator)]
                ?? UInt8.random(in: 0...UInt8.max, using: &generator)

            switch Int.random(in: 0..<changes, using: &generator) {
            case 0:
                bytes = Array(bytes.prefix(at)) + [byte] + Array(bytes.dropFirst(at + 1))
            case 1:
                bytes = Array(bytes.prefix(at)) + Array(bytes.dropFirst(at + 1))
            case 2:
                bytes = Array(bytes.prefix(at)) + [byte] + Array(bytes.dropFirst(at))
            case 3:
                bytes = Array(bytes.prefix(at))
            default:
                bytes = (0..<Int.random(in: 0..<maximumRandomLength, using: &generator)).map { _ in
                    UInt8.random(in: 0...UInt8.max, using: &generator)
                }
            }
        }

        return bytes
    }
}

/// A card that gives the answers of a real run up to `intact`, then a changed one, then changed ones or nothing.
private actor ChangingTransport: CardTransport {
    /// The answers of a real run, in order.
    private let answers: [[UInt8]]

    /// The number of answers given unchanged.
    private let intact: Int

    /// The number of the next answer.
    private var step = 0

    /// Where the changes come from; read back after the run, so that the next run goes on from it.
    private(set) var generator: SeededRandomNumberGenerator

    init(answers: [[UInt8]], intact: Int, generator: SeededRandomNumberGenerator) {
        self.answers = answers
        self.intact = intact
        self.generator = generator
    }

    func transceive(_ command: [UInt8]) async throws -> [UInt8] {
        let answer = step < answers.count ? answers[step] : []

        defer {
            step += 1
        }

        return step < intact ? answer : MalformedInputTests.mutate(answer, using: &generator)
    }
}
