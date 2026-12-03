import Testing

@testable import PACE

/// The error a scripted connection fails with.
struct LostConnection: Error, Equatable {}

/// One scripted command and the card's reaction.
enum Exchange: Sendable {
    /// The card answers `command` with `response`.
    case respond(command: [UInt8], response: [UInt8])

    /// The connection fails when `command` is sent.
    case fail(command: [UInt8])

    /// The expected command.
    var command: [UInt8] {
        switch self {
        case .respond(let command, _), .fail(let command):
            command
        }
    }
}

/// A card that expects exactly the given exchanges in order.
///
/// Each command must equal the expected one byte for byte, and the card then answers or fails as scripted. After the
/// script, a simulated Secure Messaging card, if given, checks every command and answers with its plain data and
/// `90 00`.
actor FakeCardTransport: CardTransport {
    /// The exchanges still to come.
    private var remaining: [Exchange]

    /// The card that answers the commands after the script.
    private var secureMessagingCard: SimulatedSecureMessagingCard?

    /// The commands the simulated card received, decrypted.
    private(set) var plainCommands: [SimulatedSecureMessagingCard.PlainCommand] = []

    /// The commands received, in order.
    private(set) var commands: [[UInt8]] = []

    /// Whether every scripted exchange has taken place.
    var isExhausted: Bool {
        remaining.isEmpty
    }

    /// Scripts the card, followed by `secureMessagingCard`.
    init(_ exchanges: [Exchange], then secureMessagingCard: SimulatedSecureMessagingCard? = nil) {
        remaining = exchanges
        self.secureMessagingCard = secureMessagingCard
    }

    func transceive(_ command: [UInt8]) async throws -> [UInt8] {
        commands.append(command)

        if remaining.isEmpty, var card = secureMessagingCard {
            let plain = try card.receive(command)
            let response = try card.respond(data: plain.data, statusWord: StatusWord.noError.value)

            secureMessagingCard = card
            plainCommands.append(plain)

            return response
        }

        guard !remaining.isEmpty else {
            Issue.record("Unexpected command \(commands.count).")
            throw LostConnection()
        }

        let next = remaining.removeFirst()

        #expect(next.command == command, "Command \(commands.count) differs from the expected one.")

        switch next {
        case .respond(_, let response):
            return response
        case .fail:
            throw LostConnection()
        }
    }
}
