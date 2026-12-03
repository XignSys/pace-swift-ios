@testable import PACE

/// An actor that keeps a channel, as a caller would.
actor ChannelHolder {
    /// The channel.
    private let channel: SecureMessagingChannel

    /// Keeps `channel`.
    init(channel: consuming sending SecureMessagingChannel) {
        self.channel = channel
    }

    /// Sends `command` through the channel.
    func transceive(_ command: CommandAPDU) async throws -> SecureMessagingResult {
        try await channel.transceive(command)
    }

    /// Runs PACE through the channel and returns the failure, or `nil` if PACE succeeded; the new channel is closed.
    func establish(
        terminal: PACETerminal,
        cardAccess: CardAccess,
        parameters: PACEParameters,
        password: consuming sending PACEPassword
    ) async throws -> PACEResult.Failure? {
        let result = try await terminal.establish(
            through: channel,
            cardAccess: cardAccess,
            parameters: parameters,
            password: password
        )

        switch consume result {
        case .established(let established, _):
            established.close()

            return nil
        case .failed(let failure):
            return failure
        }
    }
}

/// A card that holds its answer to the first command until the test releases it.
actor GatedTransport: CardTransport {
    /// The answer.
    private let response: [UInt8]

    /// The command waiting for its answer.
    private var waiting: CheckedContinuation<[UInt8], Never>?

    /// The callers of ``waitUntilCalled()``.
    private var callWaiters: [CheckedContinuation<Void, Never>] = []

    /// The commands received, in order.
    private(set) var commands: [[UInt8]] = []

    /// A card that answers with `response`.
    init(response: [UInt8]) {
        self.response = response
    }

    func transceive(_ command: [UInt8]) async throws -> [UInt8] {
        commands.append(command)

        for waiter in callWaiters {
            waiter.resume()
        }

        callWaiters = []

        return await withCheckedContinuation { continuation in
            waiting = continuation
        }
    }

    /// Returns once a command has been received.
    func waitUntilCalled() async {
        guard commands.isEmpty else {
            return
        }

        await withCheckedContinuation { continuation in
            callWaiters.append(continuation)
        }
    }

    /// Answers the waiting command.
    func release() {
        waiting?.resume(returning: response)
        waiting = nil
    }
}
