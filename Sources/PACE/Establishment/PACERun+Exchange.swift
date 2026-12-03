import PACECrypto

/// The exchanges with the card.
extension PACERun {
    /// Sends one chained General Authenticate and returns the value of the single data object `expectedTag` of the
    /// response.
    nonisolated(nonsending) func chainedStep(
        _ step: PACEStep,
        expecting expectedTag: UInt,
        sending object: DynamicAuthenticationData.DataObject? = nil
    ) async throws -> [UInt8] {
        let response = try await generalAuthenticate(step, isLast: false, sending: object.map { [$0] } ?? [])

        guard response.count == 1, response[0].tag == expectedTag else {
            throw Abort(failure: .malformedResponse(step: step))
        }

        return response[0].value
    }

    /// Sends one General Authenticate with `objects` and returns the data objects of the response.
    nonisolated(nonsending) func generalAuthenticate(
        _ step: PACEStep,
        isLast: Bool,
        sending objects: [DynamicAuthenticationData.DataObject]
    ) async throws -> [DynamicAuthenticationData.DataObject] {
        let command = try PACECommands.generalAuthenticate(
            data: DynamicAuthenticationData.encode(objects),
            isLast: isLast
        )

        guard let response = DynamicAuthenticationData.decode(try await exchange(step, command).data) else {
            throw Abort(failure: .malformedResponse(step: step))
        }

        return response
    }

    /// Sends `command` unless the task has been cancelled, through the channel if there is one, and ends the run if the
    /// status word says so.
    nonisolated(nonsending) func exchange(_ step: PACEStep, _ command: CommandAPDU) async throws -> ResponseAPDU {
        try Task.checkCancellation()

        let response: ResponseAPDU

        if let channel {
            response = try await protectedExchange(step, command, through: channel)
        } else {
            let encoded = try await transport.transceive(command.encode())

            guard let plain = try? ResponseAPDU(encoded: encoded) else {
                throw Abort(failure: .malformedResponse(step: step))
            }

            response = plain
        }

        if let failure = PACEStatusWords.failure(
            step: step,
            statusWord: response.statusWord,
            throughChannel: channel != nil
        ) {
            throw Abort(failure: failure)
        }

        return response
    }

    /// Sends `command` through `channel` (TR-03110 Part 3, F.5: the commands of the key agreement are protected with
    /// the old keys and the old send sequence counter).
    ///
    /// A refusal cannot happen: PACE commands have an even INS, the first interindustry class, and an MSE:Set AT that
    /// the parameters checked against the protected short length.
    nonisolated(nonsending) func protectedExchange(
        _ step: PACEStep,
        _ command: CommandAPDU,
        through channel: SecureMessagingChannel.Core
    ) async throws -> ResponseAPDU {
        switch try await channel.transceive(command) {
        case .response(let response):
            return response
        case .failed:
            throw Abort(failure: .secureMessagingFailed(step: step))
        case .refused:
            preconditionFailure("A PACE command cannot be refused by Secure Messaging.")
        }
    }

    /// The result of `operation`; a refusal caused by what the card sent ends the run with `failure`.
    func checked<Value: ~Copyable>(
        _ failure: PACEResult.Failure,
        _ operation: () throws(CryptoError) -> Value
    ) throws -> Value {
        do {
            return try operation()
        } catch .invalidPoint, .pointAtInfinity, .scalarTooLong, .invalidLength {
            throw Abort(failure: failure)
        }
    }
}
