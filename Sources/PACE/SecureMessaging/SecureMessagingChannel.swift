import PACECrypto

/// The PACE Secure Messaging channel to the card, from a successful
/// ``PACETerminal/establish(transport:cardAccess:parameters:password:)``: protects every command with the PACE session
/// keys and checks and unprotects every response (TR-03110 Part 3, F; ICAO 9303-11, section 9.8).
///
/// The rules are fixed: a response without Secure Messaging data objects is never passed on; the MAC is verified before
/// anything is decrypted, and the status word after the MAC must equal the protected one; the response data objects
/// must be exactly `[87] 99 8E` in DER; a command keeps its length form, with the new `Le` `00` or `00 00` and its own
/// `Le` in `97`. The send sequence counter starts at 0.
///
/// The channel ends with ``handOver()`` or ``close()``, which consume it, so that it cannot be used afterwards; nothing
/// is sent unprotected through it after PACE. It closes itself when a response fails Secure Messaging or the transport
/// throws; ``transceive(_:)`` then throws ``ClosedError``. The keys are overwritten when the channel closes or is
/// released, whichever comes first.
///
/// Noncopyable and not `Sendable`. ``transceive(_:)`` does not mutate the value and runs on the caller's actor, so an
/// actor can keep the channel in a stored property and use it there. One command at a time: a call while another is
/// waiting for the card throws ``BusyError``.
public struct SecureMessagingChannel: ~Copyable {
    /// The transport and the state that changes with every command; only this channel refers to it.
    let core: Core

    /// Starts Secure Messaging on `transport`.
    init(transport: any CardTransport, secureMessaging: consuming SecureMessaging) {
        core = Core(transport: transport, secureMessaging: secureMessaging)
    }

    /// Whether commands can still be sent: no response has failed Secure Messaging and the transport has not thrown.
    public var isOpen: Bool {
        core.isOpen
    }

    /// Protects `command`, sends it and returns the card's checked and unprotected response.
    ///
    /// A command that cannot be protected is ``SecureMessagingResult/refused(_:)``: nothing is sent and the channel
    /// stays open. A response that does not pass Secure Messaging is ``SecureMessagingResult/failed``: the channel
    /// closes and the keys are overwritten. The task is checked for cancellation before the command is sent; a
    /// cancelled task sends nothing and leaves the channel open.
    ///
    /// - Parameter command: The unprotected command.
    /// - Returns: The outcome of the command.
    /// - Throws: ``ClosedError`` if the channel has closed itself before; ``BusyError`` if another command is waiting
    ///   for the card; the error of the transport unchanged, after closing the channel, because the card and the
    ///   library no longer agree on the send sequence counter; `CancellationError` if the task has been cancelled; a
    ///   ``CryptoError`` if the cryptographic library failed, after closing the channel.
    public nonisolated(nonsending) func transceive(_ command: CommandAPDU) async throws -> SecureMessagingResult {
        try await core.transceive(command)
    }

    /// Ends Secure Messaging without sending anything: overwrites the keys and returns the transport PACE ran on, for
    /// example for commands that another protocol protects end to end.
    ///
    /// The card keeps its Secure Messaging session until it receives a command without Secure Messaging (TR-03110
    /// Part 3, F.1 and F.6). Also possible after the channel has closed itself.
    ///
    /// - Returns: The transport.
    public consuming func handOver() -> any CardTransport {
        core.close()

        return core.transport
    }

    /// Overwrites the keys and ends the channel without sending anything.
    public consuming func close() {
        core.close()
    }

    /// The error of ``SecureMessagingChannel/transceive(_:)`` on a channel that has closed itself.
    public struct ClosedError: Error, Hashable, CustomStringConvertible {
        /// The rule, in English.
        public var description: String {
            "The Secure Messaging channel has closed after a failed response or a transport error."
        }
    }

    /// The error of ``SecureMessagingChannel/transceive(_:)`` while another command is waiting for the card; nothing
    /// was sent, and the channel is unchanged.
    public struct BusyError: Error, Hashable, CustomStringConvertible {
        /// The rule, in English.
        public var description: String {
            "The Secure Messaging channel sends one command at a time."
        }
    }

    /// The transport and the Secure Messaging state of one channel.
    ///
    /// A reference, so that ``transceive(_:)`` need not mutate the channel and an actor can call it on a stored
    /// channel; PACE through the channel uses it as well.
    final class Core {
        /// The card.
        let transport: any CardTransport

        /// Secure Messaging with the session keys; `nil` once the channel has closed, and while a command is waiting
        /// for the card.
        private var secureMessaging: SecureMessaging?

        /// Whether a command is waiting for the card.
        private var isBusy = false

        /// Holds `transport` and `secureMessaging`.
        init(transport: any CardTransport, secureMessaging: consuming SecureMessaging) {
            self.transport = transport
            self.secureMessaging = .some(secureMessaging)
        }

        /// Whether commands can still be sent.
        var isOpen: Bool {
            isBusy || secureMessaging != nil
        }

        /// Throws ``BusyError`` while a command is waiting for the card and ``ClosedError`` once the channel has
        /// closed.
        func checkUsable() throws {
            guard !isBusy else {
                throw BusyError()
            }

            guard isOpen else {
                throw ClosedError()
            }
        }

        /// See ``SecureMessagingChannel/transceive(_:)``.
        nonisolated(nonsending) func transceive(_ command: CommandAPDU) async throws -> SecureMessagingResult {
            try checkUsable()

            if let refusal = SecureMessaging.refusal(of: command) {
                return .refused(refusal)
            }

            try Task.checkCancellation()

            // Taken out: if anything below throws or fails, the keys are released and the channel is closed.
            guard var secureMessaging = secureMessaging.take() else {
                throw ClosedError()
            }

            isBusy = true

            defer {
                isBusy = false
            }

            let protected = try secureMessaging.protect(command)
            let response = try await transport.transceive(protected)

            guard let unprotected = try secureMessaging.unprotect(response) else {
                return .failed
            }

            self.secureMessaging = .some(secureMessaging)

            return .response(unprotected)
        }

        /// Overwrites the keys; the channel is closed from then on.
        func close() {
            secureMessaging = nil
        }
    }
}
