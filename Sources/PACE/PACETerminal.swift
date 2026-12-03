import PACECrypto

/// Password Authenticated Connection Establishment (PACE) as the terminal (TR-03110 Part 2, section 3.2, and Part 3,
/// A.3 and B.1; ICAO 9303-11, section 4.4).
///
/// The cryptographic primitives come from the implementation of the PACE crypto interface that the caller passes; the
/// library contains none and names no implementation. A value type, `Sendable`; keep and reuse it.
public struct PACETerminal: Sendable {
    /// Where an ephemeral private key comes from, for the step that needs it.
    typealias EphemeralScalar = @Sendable (PACEStep, Curve) throws(CryptoError) -> PrivateScalar

    /// The cryptographic primitives.
    private let provider: any CryptoProvider

    /// Where the ephemeral private keys come from.
    private let ephemeralScalar: EphemeralScalar

    /// Creates a terminal that computes with `provider`.
    ///
    /// The ephemeral private keys are drawn by `provider` as well, unless a form of `establish` with a random number
    /// generator is called.
    ///
    /// - Parameter provider: An implementation of the PACE crypto interface that passes the interface's conformance
    ///   checks. Creating one may be costly; create it once and pass the same one to every terminal.
    public init(provider: any CryptoProvider) {
        self.init(provider: provider) { (_, curve) throws(CryptoError) in
            try provider.randomScalar(on: curve)
        }
    }

    /// Creates a terminal with fixed primitives, for the published test vectors.
    init(provider: any CryptoProvider, ephemeralScalar: @escaping EphemeralScalar) {
        self.provider = provider
        self.ephemeralScalar = ephemeralScalar
    }

    /// Runs PACE with the card behind `transport`: MSE:Set AT, then the four General Authenticate steps.
    ///
    /// Before anything is sent, `parameters` are checked against what the library implements and against `cardAccess`:
    /// the result is ``PACEResult/Failure/parametersNotSupported`` if the library does not implement them or the card
    /// offers them only in a `PACEInfo` version other than 2, and ``PACEResult/Failure/parametersNotOffered`` if
    /// `cardAccess` has no `PACEInfo` with them. Today the library implements PACE with ECDH, Generic Mapping or Chip
    /// Authentication Mapping (ICAO 9303-11, section 4.4.3.3.3) and AES-128, AES-192 or AES-256 on the standardized
    /// domain parameters with the Brainpool curves of RFC 5639 and the NIST curves of RFC 5114: IDs 8 to 18 of TR-03110
    /// Part 3, Table 4. After Chip Authentication Mapping, ``PACEResult/Established/chipAuthentication`` holds the
    /// decrypted Chip Authentication Data to verify against the chip's static public key.
    ///
    /// A domain parameter ID of 32 or more names explicit domain parameters, a `PACEDomainParameterInfo` of
    /// `cardAccess` with that ID (TR-03110 Part 3, A.2.1). EF.CardAccess is not protected, and a terminal must not use
    /// explicit domain parameters it does not know to be secure (TR-03110 Part 3, A.2.1.3; ICAO 9303-11, section
    /// 9.2.2): they are used only if they are one of the curves above, given explicitly as `id-ecPublicKey` with
    /// `ECParameters` and the generator in the uncompressed encoding (ICAO 9303-11, sections 4.4.3.2 and 9.5.2;
    /// TR-03111, section 5.1.1), and PACE then runs on the library's copy of that curve. Other explicit parameters, and
    /// IDs above 255, which the one byte of data object `84` in MSE:Set AT cannot hold, are
    /// ``PACEResult/Failure/parametersNotSupported``; an ID without a `PACEDomainParameterInfo` is
    /// ``PACEResult/Failure/parametersNotOffered``. A `PACEInfo` without an ID cannot be chosen.
    ///
    /// The status words of TR-03110 Part 3, B.14.1 and B.14.2, are reported as follows: `63 CX` at MSE:Set AT with X of
    /// 2 or more is a warning, and PACE goes on; `63 C1`, `63 C0` and `62 83` at MSE:Set AT, and `69 85`, `69 83` and
    /// `69 84` at General Authenticate, are ``PACEResult/Failure/passwordNotUsable(step:state:)``; `63 00` and `63 CX`
    /// at General Authenticate are ``PACEResult/Failure/authenticationFailed(step:remainingTries:)``; any other is
    /// ``PACEResult/Failure/cardError(step:statusWord:)``. Through a channel, `63 C1` at MSE:Set AT is a warning as
    /// well (see ``establish(through:cardAccess:parameters:password:)``).
    ///
    /// The password is consumed, and every secret value is overwritten as soon as it is no longer needed and whatever
    /// the outcome; only the session keys remain, in the Secure Messaging channel of the result, which uses
    /// `transport` from then on. The task is checked for cancellation before each command.
    ///
    /// - Parameters:
    ///   - transport: The connection to the card.
    ///   - cardAccess: The card's EF.CardAccess.
    ///   - parameters: The protocol, the domain parameters and the CHAT.
    ///   - password: The password, which this call consumes.
    /// - Returns: The outcome of the run.
    /// - Throws: The error of `transport` unchanged, `CancellationError` if the task has been cancelled, or a
    ///   ``CryptoError`` if the cryptographic library itself failed. A failure the card caused is a result, not an
    ///   error.
    public func establish(
        transport: any CardTransport,
        cardAccess: CardAccess,
        parameters: PACEParameters,
        password: consuming sending PACEPassword
    ) async throws -> sending PACEResult {
        try await runPACE(
            transport: transport,
            cardAccess: cardAccess,
            parameters: parameters,
            password: password,
            ephemeralScalar: ephemeralScalar
        )
    }

    /// Runs PACE as ``establish(transport:cardAccess:parameters:password:)`` does, with the terminal's ephemeral
    /// private keys drawn from `generator` instead of the cryptographic library.
    ///
    /// The keys are drawn when the steps need them, the mapping key first, then the key of the key agreement, each with
    /// Algorithm 1 of BSI TR-03111, section 4.1.1: as many bytes as the order `n` of the domain parameters, one from
    /// each call of `next()` (its lowest eight bits) in big-endian order, the bits of the first byte above the bit
    /// length of `n` cleared, drawn again unless the value is between 1 and `n - 1`. A generator that returns the bytes
    /// of the private keys of a published example, such as ICAO 9303-11 Appendix G, therefore gives exactly those keys.
    /// The bytes pass through plain values before they reach a wipeable buffer.
    ///
    /// The security of the run rests on `generator`: whoever knows or can predict its output can compute the session
    /// keys from what is sent over the air. Pass `SystemRandomNumberGenerator`, which is cryptographically secure, or
    /// use the form without a generator; fixed output belongs in tests only.
    ///
    /// Runs on the caller's actor, so that the generator need not be `Sendable`.
    ///
    /// - Parameters:
    ///   - transport: The connection to the card.
    ///   - cardAccess: The card's EF.CardAccess.
    ///   - parameters: The protocol, the domain parameters and the CHAT.
    ///   - password: The password, which this call consumes.
    ///   - generator: Where the ephemeral private keys come from; advanced by every draw.
    /// - Returns: The outcome of the run.
    /// - Throws: As ``establish(transport:cardAccess:parameters:password:)``.
    public nonisolated(nonsending) func establish(
        transport: any CardTransport,
        cardAccess: CardAccess,
        parameters: PACEParameters,
        password: consuming PACEPassword,
        using generator: inout some RandomNumberGenerator
    ) async throws -> PACEResult {
        let scalars = RandomScalarGenerator(generator: generator, provider: provider)

        defer {
            generator = scalars.generator
        }

        return try await runPACE(
            transport: transport,
            cardAccess: cardAccess,
            parameters: parameters,
            password: password
        ) { (_, curve) throws(CryptoError) in
            try scalars.drawScalar(on: curve)
        }
    }

    /// Runs PACE with the card behind `transport`, with the ephemeral private keys from `ephemeralScalar`.
    private nonisolated(nonsending) func runPACE(
        transport: any CardTransport,
        cardAccess: CardAccess,
        parameters: PACEParameters,
        password: consuming PACEPassword,
        ephemeralScalar: @escaping PACERun.ScalarSource
    ) async throws -> PACEResult {
        let variant: ImplementedPACE.Variant

        switch checkedVariant(cardAccess: cardAccess, parameters: parameters) {
        case .success(let checked):
            variant = checked
        case .failure(let abort):
            return .failed(abort.failure)
        }

        let run = PACERun(transport: transport, channel: nil, provider: provider, ephemeralScalar: ephemeralScalar)

        do {
            let outcome = try await run.perform(parameters: parameters, password: password, variant: variant)
            let channel = SecureMessagingChannel(
                transport: transport,
                secureMessaging: SecureMessaging(keys: outcome.sessionKeys, provider: provider)
            )

            return .established(channel, outcome.established)
        } catch let abort as PACERun.Abort {
            return .failed(abort.failure)
        }
    }

    /// Runs PACE through `channel`, the open channel of an earlier run: every command of this run is protected with the
    /// keys of `channel`, the responses included (TR-03110 Part 3, F.5).
    ///
    /// TR-03110 Part 2, sections 2.4.1 and 3.2.2, uses such a second run to resume a suspended PIN or PUK
    /// (``PACEResult/PasswordState/suspended``): first PACE with the CAN, then PACE with the PIN or the PUK
    /// through the channel of the first run. The card decides whether it accepts the second run.
    ///
    /// The checks and results are those of ``establish(transport:cardAccess:parameters:password:)``, plus
    /// ``PACEResult/Failure/secureMessagingFailed(step:)``, with one difference: `63 C1` at MSE:Set AT is a warning,
    /// and PACE goes on. The retry counter stays 1 until the suspended password has been entered correctly (TR-03110
    /// Part 2, section 2.2.3), so the card still reports it after the first run has temporarily resumed the password
    /// (section 2.4.1). A card that has not resumed the password refuses General Authenticate, with `69 85` for
    /// ``PACEResult/Failure/passwordNotUsable(step:state:)``. On ``PACEResult/established(_:_:)``, `channel` closes and
    /// its keys are overwritten, and the new channel runs on the same transport with the new session keys and the send
    /// sequence counter 0 (F.5). On any other result `channel` stays open with its keys, as the card continues with
    /// them (Part 2, section 3.2.2), except after a response that failed Secure Messaging, which closes it.
    ///
    /// Runs on the caller's actor, so that an actor can pass the channel it keeps.
    ///
    /// - Parameters:
    ///   - channel: The open channel of the earlier run.
    ///   - cardAccess: The card's EF.CardAccess.
    ///   - parameters: The protocol, the domain parameters and the CHAT.
    ///   - password: The password, which this call consumes.
    /// - Returns: The outcome of the run.
    /// - Throws: ``SecureMessagingChannel/ClosedError`` or ``SecureMessagingChannel/BusyError`` before anything is
    ///   sent, if `channel` has closed or is waiting for the card; the error of the transport unchanged, after closing
    ///   `channel`; `CancellationError` if the task has been cancelled; or a ``CryptoError`` if the cryptographic
    ///   library itself failed.
    public nonisolated(nonsending) func establish(
        through channel: borrowing SecureMessagingChannel,
        cardAccess: CardAccess,
        parameters: PACEParameters,
        password: consuming PACEPassword
    ) async throws -> PACEResult {
        try await runPACE(
            through: channel,
            cardAccess: cardAccess,
            parameters: parameters,
            password: password,
            ephemeralScalar: ephemeralScalar
        )
    }

    /// Runs PACE through `channel` as ``establish(through:cardAccess:parameters:password:)`` does, with the terminal's
    /// ephemeral private keys drawn from `generator` instead of the cryptographic library.
    ///
    /// The keys are drawn when the steps need them, the mapping key first, then the key of the key agreement, each with
    /// Algorithm 1 of BSI TR-03111, section 4.1.1: as many bytes as the order `n` of the domain parameters, one from
    /// each call of `next()` (its lowest eight bits) in big-endian order, the bits of the first byte above the bit
    /// length of `n` cleared, drawn again unless the value is between 1 and `n - 1`. A generator that returns the bytes
    /// of the private keys of a published example, such as ICAO 9303-11 Appendix G, therefore gives exactly those keys.
    /// The bytes pass through plain values before they reach a wipeable buffer.
    ///
    /// The security of the run rests on `generator`: whoever knows or can predict its output can compute the session
    /// keys from what is sent over the air. Pass `SystemRandomNumberGenerator`, which is cryptographically secure, or
    /// use the form without a generator; fixed output belongs in tests only.
    ///
    /// - Parameters:
    ///   - channel: The open channel of the earlier run.
    ///   - cardAccess: The card's EF.CardAccess.
    ///   - parameters: The protocol, the domain parameters and the CHAT.
    ///   - password: The password, which this call consumes.
    ///   - generator: Where the ephemeral private keys come from; advanced by every draw.
    /// - Returns: The outcome of the run.
    /// - Throws: As ``establish(through:cardAccess:parameters:password:)``.
    public nonisolated(nonsending) func establish(
        through channel: borrowing SecureMessagingChannel,
        cardAccess: CardAccess,
        parameters: PACEParameters,
        password: consuming PACEPassword,
        using generator: inout some RandomNumberGenerator
    ) async throws -> PACEResult {
        let scalars = RandomScalarGenerator(generator: generator, provider: provider)

        defer {
            generator = scalars.generator
        }

        return try await runPACE(
            through: channel,
            cardAccess: cardAccess,
            parameters: parameters,
            password: password
        ) { (_, curve) throws(CryptoError) in
            try scalars.drawScalar(on: curve)
        }
    }

    /// Runs PACE through `channel`, with the ephemeral private keys from `ephemeralScalar`.
    private nonisolated(nonsending) func runPACE(
        through channel: borrowing SecureMessagingChannel,
        cardAccess: CardAccess,
        parameters: PACEParameters,
        password: consuming PACEPassword,
        ephemeralScalar: @escaping PACERun.ScalarSource
    ) async throws -> PACEResult {
        let outer = channel.core

        try outer.checkUsable()

        let variant: ImplementedPACE.Variant

        switch checkedVariant(cardAccess: cardAccess, parameters: parameters) {
        case .success(let checked):
            variant = checked
        case .failure(let abort):
            return .failed(abort.failure)
        }

        let run = PACERun(
            transport: outer.transport,
            channel: outer,
            provider: provider,
            ephemeralScalar: ephemeralScalar
        )

        do {
            let outcome = try await run.perform(parameters: parameters, password: password, variant: variant)
            let established = SecureMessagingChannel(
                transport: outer.transport,
                secureMessaging: SecureMessaging(keys: outcome.sessionKeys, provider: provider)
            )

            outer.close()

            return .established(established, outcome.established)
        } catch let abort as PACERun.Abort {
            return .failed(abort.failure)
        }
    }

    /// The implemented variant for `parameters` if the card offers them in a `PACEInfo` of version 2 and, for explicit
    /// domain parameters, in a `PACEDomainParameterInfo` the library recognizes; otherwise the failure, before anything
    /// is sent.
    private func checkedVariant(
        cardAccess: CardAccess,
        parameters: PACEParameters
    ) -> Result<ImplementedPACE.Variant, PACERun.Abort> {
        let paceProtocol = parameters.protocol
        let parameterID = parameters.domainParameterID
        let standardized = PACEInfo.standardizedDomainParameterIDs.contains(parameterID)

        guard
            ImplementedPACE.implements(paceProtocol),
            !standardized || ImplementedPACE.variant(of: paceProtocol, parameterID: parameterID) != nil,
            parameterID <= ImplementedPACE.largestParameterID
        else {
            return .failure(PACERun.Abort(failure: .parametersNotSupported))
        }

        guard let paceInfo = cardAccess.paceInfo(protocol: paceProtocol, parameterID: parameterID) else {
            return .failure(PACERun.Abort(failure: .parametersNotOffered))
        }

        guard paceInfo.version == ImplementedPACE.version else {
            return .failure(PACERun.Abort(failure: .parametersNotSupported))
        }

        if standardized, let variant = ImplementedPACE.variant(of: paceProtocol, parameterID: parameterID) {
            return .success(variant)
        }

        // TR-03110 Part 3, A.2.1: an ID of 32 or more names the explicit domain parameters with that ID.
        guard let info = cardAccess.paceDomainParameterInfos.first(where: { $0.parameterID == parameterID }) else {
            return .failure(PACERun.Abort(failure: .parametersNotOffered))
        }

        guard let variant = ImplementedPACE.variant(of: paceProtocol, explicit: info, provider: provider) else {
            return .failure(PACERun.Abort(failure: .parametersNotSupported))
        }

        return .success(variant)
    }
}
