import PACECrypto

/// One run of PACE with ECDH and Generic Mapping or Chip Authentication Mapping, as the terminal (TR-03110 Part 3, A.3
/// and B.1; ICAO 9303-11, section 4.4): MSE:Set AT, then the four General Authenticate steps encrypted nonce, map
/// nonce, key agreement and mutual authentication.
///
/// Chip Authentication Mapping runs as Generic Mapping (ICAO 9303-11, sections 4.4.3.3.3 and 4.4.5.2.3) and adds the
/// Encrypted Chip Authentication Data to the last response (section 4.4.3.5).
///
/// The cryptographic operations are those of the crypto interface; this type composes them as the protocol defines.
struct PACERun {
    /// The block size of AES in bytes.
    private static let blockSize = 16

    /// The responses to step 4: the chip's token `86`, then optionally `87`, then optionally `88` (B.1).
    private static let mutualAuthenticationResponses: [[UInt]] = [
        [DynamicAuthenticationData.chipToken],
        [DynamicAuthenticationData.chipToken, DynamicAuthenticationData.caReference],
        [
            DynamicAuthenticationData.chipToken,
            DynamicAuthenticationData.caReference,
            DynamicAuthenticationData.previousCAReference
        ]
    ]

    /// The card.
    let transport: any CardTransport

    /// The open channel of an earlier run that protects every command of this one, or `nil` for a run without Secure
    /// Messaging.
    let channel: SecureMessagingChannel.Core?

    /// The cryptographic primitives.
    let provider: any CryptoProvider

    /// Where an ephemeral private key comes from, for the step that needs it.
    typealias ScalarSource = (PACEStep, Curve) throws(CryptoError) -> PrivateScalar

    /// Where the ephemeral private keys of the mapping and the key agreement come from, drawn when the step needs them.
    let ephemeralScalar: ScalarSource

    /// What a successful run gives: the session keys and the public data.
    struct Outcome: ~Copyable {
        /// The session keys.
        let sessionKeys: PACESessionKeys

        /// The chip's ephemeral public key, the CA references and the Chip Authentication Data.
        let established: PACEResult.Established
    }

    /// Ends a run with a failure.
    struct Abort: Error {
        /// The failure.
        let failure: PACEResult.Failure
    }

    /// What the mapping of the nonce gives.
    private struct Mapping: ~Copyable {
        /// The mapped generator `G'`.
        let generator: ECPoint

        /// The chip's public key of the mapping as received.
        let chipMappingKey: [UInt8]
    }

    /// What the key agreement gives.
    private struct KeyAgreement: ~Copyable {
        /// The session keys.
        let sessionKeys: PACESessionKeys

        /// The terminal's ephemeral public key as sent.
        let terminalKey: [UInt8]

        /// The chip's ephemeral public key as received.
        let chipKey: [UInt8]
    }

    /// Runs PACE with `parameters` and `password` on `variant`.
    ///
    /// The caller has checked that the library implements them and that the card offers them.
    ///
    /// The password is released as soon as `K_pi` is derived, and every other secret value as soon as it is no longer
    /// needed; only the session keys remain, in the outcome.
    ///
    /// - Throws: ``Abort`` with the failure of the run, or the error of the transport, a `CancellationError` or a
    ///   ``CryptoError`` that the card did not cause.
    nonisolated(nonsending) func perform(
        parameters: PACEParameters,
        password: consuming PACEPassword,
        variant: ImplementedPACE.Variant
    ) async throws -> Outcome {
        let paceProtocol = parameters.protocol
        let curve = variant.curve
        let passwordReference = password.reference
        let passwordKey = try KeyDerivation.key(
            from: PasswordEncoding.encode(password, provider: provider),
            counter: KeyDerivation.passwordKeyCounter,
            variant: variant,
            provider: provider
        )

        _ = consume password

        _ = try await exchange(
            .setAuthenticationTemplate,
            PACECommands.mseSetAT(
                protocol: paceProtocol,
                passwordReference: passwordReference,
                domainParameterReference: UInt8(truncatingIfNeeded: parameters.domainParameterID),
                chat: parameters.chat,
                certificateExtensions: parameters.certificateExtensions
            )
        )

        let nonce = try await decryptNonce(with: passwordKey, on: curve)
        let mapping = try await mapNonce(nonce, on: curve)
        let agreement = try await agreeOnKeys(generator: mapping.generator, variant: variant)
        let chipKey = agreement.chipKey

        // Step 4: exchange and check the authentication tokens (A.2.4).
        let mutualAuthentication = try await mutualAuthentication(
            protocol: paceProtocol,
            macKey: agreement.sessionKeys.mac,
            terminalKey: agreement.terminalKey,
            chipKey: chipKey
        )
        let chipAuthentication = try chipAuthentication(
            encrypted: mutualAuthentication.encryptedChipAuthenticationData,
            key: agreement.sessionKeys.encryption,
            curve: curve,
            chipMappingKey: mapping.chipMappingKey
        )

        return Outcome(
            sessionKeys: agreement.sessionKeys,
            established: PACEResult.Established(
                chipEphemeralPublicKey: chipKey,
                certificationAuthorityReferences: mutualAuthentication.references,
                chipAuthentication: chipAuthentication
            )
        )
    }
}

/// The steps of a run.
extension PACERun {
    /// Step 1: the encrypted nonce `z`, a positive multiple of the block size, decrypted with `K_pi` and IV 0 (A.3.3).
    ///
    /// A.3.3 sets no upper bound; a nonce longer than the group order is not supported, because the constant-time
    /// multiplication refuses such scalars. The password key is released when the nonce is decrypted.
    private nonisolated(nonsending) func decryptNonce(
        with passwordKey: consuming AESKey,
        on curve: Curve
    ) async throws -> SecretBytes {
        let encryptedNonce = try await chainedStep(.encryptedNonce, expecting: DynamicAuthenticationData.encryptedNonce)
        let orderByteCount = provider.parameters(of: curve).orderByteCount

        guard
            !encryptedNonce.isEmpty,
            encryptedNonce.count.isMultiple(of: Self.blockSize),
            encryptedNonce.count <= orderByteCount - orderByteCount % Self.blockSize
        else {
            throw Abort(failure: .malformedResponse(step: .encryptedNonce))
        }

        return try provider.decryptCBC(
            encryptedNonce,
            iv: [UInt8](repeating: 0, count: Self.blockSize),
            key: passwordKey
        )
    }

    /// Step 2: Generic Mapping, `G' = [s]G + H` with `H` from an anonymous key agreement (A.3.4.1).
    ///
    /// The nonce and the ephemeral private key of the mapping are released when the generator is mapped.
    private nonisolated(nonsending) func mapNonce(
        _ nonce: consuming SecretBytes,
        on curve: Curve
    ) async throws -> Mapping {
        let generator = try provider.generator(of: curve)
        let mappingScalar = try ephemeralScalar(.mapNonce, curve)
        let terminalMappingKey = try provider.encode(provider.multiply(generator, by: mappingScalar))
        let chipMappingKey = try await chainedStep(
            .mapNonce,
            expecting: DynamicAuthenticationData.chipMappingData,
            sending: .init(tag: DynamicAuthenticationData.terminalMappingData, value: terminalMappingKey)
        )
        let chipMappingPoint = try checked(.invalidChipKey(step: .mapNonce)) { () throws(CryptoError) in
            try provider.decodePoint(chipMappingKey, on: curve)
        }
        let sharedPoint = try checked(.invalidChipKey(step: .mapNonce)) { () throws(CryptoError) in
            try provider.multiply(chipMappingPoint, by: mappingScalar)
        }
        let nonceTimesGenerator = try checked(.malformedResponse(step: .encryptedNonce)) { () throws(CryptoError) in
            try provider.multiply(generator, by: provider.scalar(from: nonce, on: curve))
        }
        let mappedGenerator = try checked(.invalidChipKey(step: .mapNonce)) { () throws(CryptoError) in
            try provider.add(nonceTimesGenerator, sharedPoint)
        }

        return Mapping(generator: mappedGenerator, chipMappingKey: chipMappingKey)
    }

    /// Step 3: key agreement on the mapped generator; `K` is the x-coordinate of the shared point, from which the
    /// session keys are derived (A.2.3).
    ///
    /// The ephemeral private key and the shared secret are released when the session keys are derived.
    private nonisolated(nonsending) func agreeOnKeys(
        generator mappedGenerator: borrowing ECPoint,
        variant: ImplementedPACE.Variant
    ) async throws -> KeyAgreement {
        let curve = variant.curve
        let agreementScalar = try ephemeralScalar(.keyAgreement, curve)
        let terminalKey = try provider.encode(provider.multiply(mappedGenerator, by: agreementScalar))
        let chipKey = try await chainedStep(
            .keyAgreement,
            expecting: DynamicAuthenticationData.chipPublicKey,
            sending: .init(tag: DynamicAuthenticationData.terminalPublicKey, value: terminalKey)
        )
        let chipPoint = try checked(.invalidChipKey(step: .keyAgreement)) { () throws(CryptoError) in
            try provider.decodePoint(chipKey, on: curve)
        }

        // TR-03110 Part 2, section 3.2.1, and ICAO 9303-11, section 4.4.1 d): the two public keys should differ. Both
        // are valid uncompressed points here, so equal bytes are equal points.
        guard chipKey != terminalKey else {
            throw Abort(failure: .invalidChipKey(step: .keyAgreement))
        }

        let sharedSecret = try checked(.invalidChipKey(step: .keyAgreement)) { () throws(CryptoError) in
            try provider.sharedSecret(agreementScalar, chipPoint)
        }
        let sessionKeys = try PACESessionKeys(
            encryption: KeyDerivation.key(
                from: sharedSecret,
                counter: KeyDerivation.encryptionKeyCounter,
                variant: variant,
                provider: provider
            ),
            mac: KeyDerivation.key(
                from: sharedSecret,
                counter: KeyDerivation.macKeyCounter,
                variant: variant,
                provider: provider
            )
        )

        return KeyAgreement(sessionKeys: sessionKeys, terminalKey: terminalKey, chipKey: chipKey)
    }

    /// The Chip Authentication Data of a run with Chip Authentication Mapping, or `nil` for a run without it.
    ///
    /// ICAO 9303-11, section 4.4.3.5: with Chip Authentication Mapping, `CA_IC` is decrypted once the chip's token has
    /// been verified, and kept with `PK_Map,IC` for the verification against the chip's static key.
    private func chipAuthentication(
        encrypted: [UInt8]?,
        key: borrowing AESKey,
        curve: Curve,
        chipMappingKey: [UInt8]
    ) throws -> ChipAuthenticationData? {
        guard let encrypted else {
            return nil
        }

        let data = try EncryptedChipAuthenticationData.decrypt(
            encrypted,
            key: key,
            orderByteCount: provider.parameters(of: curve).orderByteCount,
            provider: provider
        )

        switch consume data {
        case .none:
            throw Abort(failure: .malformedResponse(step: .mutualAuthentication))
        case .some(let data):
            return ChipAuthenticationData(
                provider: provider,
                curve: curve,
                chipMappingKey: chipMappingKey,
                data: data
            )
        }
    }

    /// What the chip returns in step 4 besides its token.
    private struct MutualAuthentication {
        /// The values of the CA references `87` and `88` as received, in card order.
        let references: [[UInt8]]

        /// The value of `8A`, with Chip Authentication Mapping only.
        let encryptedChipAuthenticationData: [UInt8]?
    }

    /// Step 4: sends `85`, checks `86` and returns the values of the CA references `87` and `88` as received, in card
    /// order, and, with Chip Authentication Mapping, the value of `8A`.
    ///
    /// ICAO 9303-11, section 4.4.4: `8A` is required with Chip Authentication Mapping and refused without it.
    private nonisolated(nonsending) func mutualAuthentication(
        protocol paceProtocol: PACEProtocol,
        macKey: borrowing AESKey,
        terminalKey: [UInt8],
        chipKey: [UInt8]
    ) async throws -> MutualAuthentication {
        let step = PACEStep.mutualAuthentication
        let terminalToken = try AuthenticationToken.compute(
            key: macKey,
            protocol: paceProtocol,
            publicPoint: chipKey,
            provider: provider
        )
        let response = try await generalAuthenticate(
            step,
            isLast: true,
            sending: [.init(tag: DynamicAuthenticationData.terminalToken, value: terminalToken)]
        )

        let isChipAuthenticationMapping = paceProtocol.mapping == .chipAuthentication
        let expectedResponses = Self.mutualAuthenticationResponses.map { tags in
            isChipAuthenticationMapping ? tags + [DynamicAuthenticationData.encryptedChipAuthenticationData] : tags
        }

        guard expectedResponses.contains(response.map(\.tag)) else {
            throw Abort(failure: .malformedResponse(step: step))
        }

        let expectedChipToken = try AuthenticationToken.compute(
            key: macKey,
            protocol: paceProtocol,
            publicPoint: terminalKey,
            provider: provider
        )

        guard provider.constantTimeEquals(response[0].value, expectedChipToken) else {
            throw Abort(failure: .invalidChipToken)
        }

        let references = response.dropFirst().prefix(response.count - (isChipAuthenticationMapping ? 2 : 1))

        return MutualAuthentication(
            references: references.map(\.value),
            encryptedChipAuthenticationData: isChipAuthenticationMapping ? response.last?.value : nil
        )
    }
}
