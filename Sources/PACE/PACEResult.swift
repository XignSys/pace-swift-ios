import PACECrypto

/// The outcome of one PACE run: ``established(_:_:)`` or ``failed(_:)``.
///
/// Noncopyable, because a run that succeeded hands out the Secure Messaging channel, and not `Sendable`.
public enum PACEResult: ~Copyable {
    /// PACE succeeded: the channel protects every further command with the session keys, which it owns, and
    /// `Established` holds what the chip sent for Terminal Authentication. Close the channel or hand it over when it is
    /// no longer needed.
    case established(SecureMessagingChannel, Established)

    /// PACE failed; the session keys, if any, have been overwritten.
    case failed(Failure)

    /// The public data of a successful PACE run that Terminal Authentication version 2 needs.
    public struct Established: Sendable, Hashable {
        /// The chip's ephemeral public key of the key agreement, the value of data object `84` of the third General
        /// Authenticate as received: an uncompressed point (TR-03110 Part 3, D.3.4).
        ///
        /// Terminal Authentication version 2 needs it.
        public let chipEphemeralPublicKey: [UInt8]

        /// The Certification Authority References, the values of data objects `87` and `88` of the last General
        /// Authenticate in card order: the most recent first, at most two (TR-03110 Part 3, B.1 and B.1.4).
        ///
        /// The chip returns them when PACE runs with a CHAT, for Terminal Authentication version 2; empty if it sent
        /// none.
        ///
        /// Each value is given as the octets the chip returned, neither decoded nor checked. A reference is a character
        /// string of at most 16 characters encoded with ISO/IEC 8859-1, in which the codes `00` to `1F` and `7F` to
        /// `9F` are unassigned (TR-03110 Part 3, D.2, Table 27 and D.2.1.4); a caller that needs it as a string decodes
        /// it with ISO/IEC 8859-1 and refuses those codes.
        public let certificationAuthorityReferences: [[UInt8]]

        /// After PACE with Chip Authentication Mapping, the Chip Authentication Data to verify against the chip's
        /// static public key (ICAO 9303-11, section 4.4.3.5); `nil` after PACE with Generic Mapping.
        public let chipAuthentication: ChipAuthenticationData?
    }

    /// Why a PACE run failed.
    public enum Failure: Sendable, Hashable {
        /// The library does not implement the protocol with the domain parameter ID of the parameters, or the card
        /// offers them only in a `PACEInfo` version other than 2. Nothing was sent.
        case parametersNotSupported

        /// EF.CardAccess has no `PACEInfo` with the protocol and the domain parameter ID of the parameters. Nothing was
        /// sent.
        case parametersNotOffered

        /// The card refused the authentication in `step`, a General Authenticate step, with `63 00` or with `63 CX`
        /// (TR-03110 Part 3, B.14.2).
        ///
        /// The usual cause is a wrong password. `remainingTries` is X of `63 CX`, the verification tries left, and
        /// `nil` for `63 00`. A PIN or a PUK with X = 1 is now suspended and with X = 0 blocked (TR-03110 Part 2,
        /// section 2.2.3); the CAN and the MRZ have no retry counter, so their failure is `63 00`.
        case authenticationFailed(step: PACEStep, remainingTries: Int?)

        /// The card cannot use the password in its `state` (TR-03110 Part 2, sections 2.2.3 and 2.4).
        ///
        /// At MSE:Set AT the card selects the password but warns with `63 C1`, `63 C0` or `62 83`, and PACE stops there
        /// (TR-03110 Part 3, B.14.1), except that a run through a ``SecureMessagingChannel`` goes on after `63 C1`, to
        /// resume the password; in a General Authenticate step the card refuses with `69 85`, `69 83` or `69 84`
        /// (B.14.2). A card may answer `69 82` instead, which is a ``cardError(step:statusWord:)``, because it also
        /// means that the terminal is not authorized.
        case passwordNotUsable(step: PACEStep, state: PasswordState)

        /// The card answered `step` with `statusWord` instead of `90 00`, and the status word is none of those of
        /// ``authenticationFailed(step:remainingTries:)`` and ``passwordNotUsable(step:state:)`` (TR-03110 Part 3,
        /// B.14.1 and B.14.2).
        case cardError(step: PACEStep, statusWord: StatusWord)

        /// The response to `step` is not what the step expects: no status word, not the dynamic authentication data
        /// `7C` in DER with the expected data objects, an encrypted nonce that is not a positive multiple of the block
        /// size (TR-03110 Part 3, A.3.3 and B.1), or with Chip Authentication Mapping Encrypted Chip Authentication
        /// Data `8A` that does not decrypt to padded data as long as the group order (ICAO 9303-11, sections 4.4.3.5
        /// and 4.4.5.6).
        ///
        /// Data object `8A` is required with Chip Authentication Mapping and refused without it (ICAO 9303-11,
        /// section 4.4.4).
        ///
        /// A nonce longer than the group order of the domain parameters is also reported here: A.3.3 allows it, but the
        /// library does not support it, because the constant-time scalar multiplication refuses larger scalars.
        case malformedResponse(step: PACEStep)

        /// The chip's public key in `step` is not a valid point on the curve (TR-03110 Part 3, A.2.2.1), equals the
        /// terminal's ephemeral public key of the key agreement (TR-03110 Part 2, section 3.2.1; ICAO 9303-11, section
        /// 4.4.1), or gives the point at infinity.
        case invalidChipKey(step: PACEStep)

        /// The chip's authentication token does not match (TR-03110 Part 3, A.2.4).
        case invalidChipToken

        /// In PACE through a channel, the response to `step` did not pass Secure Messaging: it has no Secure Messaging
        /// data objects, as when the card has aborted Secure Messaging (TR-03110 Part 3, F.6), or its structure, MAC,
        /// status word or padding is wrong. The channel has closed.
        case secureMessagingFailed(step: PACEStep)
    }

    /// The states in which a PIN or a PUK cannot be used (TR-03110 Part 2, sections 2.2.3 and 2.4).
    public enum PasswordState: Sendable, Hashable {
        /// One try is left; the card accepts the password again only after PACE with the CAN.
        case suspended

        /// No try is left; the password has to be unblocked, for a PIN with the PUK (TR-03110 Part 2, 2.4).
        case blocked

        /// The PIN is deactivated; only an authenticated terminal can activate it (TR-03110 Part 2, 2.4.2).
        case deactivated
    }
}
