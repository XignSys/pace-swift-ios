/// The commands of PACE, in the order they are sent (TR-03110 Part 3, B.1; ICAO 9303-11, section 4.4.4).
public enum PACEStep: Sendable, Hashable, CaseIterable {
    /// MSE:Set AT, which selects the protocol, the password, the domain parameters and the CHAT.
    case setAuthenticationTemplate

    /// General Authenticate, step 1: the chip's encrypted nonce.
    case encryptedNonce

    /// General Authenticate, step 2: the mapping of the nonce.
    case mapNonce

    /// General Authenticate, step 3: the key agreement with the ephemeral public keys.
    case keyAgreement

    /// General Authenticate, step 4: the authentication tokens and the CA references.
    case mutualAuthentication
}
