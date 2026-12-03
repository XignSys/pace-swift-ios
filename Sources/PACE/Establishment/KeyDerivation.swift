import PACECrypto

/// The key derivation function `KDF(K, c) = H(K || c)` of TR-03110 Part 3, A.2.3, for AES keys (A.2.3.2).
///
/// The optional nonce `r` is used by Chip Authentication version 2 only and is not supported.
enum KeyDerivation {
    /// Counter `c` for the encryption key, `KDF_Enc` (TR-03110 Part 3, A.2.3).
    static let encryptionKeyCounter: UInt8 = 1

    /// Counter `c` for the MAC key, `KDF_MAC` (TR-03110 Part 3, A.2.3).
    static let macKeyCounter: UInt8 = 2

    /// Counter `c` for the key derived from the password, `KDF_pi` (TR-03110 Part 3, A.2.3).
    static let passwordKeyCounter: UInt8 = 3

    /// The AES key of `variant` from `secret` with `counter`; `secret` stays with the caller.
    static func key(
        from secret: borrowing SecretBytes,
        counter: UInt8,
        variant: ImplementedPACE.Variant,
        provider: any CryptoProvider
    ) throws(CryptoError) -> AESKey {
        // The counter is a 32-bit big-endian integer (A.2.3); its value fits the last byte.
        let keyData = try provider.hash(variant.hash, of: secret.appending([0, 0, 0, counter]))

        return try provider.aesKey(keyData.prefix(variant.keyLength))
    }
}

/// The encoding `f(pi)` of the PACE password (TR-03110 Part 3, Table 5; ICAO 9303-11, section 4.4.1 and Table 14).
enum PasswordEncoding {
    /// `f(pi)`: for the CAN, the PIN and the PUK their characters, for the MRZ the SHA-1 hash of the MRZ information.
    static func encode(
        _ password: borrowing PACEPassword,
        provider: any CryptoProvider
    ) throws(CryptoError) -> SecretBytes {
        switch password {
        case .mrz(let mrz):
            try provider.hash(.sha1, of: mrz.information)
        case .can(let can):
            can.bytes.prefix(can.bytes.count)
        case .pin(let pin):
            pin.bytes.prefix(pin.bytes.count)
        case .puk(let puk):
            puk.bytes.prefix(puk.bytes.count)
        }
    }
}
