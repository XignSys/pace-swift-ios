import PACECrypto

/// The Encrypted Chip Authentication Data `A_IC = E(KS_Enc, CA_IC)` of PACE with Chip Authentication Mapping (ICAO
/// 9303-11, section 4.4.3.5).
///
/// AES-CBC with `KS_Enc` and the IV `E(KS_Enc, -1)`, `-1` being the 128-bit block with every bit set (section
/// 4.4.3.5.4), over `FE2OS(CA_IC)` padded with ISO/IEC 9797-1 padding method 2 (sections 4.4.3.5.3 and 4.4.5.6). The
/// cipher is the crypto interface's.
enum EncryptedChipAuthenticationData {
    /// The block `-1` whose encryption is the IV (section 4.4.3.5.4).
    private static let allOnes = [UInt8](repeating: 0xFF, count: AESKey.blockByteCount)

    /// `CA_IC` decrypted from `encrypted` with `key`, `KS_Enc`, as an octet string of `orderByteCount` bytes.
    ///
    /// FE2OS encodes `CA_IC` with as many octets as the group order, leading zeros included (section 4.4.5.6).
    ///
    /// - Returns: `CA_IC`, or `nil` if `encrypted` is empty or not whole blocks, the padding is wrong, or the length is
    ///   not `orderByteCount`.
    /// - Throws: A ``CryptoError`` if the cryptographic library failed.
    static func decrypt(
        _ encrypted: [UInt8],
        key: borrowing AESKey,
        orderByteCount: Int,
        provider: any CryptoProvider
    ) throws(CryptoError) -> SecretBytes? {
        guard !encrypted.isEmpty, encrypted.count.isMultiple(of: AESKey.blockByteCount) else {
            return nil
        }

        let iv = try provider.encryptBlock(allOnes, key: key)
        let padded = try provider.decryptCBC(encrypted, iv: iv, key: key)

        guard ISO7816Padding.isPadded(padded, dataLength: orderByteCount) else {
            return nil
        }

        return padded.prefix(orderByteCount)
    }
}
