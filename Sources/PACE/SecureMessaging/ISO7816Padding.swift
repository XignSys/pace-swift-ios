import PACECrypto

/// The padding of ISO/IEC 7816-4 that Secure Messaging uses for encryption and for the MAC (TR-03110 Part 3, F.3.3;
/// ICAO 9303-11, section 9.8.1): the byte `80`, then zero bytes up to the next multiple of the block size.
///
/// Padding is done by the Secure Messaging layer, not by the cipher (F.3.3); it is byte formatting, not cryptography.
enum ISO7816Padding {
    /// The byte that starts the padding.
    private static let marker: UInt8 = 0x80

    /// `data` followed by its padding to a multiple of `blockSize`; always adds at least one byte.
    static func pad(_ data: [UInt8], blockSize: Int = AESKey.blockByteCount) -> [UInt8] {
        var padded = data

        padded.append(marker)
        padded.append(contentsOf: [UInt8](repeating: 0, count: (blockSize - padded.count % blockSize) % blockSize))

        return padded
    }

    /// `padded` without its padding, or `nil` if the padding is not valid: `padded` is empty or not whole blocks of
    /// `blockSize`, or its end is not `80` followed by fewer than `blockSize` zero bytes.
    static func unpad(_ padded: [UInt8], blockSize: Int = AESKey.blockByteCount) -> [UInt8]? {
        guard
            !padded.isEmpty,
            padded.count.isMultiple(of: blockSize),
            let start = padded.lastIndex(where: { $0 != 0 }),
            padded[start] == marker,
            padded.count - start <= blockSize
        else {
            return nil
        }

        return Array(padded[..<start])
    }

    /// Whether `padded` holds `length` bytes of data and then their padding to a multiple of `blockSize`.
    ///
    /// The same check as ``unpad(_:blockSize:)`` with a result of `length` bytes, made in the buffer, so that secret
    /// data is not copied out. ISO/IEC 9797-1 padding method 2 is the same padding.
    static func isPadded(
        _ padded: borrowing SecretBytes,
        dataLength length: Int,
        blockSize: Int = AESKey.blockByteCount
    ) -> Bool {
        let paddedLength = (length / blockSize + 1) * blockSize

        guard length >= 0, padded.count == paddedLength, padded.byte(at: length) == marker else {
            return false
        }

        return (length + 1..<paddedLength).allSatisfy { padded.byte(at: $0) == 0 }
    }
}
