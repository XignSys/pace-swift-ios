import PACECrypto

/// Draws the terminal's ephemeral private keys from a caller's random number generator, with Algorithm 1 of BSI
/// TR-03111, section 4.1.1: `r` from `{0, 1, ..., 2^k - 1}` with `k` the bit length of the order `n`, drawn again
/// unless `0 < r < n`, so that the key is uniform in `{1, ..., n - 1}` (section 4.1.3).
///
/// `r` takes as many bytes as `n`, one from each call of the generator's `next()` (its lowest eight bits), in
/// big-endian order; the bits of the first byte above `k` are cleared. A generator that returns the bytes of a private
/// key below `n` therefore gives that key on the first draw. The bytes pass through plain values before they reach the
/// wipeable buffer, which is wiped after each draw.
final class RandomScalarGenerator<Generator: RandomNumberGenerator> {
    /// The generator, advanced by every draw.
    private(set) var generator: Generator

    /// The cryptographic primitives.
    private let provider: any CryptoProvider

    /// A generator of keys that draws from `generator` and creates the keys with `provider`.
    init(generator: Generator, provider: any CryptoProvider) {
        self.generator = generator
        self.provider = provider
    }

    /// Draws a private key on `curve`.
    ///
    /// - Throws: A ``CryptoError`` of the cryptographic library.
    func drawScalar(on curve: Curve) throws(CryptoError) -> PrivateScalar {
        let order = provider.parameters(of: curve).order
        let excessBits = order[0].leadingZeroBitCount

        while true {
            var candidate = SecretBytes(count: order.count)

            for index in 0..<order.count {
                candidate.setByte(generator.next() as UInt8, at: index)
            }

            candidate.setByte(candidate.byte(at: 0) & (UInt8.max >> excessBits), at: 0)

            if Self.isPositive(candidate) && Self.isBelow(candidate, order) {
                return try provider.scalar(from: candidate, on: curve)
            }
        }
    }

    /// Whether `value` is not zero.
    private static func isPositive(_ value: borrowing SecretBytes) -> Bool {
        !value.allBytesSatisfy { $0 == 0 }
    }

    /// Whether `value` is below `order`, both big-endian and of the same length.
    private static func isBelow(_ value: borrowing SecretBytes, _ order: [UInt8]) -> Bool {
        for index in 0..<order.count where value.byte(at: index) != order[index] {
            return value.byte(at: index) < order[index]
        }

        return false
    }
}
