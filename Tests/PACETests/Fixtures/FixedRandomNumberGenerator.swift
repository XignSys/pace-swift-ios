/// A random number generator that returns the given bytes, one in the lowest eight bits of each `next()`, for the
/// published private keys of the examples.
///
/// The other bits are `upperBits`, which the library must ignore. Drawing beyond the given bytes stops the test process,
/// so that a test that draws too much, or draws again without end, fails at once instead of running forever.
struct FixedRandomNumberGenerator: RandomNumberGenerator, Sendable {
    /// The bytes to return, in order.
    private let bytes: [UInt8]

    /// The bits above the byte in each value.
    private let upperBits: UInt64

    /// The number of values returned so far.
    private(set) var drawn = 0

    /// A generator that returns `bytes`, each with `upperBits` above it.
    init(_ bytes: [UInt8], upperBits: UInt64 = 0) {
        self.bytes = bytes
        self.upperBits = upperBits & ~UInt64(UInt8.max)
    }

    mutating func next() -> UInt64 {
        guard drawn < bytes.count else {
            preconditionFailure("The test generator has no bytes left: the library drew more than the test expects.")
        }

        defer {
            drawn += 1
        }

        return upperBits | UInt64(bytes[drawn])
    }
}
