/// A random number generator with a fixed seed, so that a test that draws from it tries the same values in every run.
///
/// SplitMix64 (Steele, Lea and Flood, "Fast Splittable Pseudorandom Number Generators", OOPSLA 2014). Not for keys.
struct SeededRandomNumberGenerator: RandomNumberGenerator, Sendable {
    /// The increment of the state, the odd constant of SplitMix64.
    private static let increment: UInt64 = 0x9E37_79B9_7F4A_7C15

    /// The multipliers of the output mix.
    private static let multipliers: (UInt64, UInt64) = (0xBF58_476D_1CE4_E5B9, 0x94D0_49BB_1331_11EB)

    /// The state.
    private var state: UInt64

    /// A generator that starts at `seed`.
    init(seed: UInt64) {
        state = seed
    }

    mutating func next() -> UInt64 {
        state &+= Self.increment

        var value = state

        value = (value ^ (value >> 30)) &* Self.multipliers.0
        value = (value ^ (value >> 27)) &* Self.multipliers.1

        return value ^ (value >> 31)
    }
}
