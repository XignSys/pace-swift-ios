import PACECrypto
import Testing

@testable import PACE

/// The terminal's ephemeral private keys drawn from a caller's random number generator with Algorithm 1 of BSI TR-03111,
/// section 4.1.1: as many bytes as the order `n`, the bits above its bit length cleared, drawn again unless the value is
/// between 1 and `n - 1` (section 4.1.3).
@Suite("Keys from a random number generator")
struct RandomNumberGeneratorTests {
    private typealias Example = IcaoPaceExample

    private static let provider: any CryptoProvider = {
        do {
            return try makeTestCryptoProvider()
        } catch {
            preconditionFailure("The crypto library could not be loaded.")
        }
    }()

    @Test("draws the mapping key, then the key of the key agreement, from the lowest byte of each value")
    func drawsTheKeysInOrder() async throws {
        // ICAO 9303-11, Appendix G.1: the run completes only with the example's keys in this order. The upper bits of
        // every value are set and must be ignored.
        var generator = FixedRandomNumberGenerator(
            Example.mappingPrivateKey + Example.agreementPrivateKey,
            upperBits: UInt64.max
        )
        let transport = FakeCardTransport(Self.icaoExchanges())

        #expect(try await Self.isEstablished(Self.run(transport, using: &generator)))
        #expect(await transport.isExhausted)
        #expect(generator.drawn == 64)
    }

    @Test("draws again for zero and for the order")
    func drawsAgainOutsideTheRange() async throws {
        // TR-03111, section 4.1.1, Algorithm 1: r is used only if 0 < r < n.
        let order = Self.provider.parameters(of: .brainpoolP256r1).order
        let zero = [UInt8](repeating: 0, count: order.count)
        var generator = FixedRandomNumberGenerator(
            order + Example.mappingPrivateKey + zero + Example.agreementPrivateKey
        )
        let transport = FakeCardTransport(Self.icaoExchanges())

        #expect(try await Self.isEstablished(Self.run(transport, using: &generator)))
        #expect(generator.drawn == 128)
    }

    @Test("draws each key when its step needs it")
    func drawsEachKeyWhenItsStepNeedsIt() async throws {
        let exchanges = Self.icaoExchanges()
        let refusals: [(index: Int, drawn: Int)] = [(1, 0), (2, 32), (3, 64)]

        for refusal in refusals {
            var generator = FixedRandomNumberGenerator(Example.mappingPrivateKey + Example.agreementPrivateKey)
            let transport = FakeCardTransport(
                exchanges[..<refusal.index] + [
                    .respond(command: exchanges[refusal.index].command, response: hex("6A 80"))
                ]
            )

            #expect(try await !Self.isEstablished(Self.run(transport, using: &generator)))
            #expect(generator.drawn == refusal.drawn)
        }
    }

    @Test("clears the bits above the bit length of the order")
    func clearsTheBitsAboveTheOrder() throws {
        // P-521: n has 521 bits in 66 bytes, so the first byte keeps its lowest bit only. 66 bytes FF become 2^521 - 1,
        // which is not below n and is drawn again; FE, 64 zero bytes and 01 become 1, the scalar of the generator.
        let parameters = Self.provider.parameters(of: .nistP521)
        let ones = [UInt8](repeating: 0xFF, count: 66)
        let one = [0xFE] + [UInt8](repeating: 0, count: 64) + [0x01]
        let scalars = RandomScalarGenerator(generator: FixedRandomNumberGenerator(ones + one), provider: Self.provider)
        let scalar = try scalars.drawScalar(on: .nistP521)
        let point = try Self.provider.multiply(Self.provider.generator(of: .nistP521), by: scalar)

        #expect(parameters.order.count == 66)
        #expect(parameters.order[0] == 0x01)
        #expect(try Self.provider.encode(point) == parameters.generator)
        #expect(scalars.generator.drawn == 132)
    }

    /// Whether `result` is an established run; closes its channel.
    private static func isEstablished(_ result: consuming PACEResult) -> Bool {
        switch consume result {
        case .established(let channel, _):
            channel.close()
            return true
        case .failed:
            return false
        }
    }

    /// The ICAO example's run on `transport` with the keys from `generator`.
    private static func run(
        _ transport: any CardTransport,
        using generator: inout FixedRandomNumberGenerator
    ) async throws -> PACEResult {
        var information = ascii(Example.mrzInformation)

        return try await PACETerminal(provider: makeTestCryptoProvider()).establish(
            transport: transport,
            cardAccess: CardAccess(encoded: CardAccessMother.cardAccess(IcaoExamples.paceInfoEcdhGm)),
            parameters: PACEParameters(protocol: .ecdhGMAES128, domainParameterID: 13),
            password: .mrz(MRZ(takingOverInformation: &information)),
            using: &generator
        )
    }

    /// The exchanges of ICAO 9303-11, Appendix G.1, with `84` in MSE:Set AT.
    private static func icaoExchanges() -> [Exchange] {
        [
            .respond(command: Example.mseSetAtWithDomainParameterReference, response: hex("90 00")),
            .respond(command: Example.encryptedNonce, response: Example.encryptedNonceResponse),
            .respond(command: Example.mapNonce, response: Example.mapNonceResponse),
            .respond(command: Example.keyAgreement, response: Example.keyAgreementResponse),
            .respond(command: Example.mutualAuthentication, response: Example.mutualAuthenticationResponse)
        ]
    }
}
