import PACECrypto
import Testing

@testable import PACE

/// The card's side of PACE with ECDH, Generic Mapping or Chip Authentication Mapping and AES (TR-03110 Part 3, A.2.3,
/// A.2.4, A.3, B.1, B.11 and D.3.3; ICAO 9303-11, sections 4.4 and 4.4.3.5), written apart from the library's code: its
/// own data objects, key derivation, mapping, tokens and Chip Authentication Data, on the crypto interface's primitives.
///
/// With Chip Authentication Mapping, ICAO 9303-11 section 4.4.3.5.1 has the chip compute `CA_IC = SK_IC^-1 * SK_Map,IC
/// mod n`. The crypto interface has no arithmetic modulo `n`, so the card chooses `CA_IC` and `SK_IC` instead and uses
/// `SK_Map,IC = CA_IC * SK_IC mod n` only through points: `PK_Map,IC = [CA_IC]([SK_IC]G)` and `H = [CA_IC]([SK_IC]
/// PK_Map,PCD)`. The equation of section 4.4.3.5.2 holds all the same.
///
/// The card answers MSE:Set AT and the four General Authenticate steps, then every command with Secure Messaging and
/// the new session keys. Given the Secure Messaging of an earlier run, it expects every command of PACE protected with
/// those keys and switches to the new keys after the last response (TR-03110 Part 3, F.5). Test code only.
actor SimulatedPACECard: CardTransport {
    /// What the card runs.
    struct Variant: Sendable {
        /// The value of the object identifier of the protocol.
        let protocolOID: [UInt8]

        /// The standardized domain parameter ID.
        let parameterID: UInt8

        /// The curve of the domain parameters.
        let curve: Curve

        /// The hash function of the key derivation.
        let hash: HashAlgorithm

        /// The length of the AES keys in bytes.
        let keyLength: Int

        /// Whether the protocol is Chip Authentication Mapping: `id-PACE-ECDH-CAM` is `{id-PACE 6}`.
        var isChipAuthenticationMapping: Bool {
            protocolOID.count == 10 && protocolOID[8] == 0x06
        }
    }

    /// The data the card returns to every command after PACE.
    static let responseData: [UInt8] = Array(1...20)

    private static let block = 16
    private static let tokenLength = 8
    private static let passwordKeyCounter: UInt8 = 3
    private static let encryptionKeyCounter: UInt8 = 1
    private static let macKeyCounter: UInt8 = 2
    private static let noError: UInt16 = 0x9000
    private static let wrongData: UInt16 = 0x6A80
    private static let secureMessagingCLA: UInt8 = 0x0C

    /// The cryptographic primitives.
    private let provider: any CryptoProvider

    /// The variant.
    private let variant: Variant

    /// `f(pi)`, the encoded password.
    private let password: [UInt8]

    /// The password reference of MSE:Set AT.
    private let passwordReference: UInt8

    /// The length of the nonce in bytes.
    private let nonceLength: Int

    /// Secure Messaging, with the keys of an earlier run during PACE and with the new keys after it.
    private var secureMessaging: SimulatedSecureMessagingCard?

    /// The number of the next step: 0 for MSE:Set AT, 1 to 4 for General Authenticate, 5 after PACE.
    private var step = 0

    /// The nonce `s`.
    private var nonce: [UInt8] = []

    /// The mapped generator, encoded.
    private var mappedGenerator: [UInt8] = []

    /// The card's ephemeral public key, encoded.
    private var chipPublicKey: [UInt8] = []

    /// The terminal's ephemeral public key, encoded.
    private var terminalPublicKey: [UInt8] = []

    /// The shared secret `K`.
    private var sharedSecret: [UInt8] = []

    /// Whether the new session keys take over after the next response.
    private var newKeysPending = false

    /// `SK_IC`, the chip's static private key: as many bytes as the order, the first zero so that the value is below
    /// the order.
    private let staticPrivateKey: [UInt8]

    /// `CA_IC`, the Chip Authentication Data: as many bytes as the order, the first zero so that the value is below the
    /// order.
    private let chipAuthenticationData: [UInt8]

    /// `PK_IC`, the chip's static public key, once step 2 has run with Chip Authentication Mapping.
    private(set) var staticPublicKey: [UInt8] = []

    /// The commands received, as sent.
    private(set) var commands: [[UInt8]] = []

    /// Whether PACE has succeeded on the card's side.
    var isEstablished: Bool {
        step > 4
    }

    /// A card for `variant` with the encoded password `password` and a nonce of `nonceLength` bytes; `earlierRun` is
    /// the card's Secure Messaging of an earlier run, if this run goes through its channel.
    init(
        provider: any CryptoProvider,
        variant: Variant,
        password: [UInt8],
        passwordReference: UInt8,
        nonceLength: Int,
        earlierRun: SimulatedSecureMessagingCard? = nil
    ) {
        self.provider = provider
        self.variant = variant
        self.password = password
        self.passwordReference = passwordReference
        self.nonceLength = nonceLength
        secureMessaging = earlierRun

        let orderLength = provider.parameters(of: variant.curve).orderByteCount

        staticPrivateKey = [0] + (1..<orderLength).map { _ in UInt8.random(in: 1...UInt8.max) }
        chipAuthenticationData = [0] + (1..<orderLength).map { _ in UInt8.random(in: 1...UInt8.max) }
    }

    func transceive(_ command: [UInt8]) async throws -> [UInt8] {
        commands.append(command)

        guard var sm = secureMessaging else {
            let (data, statusWord) = try answer(header: Array(command.prefix(4)), data: Self.shortData(command))

            try switchKeysAfterPACE()

            return data + [UInt8(statusWord >> 8), UInt8(statusWord & 0xFF)]
        }

        let received = try sm.receive(command)

        if received.extended {
            Issue.record("A protected command uses extended length.")
        }

        let header = [received.header[0] & ~Self.secureMessagingCLA] + received.header.dropFirst()
        let (data, statusWord) = try answer(header: header, data: received.data)
        // F.5: the last response of PACE is still protected with the keys of the earlier run.
        let response = try sm.respond(data: data, statusWord: statusWord)

        secureMessaging = sm
        try switchKeysAfterPACE()

        return response
    }

    /// Secure Messaging with the new session keys and the send sequence counter 0, once PACE has succeeded (F.5).
    private func switchKeysAfterPACE() throws {
        guard newKeysPending else {
            return
        }

        newKeysPending = false
        secureMessaging = SimulatedSecureMessagingCard(
            provider: provider,
            encryptionKey: try kdf(sharedSecret, Self.encryptionKeyCounter),
            macKey: try kdf(sharedSecret, Self.macKeyCounter),
            ssc: 0
        )
    }

    private func answer(header: [UInt8], data: [UInt8]) throws -> (data: [UInt8], statusWord: UInt16) {
        switch step {
        case 0:
            let expected =
                Self.tlv(0x80, variant.protocolOID) + Self.tlv(0x83, [passwordReference])
                + Self.tlv(0x84, [variant.parameterID])

            guard header == [0x00, 0x22, 0xC1, 0xA4], data == expected else {
                Issue.record("MSE:Set AT differs from TR-03110 Part 3, B.1.")
                return ([], Self.wrongData)
            }

            step = 1

            return ([], Self.noError)
        case 1...4:
            guard header == [step == 4 ? 0x00 : 0x10, 0x86, 0x00, 0x00], data.first == 0x7C else {
                Issue.record("General Authenticate step \(step) has the wrong header or data.")
                return ([], Self.wrongData)
            }

            let objects = Self.value(data)
            let current = step

            step += 1

            return (Self.tlv(0x7C, try generalAuthenticate(current, objects)), Self.noError)
        default:
            return (Self.responseData, Self.noError)
        }
    }

    /// The response data objects of General Authenticate step `step` to the command data objects `objects`.
    private func generalAuthenticate(_ step: Int, _ objects: [UInt8]) throws -> [UInt8] {
        let curve = variant.curve

        switch step {
        case 1:
            // A.3.3: z = E(K_pi, s), CBC with IV 0.
            #expect(objects.isEmpty)
            nonce = (0..<nonceLength).map { _ in UInt8.random(in: 0...UInt8.max) }

            let passwordKey = try provider.aesKey(SecretBytes(copying: kdf(password, Self.passwordKeyCounter)))

            return Self.tlv(
                0x80,
                try provider.encryptCBC(nonce, iv: [UInt8](repeating: 0, count: Self.block), key: passwordKey)
            )
        case 2:
            // Generic Mapping (A.3.4.1, ICAO 9303-11 section 4.4.3.3.1): G~ = s * G + H, H = SK_IC,map * PK_PCD,map.
            let terminalMappingKey = try provider.decodePoint(Self.only(0x81, objects), on: curve)
            let generator = try provider.generator(of: curve)
            let chipMappingKey: ECPoint
            let h: ECPoint

            if variant.isChipAuthenticationMapping {
                // SK_Map,IC = CA_IC * SK_IC mod n, applied in two multiplications (see the type's description).
                let staticKey = try provider.scalar(from: SecretBytes(copying: staticPrivateKey), on: curve)
                let data = try provider.scalar(from: SecretBytes(copying: chipAuthenticationData), on: curve)
                let staticPublicKey = try provider.multiply(generator, by: staticKey)

                self.staticPublicKey = try provider.encode(staticPublicKey)
                chipMappingKey = try provider.multiply(staticPublicKey, by: data)
                h = try provider.multiply(provider.multiply(terminalMappingKey, by: staticKey), by: data)
            } else {
                let mappingScalar = try provider.randomScalar(on: curve)

                chipMappingKey = try provider.multiply(generator, by: mappingScalar)
                h = try provider.multiply(terminalMappingKey, by: mappingScalar)
            }

            let s = try provider.scalar(from: SecretBytes(copying: nonce), on: curve)

            mappedGenerator = try provider.encode(try provider.add(try provider.multiply(generator, by: s), h))

            return Self.tlv(0x82, try provider.encode(chipMappingKey))
        case 3:
            // Key agreement on G~; K is the x-coordinate (A.2.2, TR-03111 ECKA).
            terminalPublicKey = Self.only(0x83, objects)

            let terminalKey = try provider.decodePoint(terminalPublicKey, on: curve)
            let scalar = try provider.randomScalar(on: curve)
            let chipKey = try provider.multiply(try provider.decodePoint(mappedGenerator, on: curve), by: scalar)
            let secret = try provider.sharedSecret(scalar, terminalKey)

            chipPublicKey = try provider.encode(chipKey)
            sharedSecret = unsafe secret.withUnsafeBytes { unsafe [UInt8]($0) }

            #expect(chipPublicKey != terminalPublicKey)

            return Self.tlv(0x84, chipPublicKey)
        default:
            // A.2.4: T_PCD = MAC(K_MAC, PK_IC), T_IC = MAC(K_MAC, PK_PCD), over the public key data objects (D.3.3).
            let macKey = try kdf(sharedSecret, Self.macKeyCounter)
            let expected = try token(macKey, chipPublicKey)

            #expect(Self.only(0x85, objects) == expected, "the terminal's authentication token")
            newKeysPending = true

            let chipToken = Self.tlv(0x86, try token(macKey, terminalPublicKey))

            guard variant.isChipAuthenticationMapping else {
                return chipToken
            }

            return chipToken + Self.tlv(0x8A, try encryptedChipAuthenticationData())
        }
    }

    /// `A_IC = E(KS_Enc, CA_IC)` (ICAO 9303-11, sections 4.4.3.5.1, 4.4.3.5.3 and 4.4.3.5.4): AES-CBC with the IV
    /// `E(KS_Enc, -1)` over `CA_IC` with the byte `80` and zero bytes up to a whole block.
    private func encryptedChipAuthenticationData() throws -> [UInt8] {
        let key = try provider.aesKey(SecretBytes(copying: kdf(sharedSecret, Self.encryptionKeyCounter)))
        let iv = try provider.encryptBlock([UInt8](repeating: 0xFF, count: Self.block), key: key)
        var padded = chipAuthenticationData + [0x80]

        padded += [UInt8](repeating: 0, count: (Self.block - padded.count % Self.block) % Self.block)

        return try provider.encryptCBC(padded, iv: iv, key: key)
    }

    /// `KDF(secret, counter)` (A.2.3): the first `keyLength` bytes of `H(secret || counter)`.
    private func kdf(_ secret: [UInt8], _ counter: UInt8) throws -> [UInt8] {
        let hash = try provider.hash(variant.hash, of: SecretBytes(copying: secret + [0, 0, 0, counter]))

        return Array((unsafe hash.withUnsafeBytes { unsafe [UInt8]($0) }).prefix(variant.keyLength))
    }

    /// The authentication token over the public key data object `7F49` with the protocol and `point` (D.3.3).
    private func token(_ macKey: [UInt8], _ point: [UInt8]) throws -> [UInt8] {
        let publicKey = Self.tlv(0x06, variant.protocolOID) + Self.tlv(0x86, point)
        let input = [0x7F] + Self.tlv(0x49, publicKey)

        return Array(
            try provider.cmac(input, key: provider.aesKey(SecretBytes(copying: macKey))).prefix(Self.tokenLength)
        )
    }

    /// The data of a short command; records an issue for any other length form.
    private static func shortData(_ command: [UInt8]) -> [UInt8] {
        guard command.count > 5, command[4] != 0, (0...1).contains(command.count - 5 - Int(command[4])) else {
            Issue.record("A command of PACE is not a short command with data.")
            return []
        }

        return Array(command[5..<(5 + Int(command[4]))])
    }

    /// The value of the only data object in `objects`, which must have `tag`.
    private static func only(_ tag: UInt8, _ objects: [UInt8]) -> [UInt8] {
        #expect(objects.first == tag, "the data object \(tag)")
        #expect(tlv(tag, value(objects)) == objects, "one data object")

        return value(objects)
    }

    /// The value of the data object with a one-byte tag at the start of `bytes`.
    private static func value(_ bytes: [UInt8]) -> [UInt8] {
        switch bytes[1] {
        case 0..<0x80:
            Array(bytes[2..<(2 + Int(bytes[1]))])
        default:
            Array(bytes[3..<(3 + Int(bytes[2]))])
        }
    }

    /// A data object with a one-byte `tag` and a value of at most 255 bytes.
    private static func tlv(_ tag: UInt8, _ value: [UInt8]) -> [UInt8] {
        [tag] + (value.count < 0x80 ? [UInt8(value.count)] : [0x81, UInt8(value.count)]) + value
    }
}
