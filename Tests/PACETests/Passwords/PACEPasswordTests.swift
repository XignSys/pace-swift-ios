import PACECrypto
import Testing

@testable import PACE

/// The CAN, PIN and PUK: their rules and errors, the password references, ownership and wiping.
@Suite("PACEPassword")
struct PACEPasswordTests {
    /// ICAO 9303-11, Appendix D.2, TD1 MRZ with a nine-character document number.
    private static let icaoMRZInformation = "L898902C<369080619406236"

    @Test("takes over the array of a valid CAN")
    func takesOverTheArrayOfAValidCAN() throws {
        var characters = ascii("123456")
        let can = try CAN(takingOver: &characters)

        #expect(characters == [0, 0, 0, 0, 0, 0])
        #expect(text(can.bytes) == "123456")
    }

    @Test("takes over a buffer")
    func takesOverABuffer() throws {
        #expect(text(try CAN(SecretBytes(copying: ascii("123456"))).bytes) == "123456")
        #expect(text(try PIN(SecretBytes(copying: ascii("123456"))).bytes) == "123456")
        #expect(text(try PUK(SecretBytes(copying: ascii("1234567890"))).bytes) == "1234567890")
    }

    @Test("uses the password references of MSE:Set AT")
    func usesThePasswordReferences() throws {
        // TR-03110 Part 3, B.14.1, data object 83: 01 MRZ, 02 CAN, 03 PIN, 04 PUK.
        var mrz = ascii(Self.icaoMRZInformation)
        var can = ascii("123456")
        var pin = ascii("123456")
        var puk = ascii("1234567890")

        #expect(PACEPassword.mrz(try MRZ(takingOverInformation: &mrz)).reference == 0x01)
        #expect(PACEPassword.can(try CAN(takingOver: &can)).reference == 0x02)
        #expect(PACEPassword.pin(try PIN(takingOver: &pin)).reference == 0x03)
        #expect(PACEPassword.puk(try PUK(takingOver: &puk)).reference == 0x04)
    }

    @Test(
        "refuses a CAN with a character other than a digit",
        arguments: ["12345A", "12 456", "12345\u{9}", "-12345", "\u{FF11}\u{FF12}\u{FF13}"]
    )
    func refusesACANWithAnotherCharacter(value: String) {
        // ICAO 9303-5, section 3.2.3: the CAN consists solely of numerals, 0 to 9.
        var characters = ascii(value)

        #expect(throws: CAN.InputError.invalidCharacter) {
            _ = try CAN(takingOver: &characters)
        }
        #expect(characters.allSatisfy { $0 == 0 })
    }

    @Test("accepts a CAN of any length", arguments: ["1", "12345", "1234567", "12345678"])
    func acceptsACANOfAnyLength(value: String) throws {
        // TR-03110 Part 1, section 2.3: a short password, static, semi-static or dynamic, without a length. Six digits
        // on passports (ICAO 9303-4, section 4.1.1.2) and TD1 documents (ICAO 9303-5, section 3.2.3) only.
        var characters = ascii(value)

        #expect(text(try CAN(takingOver: &characters).bytes) == value)
    }

    @Test("refuses empty passwords")
    func refusesEmptyPasswords() {
        var empty: [UInt8] = []

        #expect(throws: CAN.InputError.empty) {
            _ = try CAN(takingOver: &empty)
        }
        #expect(throws: PIN.InputError.empty) {
            _ = try PIN(takingOver: &empty)
        }
        #expect(throws: PUK.InputError.empty) {
            _ = try PUK(takingOver: &empty)
        }
    }

    @Test("accepts every assigned ISO/IEC 8859-1 character in a PIN or PUK")
    func acceptsEveryAssignedCharacter() throws {
        // TR-03110 Part 3, D.2.1.4: the boundaries of the assigned codes 0x20 to 0x7E and 0xA0 to 0xFF.
        let value: [UInt8] = [0x20, 0x7E, 0xA0, 0xFF, 0xE4]
        var pin = value
        var puk = value

        #expect(bytes(try PIN(takingOver: &pin).bytes) == value)
        #expect(bytes(try PUK(takingOver: &puk).bytes) == value)
    }

    @Test(
        "refuses unassigned codes in a PIN or PUK",
        arguments: [UInt8(0x00), 0x1F, 0x7F, 0x9F]
    )
    func refusesUnassignedCodes(code: UInt8) {
        // TR-03110 Part 3, D.2.1.4: 0x00 to 0x1F and 0x7F to 0x9F MUST NOT be used.
        var pin = ascii("12345") + [code]
        var puk = ascii("12345") + [code]

        #expect(throws: PIN.InputError.invalidCharacter) {
            _ = try PIN(takingOver: &pin)
        }
        #expect(throws: PUK.InputError.invalidCharacter) {
            _ = try PUK(takingOver: &puk)
        }
        #expect(pin.allSatisfy { $0 == 0 })
        #expect(puk.allSatisfy { $0 == 0 })
    }

    @Test("wipes a password of every kind")
    func wipesAPasswordOfEveryKind() throws {
        var mrz = ascii(Self.icaoMRZInformation)
        var can = ascii("123456")
        var pin = ascii("123456")
        var puk = ascii("1234567890")

        PACEPassword.mrz(try MRZ(takingOverInformation: &mrz)).wipe()
        PACEPassword.can(try CAN(takingOver: &can)).wipe()
        PACEPassword.pin(try PIN(takingOver: &pin)).wipe()
        PACEPassword.puk(try PUK(takingOver: &puk)).wipe()

        #expect((mrz + can + pin + puk).allSatisfy { $0 == 0 })
    }

    @Test("describes each error by its rule")
    func describesEachErrorByItsRule() {
        #expect(CAN.InputError.invalidCharacter.description == "The CAN must consist of the digits 0 to 9 only.")
        #expect(PIN.InputError.empty.description == "The PIN must not be empty.")
        #expect(
            PUK.InputError.invalidCharacter.description
                == "The PUK must consist of ISO/IEC 8859-1 characters other than 0x00 to 0x1F and 0x7F to 0x9F."
        )
    }
}

/// The bytes of `secret`, for checking a test's expectation.
func bytes(_ secret: borrowing SecretBytes) -> [UInt8] {
    (0..<secret.count).map { secret.byte(at: $0) }
}

/// The ASCII text of `secret`, for checking a test's expectation.
func text(_ secret: borrowing SecretBytes) -> String {
    String(decoding: bytes(secret), as: UTF8.self)
}
