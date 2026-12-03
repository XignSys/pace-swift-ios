import Testing

@testable import PACE

/// The command APDU cases of ISO/IEC 7816-4, section 5.1, with the vectors of ICAO Doc 9303 Parts 10 and 11 and the BSI
/// EAC2 Worked Example v1.02.
@Suite("CommandAPDU")
struct CommandAPDUTests {
    @Test("parses a command without length fields")
    func parsesACommandWithoutLengthFields() throws {
        // ICAO 9303-10, Table 1: Lc, data and Le absent (case 1).
        let apdu = try CommandAPDU(encoded: IcaoExamples.selectMasterFile)

        #expect([apdu.cla, apdu.ins, apdu.p1, apdu.p2] == [0x00, 0xA4, 0x00, 0x0C])
        #expect(apdu.nc == 0)
        #expect(apdu.ne == CommandAPDU.noResponseData)
        #expect(apdu.lengthForm == .short)
        #expect(apdu.encode() == IcaoExamples.selectMasterFile)
    }

    @Test("parses a short command with Le only")
    func parsesAShortCommandWithLeOnly() throws {
        // ICAO 9303-11, Appendix D.4: READ BINARY with Le 12 (case 2).
        let apdu = try CommandAPDU(encoded: IcaoExamples.readBinaryFromOffset4)

        #expect(apdu.nc == 0)
        #expect(apdu.ne == 0x12)
        #expect(apdu.lengthForm == .short)
        #expect(apdu.encode() == IcaoExamples.readBinaryFromOffset4)
    }

    @Test(
        "parses short commands with data",
        arguments: [IcaoExamples.selectEfCom, IcaoExamples.mseSetAtEcdh, WorkedExample.mseSetAt]
    )
    func parsesShortCommandsWithData(encoded: [UInt8]) throws {
        // ICAO 9303-11, Appendix D.4 (SELECT) and G.1 (MSE:Set AT); Worked Example section 3.1 (MSE:Set AT): case 3.
        let apdu = try CommandAPDU(encoded: encoded)

        #expect(apdu.data == Array(encoded[5...]))
        #expect(apdu.ne == CommandAPDU.noResponseData)
        #expect(apdu.lengthForm == .short)
        #expect(apdu.encode() == encoded)
    }

    @Test(
        "parses short commands with data and Le",
        arguments: [IcaoExamples.readBinaryProtected, WorkedExample.generalAuthenticateGetNonce]
    )
    func parsesShortCommandsWithDataAndLe(encoded: [UInt8]) throws {
        // ICAO 9303-11, Appendix D.4 (protected READ BINARY) and Worked Example section 3.2 (General Authenticate with
        // command chaining): case 4, Le 00 for 256.
        let apdu = try CommandAPDU(encoded: encoded)

        #expect(apdu.data == Array(encoded[5..<encoded.count - 1]))
        #expect(apdu.ne == 256)
        #expect(apdu.lengthForm == .short)
        #expect(apdu.encode() == encoded)
    }

    @Test("keeps the chaining bit of the class byte")
    func keepsTheChainingBit() throws {
        #expect(try CommandAPDU(encoded: WorkedExample.generalAuthenticateGetNonce).cla == 0x10)
    }

    @Test("parses an extended command without Le")
    func parsesAnExtendedCommandWithoutLe() throws {
        // Worked Example section 4.2, PSO:Verify Certificate, plain: 00 marker, Lc 01 66 (case 3, extended).
        let apdu = try CommandAPDU(encoded: WorkedExample.psoVerifyCertificatePlain)

        #expect(apdu.nc == 0x166)
        #expect(apdu.ne == CommandAPDU.noResponseData)
        #expect(apdu.lengthForm == .extended)
        #expect(apdu.encode() == WorkedExample.psoVerifyCertificatePlain)
    }

    @Test("parses an extended command with Le")
    func parsesAnExtendedCommandWithLe() throws {
        // Worked Example section 4.2, PSO:Verify Certificate, protected: Lc 01 7F and Le 00 00 for 65 536 (case 4,
        // extended); ICAO 9303-11, Figure 5: '00 00' for extended length.
        let apdu = try CommandAPDU(encoded: WorkedExample.psoVerifyCertificateProtected)

        #expect(apdu.cla == 0x0C)
        #expect(apdu.nc == 0x17F)
        #expect(apdu.ne == 65_536)
        #expect(apdu.lengthForm == .extended)
        #expect(apdu.encode() == WorkedExample.psoVerifyCertificateProtected)
    }

    @Test(
        "parses an extended command with Le only",
        arguments: [("00 B0 00 00 00 01 00", 256), ("00 B0 00 00 00 00 00", 65_536)]
    )
    func parsesAnExtendedCommandWithLeOnly(encoded: String, ne: Int) throws {
        // ISO/IEC 7816-4, section 5.1 (case 2, extended: 00 marker and two Le bytes, 00 00 for 65 536). No published
        // vector covers this case; the expected values follow the rule for the extended Le field of case 4.
        let apdu = try CommandAPDU(encoded: hex(encoded))

        #expect(apdu.nc == 0)
        #expect(apdu.ne == ne)
        #expect(apdu.lengthForm == .extended)
        #expect(apdu.encode() == hex(encoded))
    }

    @Test(
        "refuses malformed commands",
        arguments: [
            ("00 A4 02", CommandAPDU.FormatError.noHeader),
            // Short Lc longer or shorter than the data.
            ("00 A4 02 0C 03 01 1E", .lcMismatch),
            ("00 A4 02 0C 01 01 1E 00 00", .lcMismatch),
            // Extended: marker without both length bytes.
            ("00 B0 00 00 00 01", .incompleteExtendedLength),
            // Extended Lc of zero.
            ("00 2A 00 BE 00 00 00 01", .zeroLc),
            // Extended Lc longer or shorter than the data.
            ("00 2A 00 BE 00 00 03 01 02", .lcMismatch),
            ("00 2A 00 BE 00 00 01 01 02", .lcMismatch)
        ]
    )
    func refusesMalformedCommands(encoded: String, error: CommandAPDU.FormatError) {
        #expect(throws: error) {
            try CommandAPDU(encoded: hex(encoded))
        }
    }

    @Test("builds short commands")
    func buildsShortCommands() throws {
        // ICAO 9303-11, Appendix D.4 and G.1.
        let select = try CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x02, p2: 0x0C, data: hex("01 1E"))
        let read = try CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x04, ne: 0x12)
        let protectedRead = try CommandAPDU(
            cla: 0x0C,
            ins: 0xB0,
            p1: 0x00,
            p2: 0x00,
            data: hex("97 01 04 8E 08 ED 67 05 41 7E 96 BA 55"),
            ne: 256
        )

        #expect(select.encode() == IcaoExamples.selectEfCom)
        #expect(read.encode() == IcaoExamples.readBinaryFromOffset4)
        #expect(protectedRead.encode() == IcaoExamples.readBinaryProtected)
        #expect(try CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x00, p2: 0x0C).encode() == IcaoExamples.selectMasterFile)
    }

    @Test("builds extended commands")
    func buildsExtendedCommands() throws {
        // Worked Example section 4.2.
        let plain = WorkedExample.psoVerifyCertificatePlain
        let protected = WorkedExample.psoVerifyCertificateProtected
        let builtPlain = try CommandAPDU(
            cla: 0x00,
            ins: 0x2A,
            p1: 0x00,
            p2: 0xBE,
            data: Array(plain[7...]),
            lengthForm: .extended
        )
        let builtProtected = try CommandAPDU(
            cla: 0x0C,
            ins: 0x2A,
            p1: 0x00,
            p2: 0xBE,
            data: Array(protected[7..<protected.count - 2]),
            ne: 65_536,
            lengthForm: .extended
        )

        #expect(builtPlain.encode() == plain)
        #expect(builtProtected.encode() == protected)
    }

    @Test("keeps the extended form of a small command")
    func keepsTheExtendedFormOfASmallCommand() throws {
        // The form is the caller's choice (TR-03110 Part 3, B.12.2); a command that would fit short stays extended.
        let apdu = try CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00, ne: 4, lengthForm: .extended)

        #expect(apdu.encode() == hex("00 B0 00 00 00 00 04"))
        #expect(try CommandAPDU(encoded: apdu.encode()).lengthForm == .extended)
    }

    @Test("refuses commands that do not fit the length form")
    func refusesCommandsThatDoNotFitTheLengthForm() {
        #expect(throws: CommandAPDU.FormatError.dataTooLong) {
            try CommandAPDU(cla: 0x00, ins: 0xD6, p1: 0x00, p2: 0x00, data: [UInt8](repeating: 0, count: 256))
        }
        #expect(throws: CommandAPDU.FormatError.neOutOfRange) {
            try CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00, ne: 257)
        }
        #expect(throws: CommandAPDU.FormatError.neOutOfRange) {
            try CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00, ne: -1)
        }
        #expect(throws: CommandAPDU.FormatError.neOutOfRange) {
            try CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00, ne: 65_537, lengthForm: .extended)
        }
    }

    @Test("refuses the extended form for a command without length fields")
    func refusesTheExtendedFormWithoutLengthFields() {
        #expect(throws: CommandAPDU.FormatError.extendedFormWithoutLengthFields) {
            try CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x00, p2: 0x0C, lengthForm: .extended)
        }
    }

    @Test("shows no data in its description, debug description or mirror")
    func showsNoData() throws {
        let apdu = try CommandAPDU(encoded: IcaoExamples.selectEfCom)
        let expected = "CommandAPDU(header=00A4020C, nc=2, ne=0, short)"

        #expect(apdu.description == expected)
        #expect(String(reflecting: apdu) == expected)
        #expect(Set(Mirror(reflecting: apdu).children.map(\.label)) == ["header", "nc", "ne", "lengthForm"])
    }
}
