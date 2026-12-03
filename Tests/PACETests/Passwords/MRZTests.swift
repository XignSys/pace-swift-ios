import PACECrypto
import Testing

@testable import PACE

/// The MRZ password: its fields, the check digits and the MRZ information.
@Suite("MRZ")
struct MRZTests {
    private typealias DocumentNumber = MRZ.DocumentNumber
    private typealias Date = MRZ.Date

    @Test("builds the MRZ information of ICAO Appendix D.2")
    func buildsTheMRZInformationOfAppendixD2() throws {
        // ICAO 9303-11, Appendix D.2, TD1 MRZ, document number 9 characters: L898902C< 3, 690806 1, 940623 6.
        let mrz = try MRZ(
            documentNumber: number("L898902C"),
            dateOfBirth: Date(year: 1969, month: 8, day: 6),
            dateOfExpiry: Date(year: 1994, month: 6, day: 23)
        )

        #expect(text(mrz.information) == "L898902C<369080619406236")
    }

    @Test("uses a long document number whole")
    func usesALongDocumentNumberWhole() throws {
        // ICAO 9303-11, Appendix D.2, TD1 MRZ, document number exceeds 9 characters: D23145890734 9, 340712 7,
        // 950712 2; the complete number, without the filler of the zone (note to Table 14).
        let mrz = try MRZ(
            documentNumber: number("D23145890734"),
            dateOfBirth: date("340712"),
            dateOfExpiry: date("950712")
        )

        #expect(text(mrz.information) == "D23145890734934071279507122")
    }

    @Test("computes the check digits of ICAO Part 3, Appendix A")
    func computesTheCheckDigitsOfPart3AppendixA() throws {
        // ICAO 9303-3, Appendix A: example 1, 520727 gives 3; example 2, AB2134<<< gives 5. The date of expiry 940623
        // with check digit 6 is from ICAO 9303-11, Appendix D.2.
        let mrz = try MRZ(documentNumber: number("AB2134"), dateOfBirth: date("520727"), dateOfExpiry: date("940623"))

        #expect(text(mrz.information) == "AB2134<<<552072739406236")
    }

    @Test("computes the check digits of the TD1 example of ICAO Part 3")
    func computesTheCheckDigitsOfTheTD1Example() throws {
        // ICAO 9303-3, Appendix A, example 4: upper line I<YTOD231458907..., middle line 3407127M9507122...
        let mrz = try MRZ(
            documentNumber: number("D23145890"),
            dateOfBirth: Date(year: 1934, month: 7, day: 12),
            dateOfExpiry: Date(year: 1995, month: 7, day: 12)
        )

        #expect(text(mrz.information) == "D23145890734071279507122")
    }

    @Test(
        "reads the MRZ information from the lower line of TD3 and TD2",
        arguments: [
            // ICAO 9303-4, Appendix A, Figure A-1 (TD3), lower line.
            ("L898902C36UTO7408122F3404159ZE184226B<<<<<16", "L898902C3", "740812", "340415"),
            // ICAO 9303-6, Appendix A, Figure A-1 (TD2), lower line.
            ("D231458907UTO7408122F1204159<<<<<<<6", "D23145890", "740812", "120415")
        ]
    )
    func readsTheLowerLine(line: String, documentNumber: String, birth: String, expiry: String) throws {
        // ICAO 9303-4 and ICAO 9303-6, section 4.2.4: characters 1 to 10, 14 to 20 and 22 to 28 of the lower line.
        let characters = ascii(line)
        var information = Array(characters[0..<10] + characters[13..<20] + characters[21..<28])
        let expected = String(decoding: information, as: UTF8.self)
        let fromZone = try MRZ(takingOverInformation: &information)
        let fromFields = try MRZ(
            documentNumber: number(documentNumber),
            dateOfBirth: date(birth),
            dateOfExpiry: date(expiry)
        )

        #expect(text(fromZone.information) == expected)
        #expect(text(fromFields.information) == expected)
    }

    @Test("converts lower-case letters of the document number")
    func convertsLowerCaseLetters() throws {
        let mrz = try MRZ(documentNumber: number("l898902c"), dateOfBirth: date("690806"), dateOfExpiry: date("940623"))

        #expect(text(mrz.information) == "L898902C<369080619406236")
    }

    @Test("accepts unknown parts of the date of birth")
    func acceptsUnknownPartsOfTheDateOfBirth() throws {
        // ICAO 9303-3, section 4.8: unknown parts of the date of birth are fillers; section 4.9: the filler counts as
        // zero, so 6908<< gives 6*7 + 9*3 + 0*1 + 8*7 = 125, check digit 5, and <<<<<< gives 0.
        let unknownDay = try MRZ(
            documentNumber: number("L898902C"),
            dateOfBirth: date("6908<<"),
            dateOfExpiry: date("940623")
        )
        let unknownDate = try MRZ(
            documentNumber: number("L898902C"),
            dateOfBirth: date("<<<<<<"),
            dateOfExpiry: date("940623")
        )

        #expect(text(unknownDay.information) == "L898902C<36908<<59406236")
        #expect(text(unknownDate.information) == "L898902C<3<<<<<<09406236")
    }

    @Test("refuses unknown parts of the date of expiry")
    func refusesUnknownPartsOfTheDateOfExpiry() {
        // ICAO 9303-3, section 4.8: fillers only for an unknown date of birth.
        #expect(throws: MRZ.InputError.incompleteDateOfExpiry) {
            _ = try MRZ(
                documentNumber: try number("L898902C"),
                dateOfBirth: try date("690806"),
                dateOfExpiry: try date("9406<<")
            )
        }
    }

    @Test(
        "refuses an invalid document number",
        arguments: [
            ("", MRZ.DocumentNumberInputError.empty),
            ("<L898902", .startsWithFiller),
            ("L8989-02C", .invalidCharacter),
            ("L898 902C", .invalidCharacter),
            ("\u{C4}898902C", .invalidCharacter)
        ]
    )
    fileprivate func refusesAnInvalidDocumentNumber(value: String, error: DocumentNumberError) {
        // ICAO 9303-3, section 4.3 and Figure 4 (characters), section 4.10 (data starts at the left).
        var characters = ascii(value)

        #expect(throws: error) {
            _ = try DocumentNumber(takingOver: &characters)
        }
        #expect(characters.allSatisfy { $0 == 0 })
    }

    @Test(
        "refuses an invalid date",
        arguments: [
            ("52072", MRZ.DateInputError.wrongLength),
            ("5207270", .wrongLength),
            ("521327", .monthOutOfRange),
            ("520700", .dayOutOfRange),
            ("520732", .dayOutOfRange),
            ("520431", .dayOutOfRange),
            ("010229", .dayOutOfRange),
            ("5<0727", .invalidPart),
            ("52A727", .invalidPart),
            ("<<1332", .monthOutOfRange)
        ]
    )
    fileprivate func refusesAnInvalidDate(value: String, error: DateError) {
        // ICAO 9303-3, section 4.8: YYMMDD, unknown parts of a date of birth as fillers.
        var characters = ascii(value)

        #expect(throws: error) {
            _ = try Date(takingOver: &characters)
        }
        #expect(characters.allSatisfy { $0 == 0 })
    }

    @Test("accepts the last days of a month", arguments: ["040229", "000229", "<<0229", "69<<31", "520731"])
    func acceptsTheLastDaysOfAMonth(value: String) throws {
        // Two-digit years read as 2000 to 2099: 29 February when YY is divisible by 4; with an unknown year or month
        // the longest possible month.
        #expect(text(try date(value).bytes) == value)
    }

    @Test("checks a calendar date with its full year")
    func checksACalendarDateWithItsFullYear() throws {
        #expect(throws: MRZ.DateInputError.dayOutOfRange) {
            _ = try Date(year: 1900, month: 2, day: 29)
        }
        #expect(throws: MRZ.DateInputError.monthOutOfRange) {
            _ = try Date(year: 1952, month: 13, day: 1)
        }
        #expect(throws: MRZ.DateInputError.monthOutOfRange) {
            _ = try Date(year: 1952, month: 0, day: 1)
        }
        #expect(throws: MRZ.DateInputError.yearOutOfRange) {
            _ = try Date(year: 10000, month: 1, day: 1)
        }
        #expect(throws: MRZ.DateInputError.yearOutOfRange) {
            _ = try Date(year: -1, month: 1, day: 1)
        }

        let leapDay = try MRZ(
            documentNumber: number("L898902C"),
            dateOfBirth: Date(year: 2000, month: 2, day: 29),
            dateOfExpiry: Date(year: 1994, month: 6, day: 23)
        )

        #expect(text(leapDay.information).hasPrefix("L898902C<3000229"))
    }

    @Test("takes over the fields as secrets")
    func takesOverTheFieldsAsSecrets() throws {
        var numberBytes = ascii("L898902C")
        var dateBytes = ascii("690806")

        _ = try DocumentNumber(takingOver: &numberBytes)
        _ = try Date(takingOver: &dateBytes)

        #expect((numberBytes + dateBytes).allSatisfy { $0 == 0 })
    }

    @Test("wipes the fields")
    func wipesTheFields() throws {
        try number("L898902C").wipe()
        try date("690806").wipe()
    }

    @Test("takes over the MRZ information as it is")
    func takesOverTheMRZInformationAsItIs() throws {
        var characters = ascii("L898902C<369080619406236")
        let mrz = try MRZ(takingOverInformation: &characters)

        #expect(characters.allSatisfy { $0 == 0 })
        #expect(text(mrz.information) == "L898902C<369080619406236")
    }

    @Test(
        "accepts valid MRZ information",
        arguments: [
            // ICAO 9303-11, Appendix D.2.
            "L898902C<369080619406236",
            "D23145890734934071279507122",
            // ICAO 9303-3, Appendix A, example 4.
            "D23145890734071279507122",
            // Unknown parts of the date of birth, check digits as derived in acceptsUnknownPartsOfTheDateOfBirth.
            "L898902C<36908<<59406236",
            "L898902C<3<<<<<<09406236"
        ]
    )
    func acceptsValidMRZInformation(value: String) throws {
        #expect(text(try MRZ(information: SecretBytes(copying: ascii(value))).information) == value)
    }

    @Test(
        "refuses invalid MRZ information and overwrites it",
        arguments: [
            // Each check digit of ICAO 9303-11, Appendix D.2 changed by one.
            ("L898902C<469080619406236", MRZ.InputError.documentNumberCheckDigit),
            ("L898902C<369080629406236", .dateOfBirthCheckDigit),
            ("L898902C<369080619406237", .dateOfExpiryCheckDigit),
            ("L898902C<<69080619406236", .documentNumberCheckDigit),
            ("L898902C<36908061940623", .informationTooShort),
            ("l898902C<369080619406236", .invalidCharacter),
            ("L898902C<36908061 9406236", .invalidCharacter),
            ("<898902C<369080619406236", .documentNumber(.startsWithFiller)),
            ("L898902C<369130619406236", .dateOfBirth(.monthOutOfRange)),
            ("L898902C<369063119406236", .dateOfBirth(.dayOutOfRange)),
            ("L898902C<36908<619406236", .dateOfBirth(.invalidPart)),
            ("L898902C<369080619413236", .dateOfExpiry(.monthOutOfRange)),
            ("L898902C<369080619406<<7", .incompleteDateOfExpiry)
        ]
    )
    func refusesInvalidMRZInformation(value: String, error: MRZ.InputError) {
        var characters = ascii(value)

        #expect(throws: error) {
            _ = try MRZ(takingOverInformation: &characters)
        }
        #expect(characters.allSatisfy { $0 == 0 })
    }

    @Test(
        "reads the MRZ information from a TD1 zone",
        arguments: [
            // ICAO 9303-11, Appendix D.2, TD1 MRZ, document number 9 characters, with its MRZ information.
            (
                "I<UTOL898902C<3<<<<<<<<<<<<<<<", "6908061F9406236UTO<<<<<<<<<<<1", "ERIKSSON<<ANNA<MARIA<<<<<<<<<<",
                "L898902C<369080619406236"
            ),
            // ICAO 9303-11, Appendix D.2, TD1 MRZ, document number exceeds 9 characters, with its MRZ information.
            (
                "I<UTOD23145890<7349<<<<<<<<<<<", "3407127M9507122UTO<<<<<<<<<<<2", "STEVENSON<<PETER<JOHN<<<<<<<<<",
                "D23145890734934071279507122"
            ),
            // ICAO 9303-5, Appendix A, Figure A-1; characters 6 to 15 of the upper line and 1 to 7 and 9 to 15 of the
            // middle line (section 4.2.4).
            (
                "I<UTOD231458907<<<<<<<<<<<<<<<", "7408122F1204159UTO<<<<<<<<<<<6", "ERIKSSON<<ANNA<MARIA<<<<<<<<<<",
                "D23145890774081221204159"
            )
        ]
    )
    func readsTheMRZInformationFromATD1Zone(zone: (String, String, String, String)) throws {
        // ICAO 9303-5, section 4.2.2: three lines of 30 characters; here without, with LF and with CR LF line breaks,
        // also after the last line.
        let (upper, middle, lower, information) = zone

        for value in [upper + middle + lower, "\(upper)\n\(middle)\n\(lower)", "\(upper)\r\n\(middle)\r\n\(lower)\r\n"]
        {
            var characters = ascii(value)
            let mrz = try MRZ(takingOverZone: &characters)

            #expect(text(mrz.information) == information)
            #expect(characters.allSatisfy { $0 == 0 })
        }
    }

    @Test("ignores the zone outside the MRZ information")
    func ignoresTheZoneOutsideTheMRZInformation() throws {
        // The zone of ICAO 9303-11, Appendix D.2, with the document code, the issuing State, the sex, the nationality,
        // the composite check digit and the names changed, some to characters the zone does not have.
        var characters = ascii(
            "xxxxxL898902C<3<<<<<<<<<<<<<<<" + "6908061x9406236xxx<<<<<<<<<<<9" + "eriksson anna maria           "
        )

        #expect(text(try MRZ(takingOverZone: &characters).information) == "L898902C<369080619406236")
    }

    @Test(
        "refuses what is not a TD1 zone and overwrites it",
        arguments: [
            // ICAO 9303-11, Appendix D.2 (TD1): one character less, one more, a space inside a line, a line break
            // inside a line and before the first line.
            "I<UTOL898902C<3<<<<<<<<<<<<<<<6908061F9406236UTO<<<<<<<<<<<1ERIKSSON<<ANNA<MARIA<<<<<<<<<",
            "I<UTOL898902C<3<<<<<<<<<<<<<<<6908061F9406236UTO<<<<<<<<<<<1ERIKSSON<<ANNA<MARIA<<<<<<<<<<<",
            "I<UTOL898902C<3<<<<<<<<<<<<<<<6908061F 9406236UTO<<<<<<<<<<<1ERIKSSON<<ANNA<MARIA<<<<<<<<<<",
            "I<UTOL898902C<3<<<<<<<<<<<<<<<6908061F\n9406236UTO<<<<<<<<<<<1ERIKSSON<<ANNA<MARIA<<<<<<<<<<",
            "\nI<UTOL898902C<3<<<<<<<<<<<<<<<6908061F9406236UTO<<<<<<<<<<<1ERIKSSON<<ANNA<MARIA<<<<<<<<<<",
            // ICAO 9303-6, Appendix A, Figure A-1 (TD2) and ICAO 9303-4, Appendix A, Figure A-1 (TD3).
            "I<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<D231458907UTO7408122F1204159<<<<<<<6",
            "PPUTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<L898902C36UTO7408122F3404159ZE184226B<<<<<16"
        ]
    )
    func refusesWhatIsNotATD1Zone(value: String) {
        var characters = ascii(value)

        #expect(throws: MRZ.InputError.notTD1Zone) {
            _ = try MRZ(takingOverZone: &characters)
        }
        #expect(characters.allSatisfy { $0 == 0 })
    }

    @Test(
        "refuses a truncated document number without its remainder",
        arguments: [
            // ICAO 9303-5, note j to section 4.2.2: a filler in place of the check digit, then the remaining
            // characters, the check digit and a filler. Here: nothing, the check digit alone, and no filler.
            "I<UTOD23145890<<<<<<<<<<<<<<<<",
            "I<UTOD23145890<9<<<<<<<<<<<<<<",
            "I<UTOD23145890<734912345678901"
        ]
    )
    func refusesATruncatedDocumentNumberWithoutItsRemainder(upper: String) {
        var characters = ascii(upper + "3407127M9507122UTO<<<<<<<<<<<2" + "STEVENSON<<PETER<JOHN<<<<<<<<<")

        #expect(throws: MRZ.InputError.incompleteTruncatedDocumentNumber) {
            _ = try MRZ(takingOverZone: &characters)
        }
        #expect(characters.allSatisfy { $0 == 0 })
    }

    @Test(
        "applies the rules of the MRZ information to a TD1 zone",
        arguments: [
            // The zones of ICAO 9303-11, Appendix D.2, with one character of the MRZ information changed.
            (
                "I<UTOL898902C<4<<<<<<<<<<<<<<<", "6908061F9406236UTO<<<<<<<<<<<1",
                MRZ.InputError.documentNumberCheckDigit
            ),
            ("I<UTOD23145890<7348<<<<<<<<<<<", "3407127M9507122UTO<<<<<<<<<<<2", .documentNumberCheckDigit),
            ("I<UTOL898902C<3<<<<<<<<<<<<<<<", "6908062F9406236UTO<<<<<<<<<<<1", .dateOfBirthCheckDigit),
            ("I<UTOL898902C<3<<<<<<<<<<<<<<<", "6908061F9406237UTO<<<<<<<<<<<1", .dateOfExpiryCheckDigit),
            ("I<UTOl898902C<3<<<<<<<<<<<<<<<", "6908061F9406236UTO<<<<<<<<<<<1", .invalidCharacter),
            ("I<UTO<898902C<3<<<<<<<<<<<<<<<", "6908061F9406236UTO<<<<<<<<<<<1", .documentNumber(.startsWithFiller)),
            ("I<UTOL898902C<3<<<<<<<<<<<<<<<", "6913061F9406236UTO<<<<<<<<<<<1", .dateOfBirth(.monthOutOfRange))
        ]
    )
    func appliesTheRulesOfTheMRZInformationToATD1Zone(upper: String, middle: String, error: MRZ.InputError) {
        var characters = ascii(upper + middle + "ERIKSSON<<ANNA<MARIA<<<<<<<<<<")

        #expect(throws: error) {
            _ = try MRZ(takingOverZone: &characters)
        }
        #expect(characters.allSatisfy { $0 == 0 })
    }

    /// The document number `value`.
    private func number(_ value: String) throws -> DocumentNumber {
        var characters = ascii(value)

        return try DocumentNumber(takingOver: &characters)
    }

    /// The date `value`.
    private func date(_ value: String) throws -> Date {
        var characters = ascii(value)

        return try Date(takingOver: &characters)
    }
}

/// The errors of the fields, by a name that parameterized tests can use.
private typealias DocumentNumberError = MRZ.DocumentNumberInputError
private typealias DateError = MRZ.DateInputError
