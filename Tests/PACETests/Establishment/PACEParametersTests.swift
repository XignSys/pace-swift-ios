import Testing

@testable import PACE

/// The parameters of PACE and the default choice from EF.CardAccess.
@Suite("PACEParameters")
struct PACEParametersTests {
    @Test("keeps the CHAT")
    func keepsTheCHAT() throws {
        #expect(
            try PACEParameters(protocol: .ecdhGMAES128, domainParameterID: 13, chat: WorkedExample.paceChat).chat
                == WorkedExample.paceChat
        )
        #expect(try PACEParameters(protocol: .ecdhGMAES128, domainParameterID: 13).chat == nil)
    }

    @Test(
        "refuses a CHAT that is not one DER data object 7F4C",
        arguments: [
            "",
            // The Worked Example CHAT with a trailing byte, truncated, with a length that is not DER.
            "7F 4C 12 06 09 04 00 7F 00 07 03 01 02 02 53 05 00 00 00 01 10 00",
            "7F 4C 12 06 09 04 00 7F 00 07 03 01 02 02 53 05 00 00 00 01",
            "7F 4C 81 12 06 09 04 00 7F 00 07 03 01 02 02 53 05 00 00 00 01 10",
            // Another tag: a certificate body 7F4E, the certificate extensions 65, the content without its tag.
            "7F 4E 12 06 09 04 00 7F 00 07 03 01 02 02 53 05 00 00 00 01 10",
            "65 00",
            "06 09 04 00 7F 00 07 03 01 02 02"
        ]
    )
    func refusesAnInvalidCHAT(encoded: String) {
        // TR-03110 Part 3, B.14.1 and C.1.5: the CHAT is the data object 7F4C.
        #expect(throws: PACEParameters.InputError.invalidCHAT) {
            try PACEParameters(protocol: .ecdhGMAES128, domainParameterID: 13, chat: hex(encoded))
        }
    }

    @Test("keeps the certificate extensions")
    func keepsTheCertificateExtensions() throws {
        #expect(
            try PACEParameters(
                protocol: .ecdhGMAES128,
                domainParameterID: 13,
                chat: WorkedExample.paceChat,
                certificateExtensions: CertificateExtensionsMother.eIDAccess
            ).certificateExtensions == CertificateExtensionsMother.eIDAccess
        )
        #expect(
            try PACEParameters(
                protocol: .ecdhGMAES128,
                domainParameterID: 13,
                chat: WorkedExample.paceChat,
                certificateExtensions: CertificateExtensionsMother.eIDAccessAndSpecialFunctions
            ).certificateExtensions == CertificateExtensionsMother.eIDAccessAndSpecialFunctions
        )
        #expect(
            try PACEParameters(protocol: .ecdhGMAES128, domainParameterID: 13, chat: WorkedExample.paceChat)
                .certificateExtensions == nil
        )
    }

    @Test("accepts any data objects after the object identifier")
    func acceptsAnyDataObjectsAfterTheObjectIdentifier() throws {
        // TR-03110 Part 3, C.3.2.1: the terminal sector extension id-sector (0.4.0.127.0.7.3.1.3.2) with two hashes in
        // the context-specific data objects 80 and 81.
        let sector = CertificateExtensionsMother.extensions(
            CertificateExtensionsMother.template(
                hex("06 09 04 00 7F 00 07 03 01 03 02"),
                CertificateExtensionsMother.tlv(0x80, [UInt8](repeating: 0, count: 32)),
                CertificateExtensionsMother.tlv(0x81, [UInt8](repeating: 0, count: 32))
            )
        )

        #expect(
            try PACEParameters(
                protocol: .ecdhGMAES128,
                domainParameterID: 13,
                chat: WorkedExample.paceChat,
                certificateExtensions: sector
            ).certificateExtensions == sector
        )
    }

    @Test(
        "refuses certificate extensions that break their structure",
        arguments: [
            "",
            // No template, a template without the object identifier, a template with the object identifier only.
            "65 00",
            "65 05 73 03 53 01 80",
            "65 08 73 06 53 01 80 53 01 80",
            "65 0E 73 0C 06 0A 04 00 7F 00 07 03 01 02 02 01",
            // A template 74 instead of 73, a primitive 45 instead of the constructed 65, another outer tag 64.
            "65 11 74 0F 06 0A 04 00 7F 00 07 03 01 02 02 02 53 01 80",
            "45 11 73 0F 06 0A 04 00 7F 00 07 03 01 02 02 02 53 01 80",
            "64 11 73 0F 06 0A 04 00 7F 00 07 03 01 02 02 02 53 01 80",
            // A trailing byte, a length that is not DER, two data objects 65.
            "65 11 73 0F 06 0A 04 00 7F 00 07 03 01 02 02 02 53 01 80 00",
            "65 81 11 73 0F 06 0A 04 00 7F 00 07 03 01 02 02 02 53 01 80",
            "65 03 73 01 00 65 03 73 01 00",
            // An object identifier with an invalid encoding: a subidentifier with a leading 80.
            "65 12 73 10 06 0B 80 04 00 7F 00 07 03 01 02 02 02 53 01 80"
        ]
    )
    func refusesCertificateExtensionsThatBreakTheirStructure(encoded: String) {
        // TR-03110 Part 3, C.3: 65 holds discretionary data templates 73, each an object identifier followed by data
        // objects.
        #expect(throws: PACEParameters.InputError.invalidCertificateExtensions) {
            try PACEParameters(
                protocol: .ecdhGMAES128,
                domainParameterID: 13,
                chat: WorkedExample.paceChat,
                certificateExtensions: hex(encoded)
            )
        }
    }

    @Test("refuses certificate extensions without a CHAT")
    func refusesCertificateExtensionsWithoutACHAT() throws {
        // TR-03110 Part 3, B.14.1: both serve Terminal Authentication version 2.
        let cardAccess = try CardAccess(encoded: WorkedExample.efCardAccess)

        #expect(throws: PACEParameters.InputError.certificateExtensionsWithoutCHAT) {
            try PACEParameters(
                protocol: .ecdhGMAES128,
                domainParameterID: 13,
                certificateExtensions: CertificateExtensionsMother.eIDAccess
            )
        }
        #expect(throws: PACEParameters.InputError.certificateExtensionsWithoutCHAT) {
            try PACEParameters.defaultChoice(
                for: cardAccess,
                certificateExtensions: CertificateExtensionsMother.eIDAccess
            )
        }
    }

    @Test("refuses a CHAT and certificate extensions that do not fit MSE:Set AT in short length")
    func refusesCHATAndCertificateExtensionsThatDoNotFit() throws {
        // TR-03110 Part 3, B.12.2; the limit of 200 bytes beside the Worked Example CHAT is derived in the component
        // tests. The default choice applies the same rules.
        let cardAccess = try CardAccess(encoded: WorkedExample.efCardAccess)

        _ = try PACEParameters(
            protocol: .ecdhGMAES128,
            domainParameterID: 13,
            chat: WorkedExample.paceChat,
            certificateExtensions: CertificateExtensionsMother.ofSize(200)
        )
        #expect(throws: PACEParameters.InputError.tooLongForShortLength) {
            try PACEParameters(
                protocol: .ecdhGMAES128,
                domainParameterID: 13,
                chat: WorkedExample.paceChat,
                certificateExtensions: CertificateExtensionsMother.ofSize(201)
            )
        }
        #expect(throws: PACEParameters.InputError.tooLongForShortLength) {
            try PACEParameters.defaultChoice(
                for: cardAccess,
                chat: WorkedExample.paceChat,
                certificateExtensions: CertificateExtensionsMother.ofSize(201)
            )
        }
        #expect(
            try PACEParameters.defaultChoice(
                for: cardAccess,
                chat: WorkedExample.paceChat,
                certificateExtensions: CertificateExtensionsMother.ofSize(200)
            )?.certificateExtensions == CertificateExtensionsMother.ofSize(200)
        )
    }

    @Test("refuses what does not fit MSE:Set AT in short length")
    func refusesWhatDoesNotFitShortLength() throws {
        // TR-03110 Part 3, B.12.2: MSE:Set AT stays short, also when protected for a run through a channel. Protected,
        // at most 239 plain data bytes fit (87 81 F1 01, 240 padded bytes and 8E: 254 bytes); 80, 83 and 84 take 18 of
        // them and leave 221 for the CHAT, whose header takes 4 bytes here.
        func chat(contentLength: Int) -> [UInt8] {
            hex("7F 4C 81") + [UInt8(contentLength), 0x04, 0x81, UInt8(contentLength - 3)]
                + [UInt8](repeating: 0, count: contentLength - 3)
        }

        #expect(chat(contentLength: 217).count == 221)
        _ = try PACEParameters(protocol: .ecdhGMAES128, domainParameterID: 13, chat: chat(contentLength: 217))
        #expect(throws: PACEParameters.InputError.tooLongForShortLength) {
            try PACEParameters(protocol: .ecdhGMAES128, domainParameterID: 13, chat: chat(contentLength: 218))
        }
        // Plain, this one would still fit (255 bytes), protected not.
        #expect(throws: PACEParameters.InputError.tooLongForShortLength) {
            try PACEParameters(protocol: .ecdhGMAES128, domainParameterID: 13, chat: chat(contentLength: 233))
        }
    }

    @Test("refuses a negative domain parameter ID")
    func refusesANegativeDomainParameterID() {
        #expect(throws: PACEParameters.InputError.negativeDomainParameterID) {
            try PACEParameters(protocol: .ecdhGMAES128, domainParameterID: -1)
        }
    }

    @Test("chooses the implemented PACEInfo of the Worked Example")
    func choosesTheWorkedExample() throws {
        // Worked Example section 3: one PACEInfo, ECDH, Generic Mapping, AES-128, version 2, ID 13.
        let parameters = try PACEParameters.defaultChoice(for: CardAccess(encoded: WorkedExample.efCardAccess))

        #expect(parameters?.protocol == .ecdhGMAES128)
        #expect(parameters?.domainParameterID == 13)
        #expect(parameters?.chat == nil)
    }

    @Test("does not depend on the order of the file")
    func doesNotDependOnFileOrder() throws {
        // ICAO 9303-11, Appendices I.1 and G.1: Chip Authentication Mapping listed before Generic Mapping on ID 13.
        let cardAccess = try CardAccess(
            encoded: CardAccessMother.cardAccess(IcaoExamples.paceInfoEcdhCam, IcaoExamples.paceInfoEcdhGm)
        )

        #expect(try PACEParameters.defaultChoice(for: cardAccess)?.protocol == .ecdhGMAES128)
    }

    @Test("chooses nothing when the card offers nothing implemented")
    func choosesNothing() throws {
        let other = try CardAccess(encoded: CardAccessMother.cardAccess(IcaoExamples.paceInfoDhGm))
        let oldVersion = try CardAccess(encoded: CardAccessMother.cardAccess(CardAccessMother.paceInfo(version: 1)))

        #expect(try PACEParameters.defaultChoice(for: other) == nil)
        #expect(try PACEParameters.defaultChoice(for: oldVersion) == nil)
    }

    @Test("shows neither the CHAT nor the certificate extensions in its description")
    func showsNeitherCHATNorCertificateExtensions() throws {
        #expect(
            try PACEParameters(protocol: .ecdhGMAES128, domainParameterID: 13, chat: WorkedExample.paceChat).description
                == "PACEParameters(ecdhGMAES128, domainParameterID=13, chat=true, certificateExtensions=false)"
        )
        #expect(
            try PACEParameters(
                protocol: .ecdhGMAES128,
                domainParameterID: 13,
                chat: WorkedExample.paceChat,
                certificateExtensions: CertificateExtensionsMother.eIDAccess
            ).description
                == "PACEParameters(ecdhGMAES128, domainParameterID=13, chat=true, certificateExtensions=true)"
        )
    }
}
