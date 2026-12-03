import Testing

@testable import PACE

/// EF.CardAccess as TR-03110 Part 3, A.1.1.1 and A.1.2.1, and ICAO 9303-11, section 9.2, define it.
@Suite("CardAccess")
struct CardAccessTests {
    private typealias Mother = CardAccessMother

    @Test("parses the EF.CardAccess of the Worked Example")
    func parsesTheWorkedExample() throws {
        // Worked Example section 3: one PACEInfo; TerminalAuthenticationInfo, ChipAuthenticationInfo,
        // ChipAuthenticationDomainParameterInfo, CardInfo and PrivilegedTerminalInfo are skipped.
        let cardAccess = try CardAccess(encoded: WorkedExample.efCardAccess)

        #expect(cardAccess.paceInfos == [PACEInfo(protocol: .ecdhGMAES128, version: 2, parameterID: 13)])
        #expect(cardAccess.paceDomainParameterInfos.isEmpty)
        #expect(cardAccess.encoded == WorkedExample.efCardAccess)
    }

    @Test("parses the PACEInfos of ICAO Appendices G and I")
    func parsesThePACEInfosOfICAO() throws {
        // ICAO 9303-11, Appendices G.1 (ECDH, GM, ID 13), G.2 (DH, GM, ID 0) and I.1 (ECDH, CAM, ID 13), in one set.
        let cardAccess = try CardAccess(
            encoded: Mother.cardAccess(
                IcaoExamples.paceInfoEcdhGm,
                IcaoExamples.paceInfoDhGm,
                IcaoExamples.paceInfoEcdhCam
            )
        )

        #expect(
            cardAccess.paceInfos == [
                PACEInfo(protocol: .ecdhGMAES128, version: 2, parameterID: 13),
                PACEInfo(protocol: .dhGMAES128, version: 2, parameterID: 0),
                PACEInfo(protocol: .ecdhCAMAES128, version: 2, parameterID: 13)
            ]
        )
        #expect(cardAccess.paceInfo(protocol: .dhGMAES128, parameterID: 0) != nil)
        #expect(cardAccess.paceInfo(protocol: .dhGMAES128, parameterID: 13) == nil)
        #expect(cardAccess.paceInfos.allSatisfy { $0.usesStandardizedDomainParameters })
    }

    @Test("keeps PACEInfos that are only unusable")
    func keepsPACEInfosThatAreOnlyUnusable() throws {
        // Version 1 is deprecated (TR-03110 Part 3, A.1.1.1) and the parameter ID optional; PACE refuses them later.
        let cardAccess = try CardAccess(
            encoded: Mother.cardAccess(
                Mother.paceInfo(version: 1),
                Mother.paceInfo(protocol: Mother.ecdhIMAES256, parameterID: nil)
            )
        )

        #expect(
            cardAccess.paceInfos == [
                PACEInfo(protocol: .ecdhGMAES128, version: 1, parameterID: 13),
                PACEInfo(protocol: .ecdhIMAES256, version: 2, parameterID: nil)
            ]
        )
        #expect(!cardAccess.paceInfos[1].usesStandardizedDomainParameters)
    }

    @Test("accepts a file without PACE")
    func acceptsAFileWithoutPACE() throws {
        // ICAO 9303-11, section 4.2, step 1: without PACE parameters the inspection system falls back to Basic Access
        // Control.
        let cardAccess = try CardAccess(encoded: Mother.cardAccess(Mother.terminalAuthenticationInfo()))

        #expect(cardAccess.paceInfos.isEmpty)
        #expect(cardAccess.paceDomainParameterInfos.isEmpty)
    }

    @Test("parses explicit domain parameters")
    func parsesExplicitDomainParameters() throws {
        // TR-03110 Part 3, A.1.1.1 and A.2.1.2; the brainpoolP256r1 parameters of ICAO 9303-11, Appendix G.1.
        let cardAccess = try CardAccess(
            encoded: Mother.cardAccess(
                Mother.paceInfo(parameterID: 32),
                Mother.paceDomainParameterInfo(parameterID: 32),
                Mother.paceDomainParameterInfo(parameterID: 33, family: Mother.ecdhCAM)
            )
        )
        let first = cardAccess.paceDomainParameterInfos[0]

        #expect(cardAccess.paceDomainParameterInfos.count == 2)
        #expect(first.family == .ecdhGM)
        #expect(first.algorithm == "1.2.840.10045.2.1")
        #expect(first.parameterID == 32)
        #expect(first.domainParameter == IcaoExamples.brainpoolP256r1AlgorithmIdentifier)
        #expect(cardAccess.paceDomainParameterInfos[1].family == .ecdhCAM)
        #expect(!cardAccess.paceInfos[0].usesStandardizedDomainParameters)
    }

    @Test("accepts one PACEDomainParameterInfo without parameter ID")
    func acceptsOneDomainParameterInfoWithoutID() throws {
        // TR-03110 Part 3, A.1.1.1: the ID MUST be used only if the chip provides several explicit sets.
        let cardAccess = try CardAccess(
            encoded: Mother.cardAccess(
                Mother.paceInfo(parameterID: nil),
                Mother.paceDomainParameterInfo(parameterID: nil)
            )
        )

        #expect(cardAccess.paceDomainParameterInfos.first?.parameterID == nil)
        #expect(cardAccess.paceDomainParameterInfos.count == 1)
    }

    @Test("accepts BER")
    func acceptsBER() throws {
        // The Worked Example's file with an indefinite-length SET instead of 31 81 C6 (BER, X.690 section 8.1.3.6).
        let indefinite = hex("31 80") + WorkedExample.efCardAccess[3...] + hex("00 00")
        let cardAccess = try CardAccess(encoded: indefinite)

        #expect(cardAccess.paceInfos == [PACEInfo(protocol: .ecdhGMAES128, version: 2, parameterID: 13)])
        #expect(cardAccess.encoded == indefinite)
    }

    @Test("keeps the domainParameter as it is encoded in the file")
    func keepsTheDomainParameterAsEncoded() throws {
        // BER, X.690 section 8.1.3.6: an AlgorithmIdentifier of indefinite length is returned byte for byte.
        let algorithmIdentifier = hex("30 80") + Mother.ecPublicKey + hex("00 00")
        let cardAccess = try CardAccess(
            encoded: Mother.cardAccess(Mother.paceDomainParameterInfo(algorithmIdentifier: algorithmIdentifier))
        )

        #expect(cardAccess.paceDomainParameterInfos.first?.domainParameter == algorithmIdentifier)
    }

    @Test(
        "refuses what is not a SET of SecurityInfos",
        arguments: [
            ([], CardAccess.ParseError.invalidASN1),
            (hex("30 00"), .notASet),
            (WorkedExample.efCardAccess + hex("00"), .invalidASN1),
            (hex("31 05 30 03 02 01"), .invalidASN1)
        ]
    )
    func refusesWhatIsNotASet(encoded: [UInt8], error: CardAccess.ParseError) {
        expectRefused(encoded, error)
    }

    @Test("refuses SecurityInfos that are not well formed")
    func refusesSecurityInfosThatAreNotWellFormed() {
        let gm = Mother.ecdhGMAES128

        expectRefused(Mother.cardAccess(Mother.integer(1)), .securityInfoNotASequence)
        expectRefused(Mother.cardAccess(Mother.sequence([gm])), .securityInfoElementCount)
        expectRefused(
            Mother.cardAccess(Mother.sequence([gm, Mother.integer(2), Mother.integer(13), Mother.integer(1)])),
            .securityInfoElementCount
        )
        expectRefused(
            Mother.cardAccess(Mother.sequence([Mother.integer(2), Mother.integer(13)])),
            .securityInfoWithoutProtocol
        )
    }

    @Test("skips SecurityInfos of other protocols")
    func skipsOtherProtocols() throws {
        // ICAO 9303-11, section 9.2: the inspection system MAY discard any unknown entry; id-PACE itself is neither a
        // protocol nor a family.
        let cardAccess = try CardAccess(
            encoded: Mother.cardAccess(
                Mother.terminalAuthenticationInfo(),
                Mother.sequence([Mother.pace, Mother.integer(2)]),
                Mother.paceInfo()
            )
        )

        #expect(cardAccess.paceInfos.count == 1)
    }

    @Test("refuses PACEInfos that are not well formed")
    func refusesPACEInfosThatAreNotWellFormed() {
        let gm = Mother.ecdhGMAES128

        expectRefused(
            Mother.cardAccess(Mother.sequence([gm, Mother.octetString(hex("02"))])),
            .notAnInteger(.paceInfoVersion)
        )
        expectRefused(Mother.cardAccess(Mother.paceInfo(version: -1)), .integerOutOfRange(.paceInfoVersion))
        expectRefused(
            Mother.cardAccess(Mother.sequence([gm, Mother.integer(2), Mother.integer(1 << 31)])),
            .integerOutOfRange(.paceInfoParameterID)
        )
        expectRefused(
            Mother.cardAccess(Mother.sequence([gm, Mother.integer(2), Mother.octetString(hex("0D"))])),
            .notAnInteger(.paceInfoParameterID)
        )
    }

    @Test("refuses PACEDomainParameterInfos that are not well formed")
    func refusesDomainParameterInfosThatAreNotWellFormed() {
        let family = Mother.ecdhGM
        let key = Mother.ecPublicKey

        expectRefused(
            Mother.cardAccess(Mother.sequence([family, Mother.integer(1)])),
            .domainParameterNotASequence
        )
        expectRefused(
            Mother.cardAccess(Mother.sequence([family, Mother.sequence([])])),
            .domainParameterElementCount
        )
        expectRefused(
            Mother.cardAccess(Mother.sequence([family, Mother.sequence([Mother.integer(1)])])),
            .domainParameterWithoutAlgorithm
        )
        expectRefused(
            Mother.cardAccess(
                Mother.sequence([family, Mother.sequence([key, Mother.integer(0), Mother.integer(0)])])
            ),
            .domainParameterElementCount
        )
        expectRefused(
            Mother.cardAccess(Mother.paceDomainParameterInfo(parameterID: -1)),
            .integerOutOfRange(.domainParameterInfoParameterID)
        )
    }

    @Test("refuses ambiguous PACEInfos")
    func refusesAmbiguousPACEInfos() {
        // MSE:Set AT names PACE by protocol and domain parameter ID (TR-03110 Part 3, B.14.1).
        expectRefused(Mother.cardAccess(Mother.paceInfo(), Mother.paceInfo(version: 1)), .duplicatePACEInfo)
        expectRefused(
            Mother.cardAccess(Mother.paceInfo(parameterID: nil), Mother.paceInfo(parameterID: nil)),
            .duplicatePACEInfo
        )
    }

    @Test("refuses ambiguous PACEDomainParameterInfos")
    func refusesAmbiguousDomainParameterInfos() {
        // TR-03110 Part 3, A.1.1.1, and ICAO 9303-11, section 9.2.2: with several explicit sets, each has an ID.
        expectRefused(
            Mother.cardAccess(
                Mother.paceDomainParameterInfo(parameterID: 32),
                Mother.paceDomainParameterInfo(parameterID: nil)
            ),
            .domainParameterInfoWithoutID
        )
        expectRefused(
            Mother.cardAccess(
                Mother.paceDomainParameterInfo(parameterID: nil),
                Mother.paceDomainParameterInfo(parameterID: nil)
            ),
            .domainParameterInfoWithoutID
        )
        expectRefused(
            Mother.cardAccess(
                Mother.paceDomainParameterInfo(parameterID: 32),
                Mother.paceDomainParameterInfo(parameterID: 32)
            ),
            .duplicateDomainParameterInfo
        )
    }

    @Test("refuses explicit domain parameters with a standardized ID")
    func refusesExplicitDomainParametersWithAStandardizedID() throws {
        // TR-03110 Part 3, A.2.1: explicit domain parameters MUST NOT use the IDs of Table 4, 0 to 31.
        expectRefused(
            Mother.cardAccess(Mother.paceDomainParameterInfo(parameterID: 31)),
            .domainParameterInfoWithReservedID
        )
        expectRefused(
            Mother.cardAccess(Mother.paceDomainParameterInfo(parameterID: 0)),
            .domainParameterInfoWithReservedID
        )

        let accepted = try CardAccess(encoded: Mother.cardAccess(Mother.paceDomainParameterInfo(parameterID: 32)))

        #expect(accepted.paceDomainParameterInfos.count == 1)
    }

    @Test("shows counts only in its description")
    func showsCountsOnly() throws {
        let file = try CardAccess(encoded: WorkedExample.efCardAccess)
        let explicit = try CardAccess(encoded: Mother.cardAccess(Mother.paceDomainParameterInfo()))
        let info = explicit.paceDomainParameterInfos[0]

        #expect(file.description == "CardAccess(paceInfos=1, paceDomainParameterInfos=0)")
        #expect(
            info.description
                == "PACEDomainParameterInfo(ecdhGM, algorithm=1.2.840.10045.2.1, parameterID=32, domainParameterLength=239)"
        )
    }

    /// Expects `encoded` to be refused with `error`.
    private func expectRefused(
        _ encoded: [UInt8],
        _ error: CardAccess.ParseError,
        sourceLocation: SourceLocation = #_sourceLocation
    ) {
        #expect(throws: error, sourceLocation: sourceLocation) {
            try CardAccess(encoded: encoded)
        }
    }
}
