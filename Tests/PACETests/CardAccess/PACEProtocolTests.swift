import Testing

@testable import PACE

/// The PACE object identifiers of TR-03110 Part 3, A.1.1.1, and ICAO 9303-11, section 9.2.3, written out.
@Suite("PACEProtocol")
struct PACEProtocolTests {
    @Test("has the dotted values of the specifications")
    func hasTheDottedValues() {
        // bsi-de = 0.4.0.127.0.7, id-PACE = bsi-de 2 2 4; families 1 (DH-GM), 2 (ECDH-GM), 3 (DH-IM), 4 (ECDH-IM),
        // 6 (ECDH-CAM, ICAO only); ciphers 1 (3DES), 2 to 4 (AES-128, -192, -256).
        let expected: [PACEProtocol: String] = [
            .dhGM3DES: "0.4.0.127.0.7.2.2.4.1.1",
            .dhGMAES128: "0.4.0.127.0.7.2.2.4.1.2",
            .dhGMAES192: "0.4.0.127.0.7.2.2.4.1.3",
            .dhGMAES256: "0.4.0.127.0.7.2.2.4.1.4",
            .ecdhGM3DES: "0.4.0.127.0.7.2.2.4.2.1",
            .ecdhGMAES128: "0.4.0.127.0.7.2.2.4.2.2",
            .ecdhGMAES192: "0.4.0.127.0.7.2.2.4.2.3",
            .ecdhGMAES256: "0.4.0.127.0.7.2.2.4.2.4",
            .dhIM3DES: "0.4.0.127.0.7.2.2.4.3.1",
            .dhIMAES128: "0.4.0.127.0.7.2.2.4.3.2",
            .dhIMAES192: "0.4.0.127.0.7.2.2.4.3.3",
            .dhIMAES256: "0.4.0.127.0.7.2.2.4.3.4",
            .ecdhIM3DES: "0.4.0.127.0.7.2.2.4.4.1",
            .ecdhIMAES128: "0.4.0.127.0.7.2.2.4.4.2",
            .ecdhIMAES192: "0.4.0.127.0.7.2.2.4.4.3",
            .ecdhIMAES256: "0.4.0.127.0.7.2.2.4.4.4",
            .ecdhCAMAES128: "0.4.0.127.0.7.2.2.4.6.2",
            .ecdhCAMAES192: "0.4.0.127.0.7.2.2.4.6.3",
            .ecdhCAMAES256: "0.4.0.127.0.7.2.2.4.6.4"
        ]

        #expect(Set(PACEProtocol.allCases) == Set(expected.keys))
        for (paceProtocol, oid) in expected {
            #expect(paceProtocol.oid == oid)
        }
    }

    @Test("has the families of a PACEDomainParameterInfo")
    func hasTheFamilies() {
        // TR-03110 Part 3, A.1.1.1: id-PACE-DH-GM to id-PACE-ECDH-IM; ICAO 9303-11, section 9.2.2: also id-PACE-ECDH-CAM.
        let expected: [PACEProtocol.Family: String] = [
            .dhGM: "0.4.0.127.0.7.2.2.4.1",
            .ecdhGM: "0.4.0.127.0.7.2.2.4.2",
            .dhIM: "0.4.0.127.0.7.2.2.4.3",
            .ecdhIM: "0.4.0.127.0.7.2.2.4.4",
            .ecdhCAM: "0.4.0.127.0.7.2.2.4.6"
        ]

        #expect(Dictionary(uniqueKeysWithValues: PACEProtocol.Family.allCases.map { ($0, $0.oid) }) == expected)
    }

    @Test("names mapping, key agreement and cipher")
    func namesMappingKeyAgreementAndCipher() {
        #expect(PACEProtocol.ecdhCAMAES256.mapping == .chipAuthentication)
        #expect(PACEProtocol.ecdhCAMAES256.keyAgreement == .ecdh)
        #expect(PACEProtocol.ecdhCAMAES256.cipher == .aes256)
        #expect(PACEProtocol.dhIM3DES.mapping == .integrated)
        #expect(PACEProtocol.dhIM3DES.keyAgreement == .dh)
        // ICAO 9303-11, section 9.2.3: Chip Authentication Mapping has no 3DES variant.
        #expect(!PACEProtocol.allCases.filter { $0.family == .ecdhCAM }.map(\.cipher).contains(.tripleDES))
    }

    @Test("finds protocols and families by their identifiers")
    func findsProtocolsAndFamilies() {
        #expect(PACEProtocol(oid: "0.4.0.127.0.7.2.2.4.2.2") == .ecdhGMAES128)
        #expect(PACEProtocol(oid: "0.4.0.127.0.7.2.2.4.2") == nil)
        #expect(PACEProtocol(oid: "0.4.0.127.0.7.2.2.4.6.1") == nil)
        #expect(PACEProtocol(oid: "0.4.0.127.0.7.2.2.4.5.2") == nil)
        #expect(PACEProtocol.Family(oid: "0.4.0.127.0.7.2.2.4.6") == .ecdhCAM)
        #expect(PACEProtocol.Family(oid: "0.4.0.127.0.7.2.2.4.2.2") == nil)
    }
}
