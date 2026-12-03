import Testing

@testable import PACE

/// Response APDUs (ISO/IEC 7816-4, section 5.1).
@Suite("ResponseAPDU")
struct ResponseAPDUTests {
    @Test("parses the Get Nonce response of the Worked Example")
    func parsesTheGetNonceResponse() throws {
        // Worked Example section 3.2: 7C 12 80 10 ... and 90 00.
        let response = try ResponseAPDU(encoded: WorkedExample.generalAuthenticateGetNonceResponse)

        #expect(response.data.count == 0x14)
        #expect(response.statusWord == .noError)
        #expect(response.encode() == WorkedExample.generalAuthenticateGetNonceResponse)
    }

    @Test("parses a status word without data")
    func parsesAStatusWordWithoutData() throws {
        let response = try ResponseAPDU(encoded: hex("69 82"))

        #expect(response.data.isEmpty)
        #expect(response.statusWord == StatusWord(0x6982))
    }

    @Test("refuses a response without status word", arguments: [hex("90"), []])
    func refusesAResponseWithoutStatusWord(encoded: [UInt8]) {
        #expect(throws: ResponseAPDU.FormatError.noStatusWord) {
            try ResponseAPDU(encoded: encoded)
        }
    }

    @Test("builds a response")
    func buildsAResponse() {
        #expect(ResponseAPDU(data: hex("01 02"), statusWord: .noError).encode() == hex("01 02 90 00"))
    }

    @Test("shows no data in its description, debug description or mirror")
    func showsNoData() throws {
        let response = try ResponseAPDU(encoded: WorkedExample.generalAuthenticateGetNonceResponse)
        let expected = "ResponseAPDU(dataLength=20, StatusWord(9000))"

        #expect(response.description == expected)
        #expect(String(reflecting: response) == expected)
        #expect(Set(Mirror(reflecting: response).children.map(\.label)) == ["dataLength", "statusWord"])
    }
}
