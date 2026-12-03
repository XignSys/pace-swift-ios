import Testing

@testable import PACE

/// Status words `SW1 SW2` (ISO/IEC 7816-4, section 5.6).
@Suite("StatusWord")
struct StatusWordTests {
    @Test("names normal processing")
    func namesNormalProcessing() {
        // ICAO 9303-10, section 3.6, Table 1: '9000' normal processing.
        #expect(StatusWord.noError.value == 0x9000)
        #expect(StatusWord.noError.sw1 == 0x90)
        #expect(StatusWord.noError.sw2 == 0x00)
    }

    @Test("is built from its two bytes")
    func isBuiltFromItsTwoBytes() {
        #expect(StatusWord(sw1: 0x69, sw2: 0x82) == StatusWord(0x6982))
        #expect(StatusWord(sw1: 0x69, sw2: 0x82).hashValue == StatusWord(0x6982).hashValue)
        #expect(StatusWord(0x6982) != StatusWord(0x6988))
    }

    @Test("shows four hexadecimal digits")
    func showsFourHexadecimalDigits() {
        #expect(StatusWord(0x6A80).description == "StatusWord(6A80)")
        #expect(StatusWord(0x0001).description == "StatusWord(0001)")
    }
}
