import PACECrypto
import Testing

@testable import PACE

/// The ISO/IEC 7816-4 padding of Secure Messaging (TR-03110 Part 3, F.3.3).
@Suite("ISO7816Padding")
struct ISO7816PaddingTests {
    @Test("pads to the next block")
    func padsToTheNextBlock() {
        #expect(ISO7816Padding.pad(hex("01 02 03")) == hex("01 02 03 80 00 00 00 00 00 00 00 00 00 00 00 00"))
    }

    @Test("adds a full block to data of whole blocks")
    func addsAFullBlockToDataOfWholeBlocks() {
        let padded = ISO7816Padding.pad([UInt8](repeating: 1, count: 16))

        #expect(padded.count == 32)
        #expect(Array(padded[16...]) == hex("80 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"))
    }

    @Test("pads empty data to one block")
    func padsEmptyDataToOneBlock() {
        #expect(ISO7816Padding.pad([]) == hex("80 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"))
    }

    @Test("pads to another block size")
    func padsToAnotherBlockSize() {
        #expect(ISO7816Padding.pad(hex("01 02 03 04 05 06 07"), blockSize: 8) == hex("01 02 03 04 05 06 07 80"))
    }

    @Test("unpad reverses pad", arguments: [0, 1, 15, 16, 17, 31])
    func unpadReversesPad(length: Int) {
        let data = (0..<length).map { UInt8($0 + 1) }

        #expect(ISO7816Padding.unpad(ISO7816Padding.pad(data)) == data)
    }

    @Test("keeps zero bytes of the data before the padding")
    func keepsZeroBytesOfTheDataBeforeThePadding() {
        #expect(ISO7816Padding.unpad(hex("01 00 00 80 00 00 00 00 00 00 00 00 00 00 00 00")) == hex("01 00 00"))
    }

    @Test(
        "rejects invalid padding",
        arguments: [
            "",
            "01 02 80",
            "00000000000000000000000000000000",
            "01020304050607080910111213141516",
            "01020304050607080910111213141580 00000000000000000000000000000000",
            "80000000000000000000000000000000 00000000000000000000000000000000",
            "0102030405060708091011121314 8001"
        ]
    )
    func rejectsInvalidPadding(padded: String) {
        #expect(ISO7816Padding.unpad(hex(padded)) == nil)
    }

    @Test("checks padding in a secret buffer as unpad does")
    func checksPaddingInASecretBufferAsUnpadDoes() {
        // ISO/IEC 9797-1 padding method 2, as used for the Chip Authentication Data (ICAO 9303-11, section 4.4.3.5.3).
        var inputs: [[UInt8]] = ["", "80", "8000", "01 80 00 01", "80000000000000000000000000000000"].map(hex)

        for length in 0...33 {
            let padded = ISO7816Padding.pad([UInt8](repeating: 0x80, count: length))
            var marker = padded
            var tail = padded

            marker[length] = 0x81
            tail[padded.count - 1] |= 1
            inputs += [padded, ISO7816Padding.pad([UInt8](repeating: 0, count: length)), marker, tail]
        }

        for input in inputs {
            for length in 0...(input.count + 17) {
                #expect(
                    ISO7816Padding.isPadded(SecretBytes(copying: input), dataLength: length)
                        == (ISO7816Padding.unpad(input)?.count == length),
                    "\(input.count) bytes, \(length)"
                )
            }
        }
    }
}
