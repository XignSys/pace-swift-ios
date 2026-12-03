/// Bytes of a hexadecimal test vector; spaces and line breaks are ignored, as in the published documents.
func hex(_ vector: String) -> [UInt8] {
    let digits = vector.filter { !$0.isWhitespace }.map { String($0) }

    precondition(digits.count.isMultiple(of: 2), "A hexadecimal vector has two digits per byte.")

    return stride(from: 0, to: digits.count, by: 2).map { index in
        guard let byte = UInt8(digits[index] + digits[index + 1], radix: 16) else {
            preconditionFailure("A hexadecimal vector has hexadecimal digits only.")
        }

        return byte
    }
}

/// The ASCII bytes of `text`.
func ascii(_ text: String) -> [UInt8] {
    Array(text.utf8)
}
