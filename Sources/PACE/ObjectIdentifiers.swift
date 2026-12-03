/// The object identifiers of the library, in dotted form.
enum ObjectIdentifiers {
    /// `bsi-de`: `itu-t(0) identified-organization(4) etsi(0) reserved(127) etsi-identified-organization(0) 7`
    /// (TR-03110 Part 3, A; ICAO 9303-11, section 9.2.3).
    static let bsiDE = "0.4.0.127.0.7"

    /// `id-PACE`: `{bsi-de protocols(2) smartcard(2) 4}` (TR-03110 Part 3, A.1.1.1; ICAO 9303-11, section 9.2.3).
    static let pace = "\(bsiDE).2.2.4"
}
