/// A password for PACE: the card access number, the data of the machine readable zone, the PIN or the PUK.
///
/// The case selects the password the card checks (TR-03110 Part 3, B.14.1).
///
/// Every password and every input value checks its own rules when it is built: input that breaks a rule of the
/// specifications throws at once, before anything is sent to a card. The errors name the rule, never the characters.
///
/// **Ownership:** a password holds its characters in a ``SecretBytes`` buffer, which is overwritten when the password
/// is released. The password is noncopyable and is consumed by the PACE call that uses it and by ``wipe()``, so that
/// using it twice, or after wiping it, does not compile. An array passed to an initializer is overwritten at once, also
/// when the input is refused. A `String` cannot be overwritten: text a user typed stays in memory as long as its
/// `String` does, so keep such text in a `String` for as short a time as possible.
///
/// A password has one owner and is not `Sendable`.
public enum PACEPassword: ~Copyable {
    /// The data of the machine readable zone.
    case mrz(MRZ)

    /// The card access number.
    case can(CAN)

    /// The PIN.
    case pin(PIN)

    /// The PUK.
    case puk(PUK)

    /// The password reference of MSE:Set AT, data object `83` (TR-03110 Part 3, B.14.1).
    var reference: UInt8 {
        switch self {
        case .mrz:
            MRZ.passwordReference
        case .can:
            CAN.passwordReference
        case .pin:
            PIN.passwordReference
        case .puk:
            PUK.passwordReference
        }
    }

    /// Overwrites the characters and ends the password.
    public consuming func wipe() {
        switch consume self {
        case .mrz(let password):
            password.wipe()
        case .can(let password):
            password.wipe()
        case .pin(let password):
            password.wipe()
        case .puk(let password):
            password.wipe()
        }
    }
}
