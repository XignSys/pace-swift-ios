/// The outcome of one command on the ``SecureMessagingChannel``.
public enum SecureMessagingResult: Sendable, Hashable {
    /// The card's response, checked and unprotected, whatever its status word; the status word is the one the MAC
    /// protects.
    case response(ResponseAPDU)

    /// The command cannot be protected. Nothing was sent; the channel stays open and its state is unchanged.
    case refused(Refusal)

    /// The response did not pass Secure Messaging: it has no Secure Messaging data objects, as when the card has
    /// aborted Secure Messaging (TR-03110 Part 3, F.6; ICAO 9303-11, section 9.8.5), or its structure, MAC, status word
    /// or padding is wrong. The response is not passed on; the channel is closed and the keys are overwritten.
    case failed

    /// Why a command cannot be protected.
    public enum Refusal: Sendable, Hashable {
        /// The class byte is not one of the first interindustry class with at most command chaining (`10`) and a
        /// logical channel (`03`), or it already indicates Secure Messaging; only such a class byte can carry the
        /// Secure Messaging bits `0C` (TR-03110 Part 3, F.3).
        case unsupportedClass

        /// The instruction byte is odd. TR-03110 Part 3, F.3, covers even instruction bytes only; ICAO 9303-11, section
        /// 9.8.4, protects odd ones with data object `85`, which the library does not implement.
        case oddInstruction

        /// The protected form of the command needs a data field of `protectedDataLength` bytes, `Lc'`, more than the
        /// command's length form allows.
        ///
        /// The library keeps the length form the caller chose; for a short command, the caller may build it in
        /// extended length where the card allows it (TR-03110 Part 3, B.12.2). An extended command is refused in the
        /// same way if its protected form exceeds 65 535 bytes.
        case tooLongForShortLength(protectedDataLength: Int)
    }
}
