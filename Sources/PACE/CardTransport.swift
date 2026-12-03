/// The byte-level connection to a contactless card, for example on top of Core NFC or a desktop card reader.
///
/// The caller implements it; the library sends command APDUs through it and reads the response APDUs. To abort a
/// running call, cancel the task or close the connection, so that the call throws.
///
/// The library calls it from its own task, so an implementation must be `Sendable`, for example an actor. Calls do not
/// overlap.
public protocol CardTransport: Sendable {
    /// Sends a command APDU to the card and returns its response APDU.
    ///
    /// - Parameter command: The encoded command.
    /// - Returns: The response data followed by the status word `SW1 SW2`.
    /// - Throws: Any error, if the connection to the card fails or has been closed. The library overwrites its secrets
    ///   and passes the error on unchanged.
    func transceive(_ command: [UInt8]) async throws -> [UInt8]
}
