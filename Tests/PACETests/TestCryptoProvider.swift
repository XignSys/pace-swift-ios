import PACECrypto
import PACECryptoOpenSSL

/// The implementation of the crypto interface that the tests pass to the library: the OpenSSL implementation.
///
/// - Returns: A new provider.
/// - Throws: ``CryptoError/implementationFailure`` if OpenSSL could not load its algorithms.
func makeTestCryptoProvider() throws(CryptoError) -> any CryptoProvider {
    try OpenSSLCryptoProvider()
}
