import Foundation
import Testing

@testable import NKeys

struct NKeysTests {

    @Test func seedEncodeDecodeRoundtrip() throws {
        let pair = try KeyPair(keyPairType: KeyPairType.user)
        let seed = try pair.seed
        let pub = pair.publicKeyEncoded

        let pair2 = try KeyPair(seed: seed)
        let seed2 = try pair2.seed

        #expect(seed == seed2)
        #expect(pub == pair2.publicKeyEncoded)
    }

    @Test func signAndVerify() throws {
        let pair = try KeyPair(keyPairType: KeyPairType.user)
        let message = "A very secret message".data(using: .utf8)!

        let signature = try pair.sign(input: message)
        try pair.verify(input: message, signature: signature)
    }

    @Test func roundtripEncodingGoCompatibility() throws {
        let seed = "SAAPN4W3EG6KCJGUQTKTJ5GSB5NHK5CHAJL4DBGFUM3HHROI4XUEP4OBK4"
        let pk = "ACODERUVFFAWZQDSS6SBIACUA5O6SXF7HJ3YTYXBALHZP3P7R4BUO4J2"

        let pair = try KeyPair(seed: seed)

        let swiftSeed = try pair.seed
        #expect(swiftSeed == seed)
        #expect(pair.publicKeyEncoded == pk)
    }
}
