import Foundation
import Testing

@testable import NKeys

struct CryptoInteropTests {

    // Signature produced by github.com/nats-io/nkeys (Go) for the seed below over "nonce-abc".
    static let goSeed = "SAAPN4W3EG6KCJGUQTKTJ5GSB5NHK5CHAJL4DBGFUM3HHROI4XUEP4OBK4"
    static let goPublicKey = "ACODERUVFFAWZQDSS6SBIACUA5O6SXF7HJ3YTYXBALHZP3P7R4BUO4J2"
    static let goMessage = "nonce-abc".data(using: .utf8)!
    static let goSignature = Data([
        0x29, 0x4b, 0x6a, 0x11, 0x00, 0x16, 0x1e, 0x0c, 0xa1, 0x4b, 0xa6, 0x97, 0x46, 0x94,
        0x13, 0x97, 0xc2, 0x6b, 0xf4, 0x83, 0x02, 0x81, 0x01, 0x88, 0x04, 0x6e, 0xb6, 0xbf,
        0xff, 0x64, 0x94, 0xf8, 0x0b, 0x22, 0x96, 0xf9, 0xc8, 0xa7, 0xa5, 0xeb, 0x13, 0xfb,
        0xfd, 0x96, 0x1d, 0x73, 0x13, 0x6d, 0x34, 0xa5, 0x3b, 0x00, 0x6a, 0x1e, 0x85, 0x63,
        0x6e, 0xe1, 0xbf, 0xad, 0x1d, 0x02, 0x5c, 0x02,
    ])

    @Test func verifiesGoProducedSignature() throws {
        let pair = try KeyPair(seed: Self.goSeed)
        try pair.verify(input: Self.goMessage, signature: Self.goSignature)
    }

    @Test func publicKeyOnlyPairVerifiesGoProducedSignature() throws {
        let pair = try KeyPair(publicKey: Self.goPublicKey)
        try pair.verify(input: Self.goMessage, signature: Self.goSignature)
    }

    @Test func signProduces64ByteVerifiableSignature() throws {
        let pair = try KeyPair(seed: Self.goSeed)
        let signature = try pair.sign(input: Self.goMessage)
        #expect(signature.count == 64)
        try pair.verify(input: Self.goMessage, signature: signature)
    }

    @Test func tamperedMessageFailsVerify() throws {
        let pair = try KeyPair(seed: Self.goSeed)
        let tampered = "nonce-abd".data(using: .utf8)!
        #expect {
            try pair.verify(input: tampered, signature: Self.goSignature)
        } throws: { error in
            if case NkeysErrors.verificationFailed = error { return true } else { return false }
        }
    }

    @Test func publicKeyOnlyPairCannotSignOrExportSeed() throws {
        let pair = try KeyPair(publicKey: Self.goPublicKey)
        #expect {
            try pair.sign(input: Self.goMessage)
        } throws: { error in
            if case NkeysErrors.missingPrivateKey = error { return true } else { return false }
        }
        #expect {
            _ = try pair.seed
        } throws: { error in
            if case NkeysErrors.invalidKeyPair = error { return true } else { return false }
        }
    }

    @Test func wrongLengthSeedThrows() throws {
        #expect {
            _ = try KeyPair(seed: String(Self.goSeed.dropLast()))
        } throws: { error in
            if case NkeysErrors.invalidSeedLength = error { return true } else { return false }
        }
    }

    @Test func wrongLengthSignatureThrows() throws {
        let pair = try KeyPair(seed: Self.goSeed)
        #expect {
            try pair.verify(input: Self.goMessage, signature: Self.goSignature.dropLast())
        } throws: { error in
            if case NkeysErrors.invalidSignatureSize = error { return true } else { return false }
        }
    }
}
