import XCTest
@testable import IPAFetcherCore

final class CryptoTests: XCTestCase {
    func hex(_ s: String) -> [UInt8] {
        let cleaned = s.filter { !$0.isWhitespace }
        var out: [UInt8] = []
        var i = cleaned.startIndex
        while i < cleaned.endIndex {
            let j = cleaned.index(i, offsetBy: 2)
            out.append(UInt8(cleaned[i..<j], radix: 16)!)
            i = j
        }
        return out
    }

    // FIPS-197 Appendix C.1
    func testAES128FIPS197() throws {
        let aes = try AES128(key: hex("000102030405060708090a0b0c0d0e0f"))
        let ct = aes.encryptBlock(hex("00112233445566778899aabbccddeeff"))
        XCTAssertEqual(ct, hex("69c4e0d86a7b0430d8cdb78070b4c55a"))
        XCTAssertEqual(aes.decryptBlock(ct), hex("00112233445566778899aabbccddeeff"))
    }

    // NIST SP 800-38A F.2.1 with the standard IV
    func testAES128CBCNIST() throws {
        let aes = try AES128(key: hex("2b7e151628aed2a6abf7158809cf4f3c"))
        let ct = hex("7649abac8119b246cee98e9b12e9197d 5086cb9b507219ee95db113a917678b2 73bed6b8e3c1743b7116e69e22229516 3ff1caa1681fac09120eca307586e1a7")
        let pt = try aes.decryptCBC(ct, iv: hex("000102030405060708090a0b0c0d0e0f"))
        XCTAssertEqual(pt, hex("6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51 30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710"))
    }

    // RFC 1321 test suite
    func testMD5RFC1321() {
        XCTAssertEqual(MD5.hash(Data()), hex("d41d8cd98f00b204e9800998ecf8427e"))
        XCTAssertEqual(MD5.hash(Data("abc".utf8)), hex("900150983cd24fb0d6963f7d28e17f72"))
        XCTAssertEqual(MD5.hash(Data("message digest".utf8)), hex("f96b697d7cb7938d525a2f31aaf161d0"))
        XCTAssertEqual(MD5.hash(Data("12345678901234567890123456789012345678901234567890123456789012345678901234567890".utf8)),
                       hex("57edf4a22be3c955ac49da2e2107b67a"))
    }
}
