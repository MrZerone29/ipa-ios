import CZlib
import Foundation

/// Streaming raw-deflate (RFC 1951) compression and decompression on top of
/// the system zlib, so archives are processed chunk by chunk instead of
/// whole-entry into memory.
public enum Deflate {
    public enum Mode {
        case inflate
        case deflate(level: Int32)
    }

    public final class Stream {
        private var stream = z_stream()
        private var initialized = false
        private(set) public var isFinished = false
        private let chunkSize = 64 * 1024
        private let isInflater: Bool

        public init(mode: Mode = .inflate) throws {
            switch mode {
            case .inflate: isInflater = true
            case .deflate: isInflater = false
            }
            var status: Int32 = Z_OK
            switch mode {
            case .inflate:
                status = inflateInit2_(&stream, -MAX_WBITS, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size))
            case .deflate(let level):
                status = deflateInit2_(&stream, level, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY,
                                       ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size))
            }
            guard status == Z_OK else {
                throw IPAFetcherError.archive("zlib init failed (\(status))")
            }
            initialized = true
        }

        deinit {
            guard initialized else { return }
            if isInflater {
                inflateEnd(&stream)
            } else {
                deflateEnd(&stream)
            }
        }

        /// Feeds `input` (empty to finish) and returns the produced output.
        /// `finish` flushes the encoder / marks the end of the decoder input.
        public func process(_ input: Data, finish: Bool) throws -> Data {
            var output = Data()
            let outCount = chunkSize
            var outBuffer = [UInt8](repeating: 0, count: outCount)

            // zlib may keep a pointer past the call, so the input buffer must
            // stay alive for the whole method.
            var inData = input
            inData.append(0)
            var inConsumed = 0

            while true {
                var status: Int32 = Z_OK
                var produced = 0

                let remaining = input.count - inConsumed
                inData.withUnsafeMutableBytes { inRaw in
                    stream.next_in = inRaw.bindMemory(to: Bytef.self).baseAddress! + inConsumed
                    stream.avail_in = uInt(remaining)
                    outBuffer.withUnsafeMutableBytes { outRaw in
                        stream.next_out = outRaw.bindMemory(to: Bytef.self).baseAddress
                        stream.avail_out = uInt(outCount)
                        if isInflater {
                            status = inflate(&stream, Z_NO_FLUSH)
                        } else {
                            status = deflate(&stream, finish ? Z_FINISH : Z_NO_FLUSH)
                        }
                        produced = outCount - Int(stream.avail_out)
                    }
                    inConsumed += remaining - Int(stream.avail_in)
                }

                if produced > 0 {
                    output.append(contentsOf: outBuffer[0..<produced])
                }

                switch status {
                case Z_OK:
                    continue
                case Z_STREAM_END:
                    isFinished = true
                    return output
                case Z_BUF_ERROR:
                    // No progress possible right now: need more input.
                    if produced == 0 { return output }
                default:
                    throw IPAFetcherError.archive(isInflater ? "inflate failed (\(status))" : "deflate failed (\(status))")
                }
            }
        }
    }
}
