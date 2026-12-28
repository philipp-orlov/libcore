// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "zip/zip.hpp"

#include <zlib.h>
#ifdef ZIP_WITH_ZSTD
#include <zstd.h>
#endif
#ifdef ZIP_WITH_BROTLI
#include <brotli/decode.h>
#include <brotli/encode.h>
#endif
#ifdef ZIP_WITH_LIBDEFLATE
#include <libdeflate.h>

#include "deflate.hpp"
#endif

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <new>
#include <system_error>
#include <thread>

#if defined(__linux__)
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace zip {

struct Stream::Impl
{
    z_stream z{};
    bool deflating = false;
    Format format = Format::Zlib;
    Options options;
    std::string dictionary;  ///< the stream's own copy: `options.dictionary` views it
    bool ended = false;
    void* zstd = nullptr;  ///< ZSTD_CCtx or ZSTD_DCtx for Format::Zstd; z is unused then
    void* brotli = nullptr;  ///< BrotliEncoderState or BrotliDecoderState for Format::Brotli; z is unused then
    std::uint64_t zstdIn = 0, zstdOut = 0;  ///< the totals of Format::Zstd and Format::Brotli
    std::size_t zstdLast = 0;  ///< ZSTD_decompressStream's last answer: 0 at the end of a frame
};

bool zstdAvailable() noexcept
{
#ifdef ZIP_WITH_ZSTD
    return true;
#else
    return false;
#endif
}

bool brotliAvailable() noexcept
{
#ifdef ZIP_WITH_BROTLI
    return true;
#else
    return false;
#endif
}

namespace {

/// Zstd and Brotli keep their own totals; zlib's are in z_stream.
bool ownTotals(Format f) { return f == Format::Zstd || f == Format::Brotli; }

#if defined(ZIP_WITH_LIBDEFLATE) || defined(ZIP_WITH_ZSTD)
/// Makes `out` `total` bytes long, the new ones with any value where the library can do that. A large buffer that a decoder then fills as a whole asks for huge pages before its
/// first write: one page fault for each 2 MiB, not for each 4 KiB (33 MiB: 9 ms less). The pages are the buffer's own
/// mapping (the allocator gives a block this large one), and go back with it.
void resizeToFill(std::string& out, std::size_t total)
{
    if (total >= (std::size_t(2) << 20) && out.capacity() < total) {
        out.reserve(total);
#if defined(__linux__) && defined(MADV_HUGEPAGE)
        const auto page = std::uintptr_t(::sysconf(_SC_PAGESIZE));
        const auto begin = (reinterpret_cast<std::uintptr_t>(out.data()) + page - 1) & ~(page - 1);
        const auto end = (reinterpret_cast<std::uintptr_t>(out.data()) + out.capacity()) & ~(page - 1);
        if (end > begin)
            (void)::madvise(reinterpret_cast<void*>(begin), end - begin, MADV_HUGEPAGE);
#endif
    }
#if defined(__cpp_lib_string_resize_and_overwrite)
    out.resize_and_overwrite(total, [](char*, std::size_t n) { return n; });
#else
    out.resize(total);
#endif
}
#endif

int bitsFor(Format format, int windowBits, bool deflating)
{
    switch (format) {
        case Format::Zlib: return windowBits;
        case Format::Gzip: return windowBits + 16;
        case Format::Raw: return -windowBits;
        case Format::Auto: return deflating ? windowBits : windowBits + 32;
        case Format::Zstd:
        case Format::Brotli: break;  // not zlib's
    }
    return windowBits;
}

int zflush(Flush f, bool deflating)
{
    switch (f) {
        case Flush::None: return Z_NO_FLUSH;
        case Flush::Sync: return Z_SYNC_FLUSH;
        case Flush::Full: return deflating ? Z_FULL_FLUSH : Z_SYNC_FLUSH;
        case Flush::Finish: return Z_FINISH;
    }
    return Z_NO_FLUSH;
}

}  // namespace

std::unique_ptr<Stream> Stream::deflater(Format format, const Options& options)
{
    std::unique_ptr<Stream> s(new Stream());
    s->impl_ = std::make_unique<Impl>();
    Impl& i = *s->impl_;
    i.deflating = true;
    if (format == Format::Zstd) {
#ifdef ZIP_WITH_ZSTD
        i.format = format;
        i.options = options;
        ZSTD_CCtx* c = ZSTD_createCCtx();
        if (!c)
            return nullptr;
        i.zstd = c;
        if (options.level > 0)
            ZSTD_CCtx_setParameter(c, ZSTD_c_compressionLevel, options.level);
        return s;
#else
        return nullptr;
#endif
    }
    if (format == Format::Brotli) {
#ifdef ZIP_WITH_BROTLI
        i.format = format;
        i.options = options;
        BrotliEncoderState* e = BrotliEncoderCreateInstance(nullptr, nullptr, nullptr);
        if (!e)
            return nullptr;
        i.brotli = e;
        if (options.level >= 0)
            BrotliEncoderSetParameter(e, BROTLI_PARAM_QUALITY, std::uint32_t(options.level));
        for (const auto& [k, v] : options.params)
            if (!BrotliEncoderSetParameter(e, BrotliEncoderParameter(k), v))
                return nullptr;
        return s;
#else
        return nullptr;
#endif
    }
    i.format = format == Format::Auto ? Format::Zlib : format;
    i.options = options;
    i.dictionary = std::string(options.dictionary);
    i.options.dictionary = i.dictionary;
    if (deflateInit2(&i.z, options.level, Z_DEFLATED, bitsFor(i.format, options.windowBits, true), options.memLevel,
                     options.strategy) != Z_OK)
        return nullptr;
    if (!i.dictionary.empty())
        deflateSetDictionary(&i.z, reinterpret_cast<const Bytef*>(i.dictionary.data()), uInt(i.dictionary.size()));
    return s;
}

std::unique_ptr<Stream> Stream::inflater(Format format, const Options& options)
{
    std::unique_ptr<Stream> s(new Stream());
    s->impl_ = std::make_unique<Impl>();
    Impl& i = *s->impl_;
    i.deflating = false;
    i.format = format;
    if (format == Format::Zstd) {
#ifdef ZIP_WITH_ZSTD
        i.options = options;
        ZSTD_DCtx* d = ZSTD_createDCtx();
        if (!d)
            return nullptr;
        i.zstd = d;
        return s;
#else
        return nullptr;
#endif
    }
    if (format == Format::Brotli) {
#ifdef ZIP_WITH_BROTLI
        i.options = options;
        BrotliDecoderState* d = BrotliDecoderCreateInstance(nullptr, nullptr, nullptr);
        if (!d)
            return nullptr;
        i.brotli = d;
        for (const auto& [k, v] : options.params)
            if (!BrotliDecoderSetParameter(d, BrotliDecoderParameter(k), v))
                return nullptr;
        return s;
#else
        return nullptr;
#endif
    }
    i.options = options;
    i.dictionary = std::string(options.dictionary);
    i.options.dictionary = i.dictionary;
    if (inflateInit2(&i.z, bitsFor(format, options.windowBits, false)) != Z_OK)
        return nullptr;
    if (format == Format::Raw && !i.dictionary.empty())
        inflateSetDictionary(&i.z, reinterpret_cast<const Bytef*>(i.dictionary.data()), uInt(i.dictionary.size()));
    return s;
}

Stream::~Stream()
{
    if (!impl_)
        return;
    if (impl_->format == Format::Zstd) {
#ifdef ZIP_WITH_ZSTD
        if (impl_->deflating)
            ZSTD_freeCCtx(static_cast<ZSTD_CCtx*>(impl_->zstd));
        else
            ZSTD_freeDCtx(static_cast<ZSTD_DCtx*>(impl_->zstd));
#endif
        return;
    }
    if (impl_->format == Format::Brotli) {
#ifdef ZIP_WITH_BROTLI
        if (impl_->deflating)
            BrotliEncoderDestroyInstance(static_cast<BrotliEncoderState*>(impl_->brotli));
        else
            BrotliDecoderDestroyInstance(static_cast<BrotliDecoderState*>(impl_->brotli));
#endif
        return;
    }
    if (impl_->deflating)
        deflateEnd(&impl_->z);
    else
        inflateEnd(&impl_->z);
}

void Stream::reset()
{
#ifdef ZIP_WITH_ZSTD
    if (impl_->format == Format::Zstd) {
        if (impl_->deflating)
            ZSTD_CCtx_reset(static_cast<ZSTD_CCtx*>(impl_->zstd), ZSTD_reset_session_only);
        else
            ZSTD_DCtx_reset(static_cast<ZSTD_DCtx*>(impl_->zstd), ZSTD_reset_session_only);
        impl_->ended = false;
        impl_->zstdLast = 0;
        trailing_ = 0;
        return;
    }
#endif
#ifdef ZIP_WITH_BROTLI
    if (impl_->format == Format::Brotli) {
        // Brotli has no reset: a new state with the same settings.
        Options o = impl_->options;
        std::unique_ptr<Stream> fresh = impl_->deflating ? deflater(Format::Brotli, o) : inflater(Format::Brotli, o);
        if (fresh)
            std::swap(impl_, fresh->impl_);
        trailing_ = 0;
        return;
    }
#endif
    if (impl_->deflating)
        deflateReset(&impl_->z);
    else
        inflateReset(&impl_->z);
    impl_->ended = false;
    trailing_ = 0;
}

std::uint64_t Stream::totalIn() const noexcept { return ownTotals(impl_->format) ? impl_->zstdIn : impl_->z.total_in; }
std::uint64_t Stream::totalOut() const noexcept { return ownTotals(impl_->format) ? impl_->zstdOut : impl_->z.total_out; }

#ifdef ZIP_WITH_ZSTD
namespace {

/// Format::Zstd's write: frames out; or frames in, one after another, as `zstd -d` reads them.
Status zstdWrite(Stream::Impl& i, const void* data, std::size_t size, Flush flush, std::string& out, const char*& message)
{
    char chunk[64 * 1024];
    ZSTD_inBuffer in{data, size, 0};
    const bool whole = i.zstdIn == 0 && flush == Flush::Finish;
    i.zstdIn += size;
    if (i.deflating) {
        auto* c = static_cast<ZSTD_CCtx*>(i.zstd);
        if (whole && size > sizeof chunk) {
            // All of the input at once, and room for whatever it becomes: zstd then reads and writes with no copies.
            const std::size_t room = ZSTD_compressBound(size);
            const std::unique_ptr<char[]> buf(new char[room]);  // (only the pages the output reaches are touched)
            ZSTD_outBuffer o{buf.get(), room, 0};
            const std::size_t left = ZSTD_compressStream2(c, &o, &in, ZSTD_e_end);
            if (ZSTD_isError(left)) {
                message = ZSTD_getErrorName(left);
                return Status::Error;
            }
            out.append(buf.get(), o.pos);
            i.zstdOut += o.pos;
            if (left == 0) {
                i.ended = true;
                return Status::End;
            }
        }
        const ZSTD_EndDirective mode = flush == Flush::Finish ? ZSTD_e_end : flush == Flush::None ? ZSTD_e_continue : ZSTD_e_flush;
        for (;;) {
            ZSTD_outBuffer o{chunk, sizeof chunk, 0};
            const std::size_t left = ZSTD_compressStream2(c, &o, &in, mode);
            if (ZSTD_isError(left)) {
                message = ZSTD_getErrorName(left);
                return Status::Error;
            }
            out.append(chunk, o.pos);
            i.zstdOut += o.pos;
            if (mode == ZSTD_e_continue ? in.pos == in.size : left == 0)
                break;
        }
        if (mode == ZSTD_e_end) {
            i.ended = true;
            return Status::End;
        }
        return Status::Ok;
    }
    auto* d = static_cast<ZSTD_DCtx*>(i.zstd);
    for (;;) {
        ZSTD_outBuffer o{chunk, sizeof chunk, 0};
        const std::size_t before = in.pos;
        const std::size_t r = ZSTD_decompressStream(d, &o, &in);
        if (ZSTD_isError(r)) {
            message = ZSTD_getErrorName(r);
            return Status::Error;
        }
        // A call that read and wrote nothing (no input after a whole frame) says only how much the next frame wants.
        if (in.pos != before || o.pos != 0)
            i.zstdLast = r;
        if (o.pos) {
            if (i.options.maxOutput && i.zstdOut + o.pos > i.options.maxOutput) {
                message = "the output would pass the limit";
                return Status::TooLarge;
            }
            out.append(chunk, o.pos);
            i.zstdOut += o.pos;
        }
        if (o.pos == o.size || in.pos < in.size)
            continue;  // more may be waiting
        break;
    }
    if (flush == Flush::Finish) {
        if (i.zstdLast != 0) {
            message = "unexpected end of file";
            return Status::Error;
        }
        i.ended = true;
        return Status::End;
    }
    return Status::Ok;
}

}  // namespace
#endif

#ifdef ZIP_WITH_BROTLI
namespace {

/// Format::Brotli's write. Input after the end of a decoded stream counts as trailing.
Status brotliWrite(Stream::Impl& i, const void* data, std::size_t size, Flush flush, std::string& out, const char*& message,
                   std::size_t& trailing)
{
    std::uint8_t chunk[64 * 1024];
    std::size_t availIn = size;
    const std::uint8_t* nextIn = static_cast<const std::uint8_t*>(data);
    i.zstdIn += size;
    if (i.deflating) {
        auto* e = static_cast<BrotliEncoderState*>(i.brotli);
        const BrotliEncoderOperation op = flush == Flush::Finish ? BROTLI_OPERATION_FINISH
            : flush == Flush::None ? BROTLI_OPERATION_PROCESS : BROTLI_OPERATION_FLUSH;
        for (;;) {
            std::size_t availOut = sizeof chunk;
            std::uint8_t* nextOut = chunk;
            if (!BrotliEncoderCompressStream(e, op, &availIn, &nextIn, &availOut, &nextOut, nullptr)) {
                message = "brotli encoder error";
                return Status::Error;
            }
            const std::size_t produced = sizeof chunk - availOut;
            out.append(reinterpret_cast<const char*>(chunk), produced);
            i.zstdOut += produced;
            if (op == BROTLI_OPERATION_FINISH ? BrotliEncoderIsFinished(e)
                                              : availIn == 0 && !BrotliEncoderHasMoreOutput(e))
                break;
        }
        if (op == BROTLI_OPERATION_FINISH) {
            i.ended = true;
            return Status::End;
        }
        return Status::Ok;
    }
    auto* d = static_cast<BrotliDecoderState*>(i.brotli);
    for (;;) {
        std::size_t availOut = sizeof chunk;
        std::uint8_t* nextOut = chunk;
        const BrotliDecoderResult r = BrotliDecoderDecompressStream(d, &availIn, &nextIn, &availOut, &nextOut, nullptr);
        const std::size_t produced = sizeof chunk - availOut;
        if (produced) {
            if (i.options.maxOutput && i.zstdOut + produced > i.options.maxOutput) {
                message = "the output would pass the limit";
                return Status::TooLarge;
            }
            out.append(reinterpret_cast<const char*>(chunk), produced);
            i.zstdOut += produced;
        }
        switch (r) {
            case BROTLI_DECODER_RESULT_ERROR:
                message = BrotliDecoderErrorString(BrotliDecoderGetErrorCode(d));
                return Status::Error;
            case BROTLI_DECODER_RESULT_SUCCESS:
                i.ended = true;
                trailing = availIn;
                return Status::End;
            case BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT: continue;
            case BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT: break;
        }
        if (flush == Flush::Finish) {
            message = "unexpected end of file";
            return Status::Error;
        }
        return Status::Ok;
    }
}

}  // namespace
#endif

Status Stream::write(const void* data, std::size_t size, Flush flush, std::string& out)
{
    Impl& i = *impl_;
#ifdef ZIP_WITH_ZSTD
    if (i.format == Format::Zstd) {
        if (i.ended)
            return Status::End;
        return zstdWrite(i, data, size, flush, out, message_);
    }
#endif
#ifdef ZIP_WITH_BROTLI
    if (i.format == Format::Brotli) {
        if (i.ended) {
            trailing_ += size;
            return Status::End;
        }
        return brotliWrite(i, data, size, flush, out, message_, trailing_);
    }
#endif
    if (i.ended) {
        trailing_ += size;
        return Status::End;
    }
    z_stream& z = i.z;
    z.next_in = const_cast<Bytef*>(static_cast<const Bytef*>(data));
    z.avail_in = uInt(size);
    // Inflating takes no flush mode: Z_FINISH there means "the output buffer is large enough", which a chunk is not.
    const int mode = i.deflating ? zflush(flush, true) : Z_NO_FLUSH;
    char chunk[64 * 1024];
    for (;;) {
        z.next_out = reinterpret_cast<Bytef*>(chunk);
        z.avail_out = sizeof chunk;
        int rc = i.deflating ? ::deflate(&z, mode) : ::inflate(&z, mode);
        if (rc == Z_NEED_DICT && !i.deflating && !i.options.dictionary.empty()) {
            inflateSetDictionary(&z, reinterpret_cast<const Bytef*>(i.options.dictionary.data()), uInt(i.options.dictionary.size()));
            rc = ::inflate(&z, mode);
        }
        const std::size_t produced = sizeof chunk - z.avail_out;
        if (produced) {
            if (!i.deflating && i.options.maxOutput && z.total_out > i.options.maxOutput) {
                message_ = "the output would pass the limit";
                return Status::TooLarge;
            }
            out.append(chunk, produced);
        }
        if (rc == Z_STREAM_END) {
            i.ended = true;
            trailing_ = z.avail_in;
            return Status::End;
        }
        if (rc != Z_OK && rc != Z_BUF_ERROR) {
            message_ = z.msg ? z.msg : rc == Z_DATA_ERROR ? "invalid data" : rc == Z_NEED_DICT ? "missing dictionary" : "zlib error";
            return Status::Error;
        }
        if (produced == sizeof chunk)
            continue;  // the chunk filled: more may be waiting
        if (z.avail_in > 0)
            continue;
        // All input taken and the output did not fill: done for this call.
        if (!i.deflating && flush == Flush::Finish) {
            message_ = "unexpected end of file";
            return Status::Error;
        }
        if (i.deflating && mode == Z_FINISH)
            continue;  // deflate ends with Z_STREAM_END
        return Status::Ok;
    }
}

#ifdef ZIP_WITH_LIBDEFLATE
namespace {

/// Data from this size on is looked at first, and compressed in parts.
constexpr std::size_t kLargeData = 128 * 1024;
constexpr std::size_t kLeastPart = 64 * 1024, kMostPart = 256 * 1024;

/// The thread's compressor for `level`, or null. One is kept: to make one costs as much as to compress some hundred bytes.
libdeflate_compressor* compressorOf(int level) noexcept
{
    struct Free
    {
        void operator()(libdeflate_compressor* c) const noexcept { libdeflate_free_compressor(c); }
    };
    thread_local std::unique_ptr<libdeflate_compressor, Free> kept;
    thread_local int keptLevel = 0;
    if (!kept || keptLevel != level) {
        kept.reset(libdeflate_alloc_compressor(level));
        keptLevel = level;
    }
    return kept.get();
}

/// Whether libdeflate can do this call as zlib would: a 32 KiB window, no dictionary, the default strategy.
bool libdeflateFits(Format format, const Options& o)
{
    return (format == Format::Zlib || format == Format::Gzip || format == Format::Raw || format == Format::Auto)
        && o.dictionary.empty() && o.windowBits == 15 && o.strategy == 0 && o.level >= -1 && o.level <= 9;
}

/// A part of the output: a raw deflate stream, or the beginning of one.
struct Piece
{
    std::unique_ptr<char[]> bytes;  ///< (not zero-filled, as below)
    std::size_t size = 0;           ///< 0: it failed
};

/// Compresses `in`; unless it is the `last` part, another can follow it.
Piece deflatePart(std::string_view in, int level, bool last) noexcept
{
    Piece p;
    libdeflate_compressor* const c = compressorOf(level);
    if (!c)
        return p;
    const std::size_t room = libdeflate_deflate_compress_bound(c, in.size());
    p.bytes.reset(new (std::nothrow) char[room + detail::kJoinRoom]);
    if (p.bytes)
        p.size = libdeflate_deflate_compress(c, in.data(), in.size(), p.bytes.get(), room);
    if (p.size && !last)
        p.size = detail::deflateToJoin(reinterpret_cast<std::uint8_t*>(p.bytes.get()), p.size);
    return p;
}

/// The wrapper of `format` around a raw deflate stream, the same as libdeflate's: what goes before it, and after it.
void appendHead(Format format, int level, std::string& out)
{
    if (format == Format::Gzip)
        out.append(std::string("\x1f\x8b\x08\0\0\0\0\0", 8)).append({level < 2 ? '\x04' : level < 8 ? '\0' : '\x02', '\xff'});
    else if (format == Format::Zlib)
        out.append({'\x78', level < 2 ? '\x01' : level < 6 ? '\x5e' : level < 8 ? '\x9c' : '\xda'});
}
void appendTail(Format format, std::uint32_t check, std::size_t size, std::string& out)
{
    const auto put = [&](std::uint32_t v, bool low) {
        for (int i = 0; i < 4; ++i)
            out += char(v >> 8 * (low ? i : 3 - i));
    };
    if (format == Format::Gzip) {
        put(check, true);
        put(std::uint32_t(size), true);
    } else if (format == Format::Zlib) {
        put(check, false);
    }
}

/// Large data: what it begins with goes to `deflateFewMatches` when it has few matches; the rest goes to libdeflate, with
/// `threads` in parts. False when neither applies, or on a failure: nothing is in `out` then.
bool deflateLarge(Format format, std::string_view data, std::string& out, int level, unsigned threads)
{
    Piece first;
    std::size_t read = 0;
    if (level <= 6) {  // (Above it the size is what counts.)
        first.bytes.reset(new char[detail::deflateBound(data.size())]);
        const detail::Deflated d = detail::deflateFewMatches(
            reinterpret_cast<const std::uint8_t*>(data.data()), data.size(), reinterpret_cast<std::uint8_t*>(first.bytes.get()));
        read = d.read;
        first.size = d.written;
    }
    if (!read && !threads)
        return false;
    // Even parts, four until they are large (each one makes the output a little larger). Their number depends on the size
    // only: the output is the same on every machine.
    const std::string_view rest = data.substr(read);
    const std::size_t part = std::clamp((rest.size() + 3) / 4, kLeastPart, kMostPart);
    const std::size_t parts = threads ? (rest.size() + part - 1) / part : !rest.empty();
    std::vector<Piece> pieces(parts);
    std::uint32_t check = 0;
    std::atomic<std::size_t> next{0};
    const auto work = [&]() noexcept {
        for (std::size_t i; (i = next.fetch_add(1, std::memory_order_relaxed)) <= parts;) {
            if (i < parts) {
                const std::size_t from = rest.size() * i / parts, to = rest.size() * (i + 1) / parts;
                pieces[i] = deflatePart(rest.substr(from, to - from), level, i + 1 == parts);
            } else if (format == Format::Gzip) {
                check = libdeflate_crc32(0, data.data(), data.size());
            } else if (format == Format::Zlib) {
                check = libdeflate_adler32(1, data.data(), data.size());
            }
        }
    };
    std::vector<std::thread> helpers;
    helpers.reserve(threads);
    try {
        while (helpers.size() + 1 < std::min<std::size_t>(threads, parts))
            helpers.emplace_back(work);
    } catch (const std::system_error&) {
        // No more threads: those there are do the work.
    }
    work();
    for (std::thread& t : helpers)
        t.join();
    std::size_t total = first.size + 18;
    for (const Piece& p : pieces) {
        if (!p.size)
            return false;
        total += p.size;
    }
    out.reserve(out.size() + total);
    appendHead(format, level, out);
    if (read)
        out.append(first.bytes.get(), first.size);
    for (const Piece& p : pieces)
        out.append(p.bytes.get(), p.size);
    appendTail(format, check, data.size(), out);
    return true;
}

Status fastDeflate(Format format, std::string_view data, std::string& out, const Options& o)
{
    const int level = o.level < 0 ? 6 : o.level;
    if (level == 6 && data.size() <= detail::kChainsMost) {
        const std::unique_ptr<char[]> raw(new char[detail::deflateBound(data.size())]);
        const std::size_t n = detail::deflateChains(reinterpret_cast<const std::uint8_t*>(data.data()), data.size(),
                                                    reinterpret_cast<std::uint8_t*>(raw.get()));
        if (n) {
            out.reserve(out.size() + n + 18);
            appendHead(format, level, out);
            out.append(raw.get(), n);
            appendTail(format,
                       format == Format::Gzip   ? libdeflate_crc32(0, data.data(), data.size())
                       : format == Format::Zlib ? libdeflate_adler32(1, data.data(), data.size())
                                                : 0,
                       data.size(), out);
            return Status::Ok;
        }
    }
    // (Below that size the first look and the threads cost too much for what they may save.)
    if (level >= 1 && data.size() >= kLargeData && deflateLarge(format, data, out, level, o.threads))
        return Status::Ok;
    libdeflate_compressor* const c = compressorOf(level);
    if (!c)
        return Status::Error;
    using Bound = std::size_t (*)(libdeflate_compressor*, std::size_t);
    using Compress = std::size_t (*)(libdeflate_compressor*, const void*, std::size_t, void*, std::size_t);
    const bool gzip = format == Format::Gzip, raw = format == Format::Raw;
    const Bound bound = gzip ? libdeflate_gzip_compress_bound : raw ? libdeflate_deflate_compress_bound : libdeflate_zlib_compress_bound;
    const Compress compress = gzip ? libdeflate_gzip_compress : raw ? libdeflate_deflate_compress : libdeflate_zlib_compress;
    const std::size_t room = bound(c, data.size());
    // Not zero-filled: only the pages the output reaches are touched.
    std::unique_ptr<char[]> buf(new char[room]);
    const std::size_t n = compress(c, data.data(), data.size(), buf.get(), room);
    if (n == 0)
        return Status::Error;
    out.append(buf.get(), n);
    return Status::Ok;
}

/// Ok, TooLarge, or Error when zlib must do it (bad or cut data: zlib gives the message).
Status fastInflate(Format format, std::string_view data, std::string& out, const Options& o)
{
    const auto* in = reinterpret_cast<const std::uint8_t*>(data.data());
    if (format == Format::Auto)
        format = data.size() >= 2 && in[0] == 0x1f && in[1] == 0x8b ? Format::Gzip : Format::Zlib;
    // Deflate packs at most 1032 bytes into one: no guess needs to be larger.
    const std::size_t most = data.size() * 1032 + 64;
    std::size_t guess = data.size() * 4 + 64;
    if (format == Format::Gzip && data.size() >= 18) {
        const std::size_t isize = std::size_t(in[data.size() - 4]) | std::size_t(in[data.size() - 3]) << 8
            | std::size_t(in[data.size() - 2]) << 16 | std::size_t(in[data.size() - 1]) << 24;
        guess = isize + 1;  // one byte more: a member that fills the room exactly is not mistaken for a short one
    }
    guess = std::min(guess, most);
    if (o.maxOutput)
        guess = std::min(guess, o.maxOutput + 1);
    libdeflate_decompressor* d = libdeflate_alloc_decompressor();
    if (!d)
        return Status::Error;
    const std::size_t base = out.size();
    std::size_t at = 0, produced = 0;
    Status st = Status::Ok;
    for (;;) {
        std::size_t room = guess;
        std::size_t used = 0, made = 0;
        libdeflate_result r;
        for (;;) {
            resizeToFill(out, base + produced + room);
            char* dst = out.data() + base + produced;
            r = format == Format::Gzip ? libdeflate_gzip_decompress_ex(d, in + at, data.size() - at, dst, room, &used, &made)
                : format == Format::Zlib ? libdeflate_zlib_decompress_ex(d, in + at, data.size() - at, dst, room, &used, &made)
                : libdeflate_deflate_decompress_ex(d, in + at, data.size() - at, dst, room, &used, &made);
            if (r != LIBDEFLATE_INSUFFICIENT_SPACE)
                break;
            if (o.maxOutput && produced + room > o.maxOutput)
                break;
            room *= 2;
            if (o.maxOutput)
                room = std::min(room, o.maxOutput - produced + 1);
        }
        if (r == LIBDEFLATE_INSUFFICIENT_SPACE) {
            st = Status::TooLarge;
            break;
        }
        if (r != LIBDEFLATE_SUCCESS) {
            st = Status::Error;
            break;
        }
        produced += made;
        at += used;
        if (o.maxOutput && produced > o.maxOutput) {
            st = Status::TooLarge;
            break;
        }
        // Another gzip member, as gunzip takes it; any other trailing bytes are ignored, as with zlib.
        if (format != Format::Gzip || at >= data.size() || in[at] != 0x1f)
            break;
        guess = std::min(data.size() - at, std::size_t(1) << 20) * 4 + 64;
    }
    libdeflate_free_decompressor(d);
    out.resize(st == Status::Ok ? base + produced : base);
    return st;
}

}  // namespace
#endif

Status deflate(Format format, std::string_view data, std::string& out, const Options& options)
{
#ifdef ZIP_WITH_LIBDEFLATE
    if (libdeflateFits(format, options))
        return fastDeflate(format == Format::Auto ? Format::Zlib : format, data, out, options);
#endif
    auto s = Stream::deflater(format, options);
    if (!s)
        return Status::Error;
    const Status st = s->write(data.data(), data.size(), Flush::Finish, out);
    return st == Status::End ? Status::Ok : st;
}

Status inflate(Format format, std::string_view data, std::string& out, const Options& options, const char** message)
{
#ifdef ZIP_WITH_LIBDEFLATE
    if (libdeflateFits(format, options)) {
        const Status st = fastInflate(format, data, out, options);
        if (st != Status::Error) {
            if (message)
                *message = st == Status::TooLarge ? "the output would pass the limit" : "";
            return st;
        }
    }
#endif
#ifdef ZIP_WITH_ZSTD
    if (format == Format::Zstd && ZSTD_findFrameCompressedSize(data.data(), data.size()) == data.size()) {
        // One frame that names its size: decoded straight into place, no chunks.
        const unsigned long long size = ZSTD_getFrameContentSize(data.data(), data.size());
        // A size the frame names is believed up to 256 MiB whatever the ratio (text of one repeated line packs 10,000 to 1),
        // and past it up to 2,048 to 1: a forged header asks for no more than that.
        if (size != ZSTD_CONTENTSIZE_UNKNOWN && size != ZSTD_CONTENTSIZE_ERROR &&
            (size <= (256ull << 20) || size <= data.size() * 2048ull + 65536)) {
            if (options.maxOutput && size > options.maxOutput) {
                if (message)
                    *message = "the output would pass the limit";
                return Status::TooLarge;
            }
            const std::size_t base = out.size();
            resizeToFill(out, base + std::size_t(size));
            const std::size_t n = ZSTD_decompress(out.data() + base, std::size_t(size), data.data(), data.size());
            if (!ZSTD_isError(n) && n == size)
                return Status::Ok;
            out.resize(base);  // zstd's stream gives the message
        }
    }
#endif
    auto s = Stream::inflater(format, options);
    if (!s)
        return Status::Error;
    std::size_t at = 0;
    for (;;) {
        const Status st = s->write(data.data() + at, data.size() - at, Flush::Finish, out);
        if (st == Status::End && (format == Format::Gzip || format == Format::Auto) && s->trailing() > 0) {
            // Another gzip member follows: inflate it too, as gunzip does.
            at = data.size() - s->trailing();
            if (static_cast<unsigned char>(data[at]) != 0x1f)
                return Status::Ok;  // trailing garbage after a member is ignored, as zlib's gzread does
            s->reset();
            continue;
        }
        if (message)
            *message = s->message();
        return st == Status::End ? Status::Ok : st;
    }
}

std::uint32_t crc32(std::string_view data, std::uint32_t initial) noexcept
{
#ifdef ZIP_WITH_LIBDEFLATE
    return libdeflate_crc32(initial, data.data(), data.size());
#else
    return std::uint32_t(::crc32(initial, reinterpret_cast<const Bytef*>(data.data()), uInt(data.size())));
#endif
}

}  // namespace zip
