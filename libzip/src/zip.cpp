// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "zip/zip.hpp"

#include <zlib.h>
#ifdef ZIP_WITH_ZSTD
#include <zstd.h>
#endif

#include <cstring>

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
    std::uint64_t zstdIn = 0, zstdOut = 0;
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

namespace {

int bitsFor(Format format, int windowBits, bool deflating)
{
    switch (format) {
        case Format::Zlib: return windowBits;
        case Format::Gzip: return windowBits + 16;
        case Format::Raw: return -windowBits;
        case Format::Auto: return deflating ? windowBits : windowBits + 32;
        case Format::Zstd: break;  // not zlib's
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
    if (impl_->deflating)
        deflateReset(&impl_->z);
    else
        inflateReset(&impl_->z);
    impl_->ended = false;
    trailing_ = 0;
}

std::uint64_t Stream::totalIn() const noexcept { return impl_->format == Format::Zstd ? impl_->zstdIn : impl_->z.total_in; }
std::uint64_t Stream::totalOut() const noexcept { return impl_->format == Format::Zstd ? impl_->zstdOut : impl_->z.total_out; }

#ifdef ZIP_WITH_ZSTD
namespace {

/// Format::Zstd's write: frames out; or frames in, one after another, as `zstd -d` reads them.
Status zstdWrite(Stream::Impl& i, const void* data, std::size_t size, Flush flush, std::string& out, const char*& message)
{
    char chunk[64 * 1024];
    ZSTD_inBuffer in{data, size, 0};
    i.zstdIn += size;
    if (i.deflating) {
        auto* c = static_cast<ZSTD_CCtx*>(i.zstd);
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

Status deflate(Format format, std::string_view data, std::string& out, const Options& options)
{
    auto s = Stream::deflater(format, options);
    if (!s)
        return Status::Error;
    const Status st = s->write(data.data(), data.size(), Flush::Finish, out);
    return st == Status::End ? Status::Ok : st;
}

Status inflate(Format format, std::string_view data, std::string& out, const Options& options, const char** message)
{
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
    return std::uint32_t(::crc32(initial, reinterpret_cast<const Bytef*>(data.data()), uInt(data.size())));
}

}  // namespace zip
