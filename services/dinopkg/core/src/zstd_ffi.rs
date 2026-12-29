use core::ffi::{CStr, c_char, c_int, c_ulonglong, c_void};

use crate::error::{DinopkgError, Result};

const ZSTD_CONTENTSIZE_UNKNOWN: c_ulonglong = u64::MAX;
const ZSTD_CONTENTSIZE_ERROR: c_ulonglong = u64::MAX - 1;
const DEFAULT_COMPRESSION_LEVEL: c_int = 6;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

#[repr(C)]
struct ZstdInBuffer {
    src: *const c_void,
    size: usize,
    pos: usize,
}

#[repr(C)]
struct ZstdOutBuffer {
    dst: *mut c_void,
    size: usize,
    pos: usize,
}

#[repr(C)]
struct ZstdDStream {
    _private: [u8; 0],
}

unsafe extern "C" {
    fn ZSTD_compress(
        dst: *mut c_void,
        dst_capacity: usize,
        src: *const c_void,
        src_size: usize,
        compression_level: c_int,
    ) -> usize;
    fn ZSTD_decompress(
        dst: *mut c_void,
        dst_capacity: usize,
        src: *const c_void,
        compressed_size: usize,
    ) -> usize;
    fn ZSTD_compressBound(src_size: usize) -> usize;
    fn ZSTD_getFrameContentSize(src: *const c_void, src_size: usize) -> c_ulonglong;
    fn ZSTD_isError(code: usize) -> u32;
    fn ZSTD_getErrorName(code: usize) -> *const c_char;
    fn ZSTD_createDStream() -> *mut ZstdDStream;
    fn ZSTD_freeDStream(zds: *mut ZstdDStream) -> usize;
    fn ZSTD_initDStream(zds: *mut ZstdDStream) -> usize;
    fn ZSTD_decompressStream(
        zds: *mut ZstdDStream,
        output: *mut ZstdOutBuffer,
        input: *mut ZstdInBuffer,
    ) -> usize;
}

fn zstd_err(code: usize, context: &str) -> DinopkgError {
    let msg = unsafe {
        let ptr = ZSTD_getErrorName(code);
        if ptr.is_null() {
            "unknown zstd error".to_owned()
        } else {
            CStr::from_ptr(ptr).to_string_lossy().into_owned()
        }
    };
    DinopkgError::Zstd(format!("{context}: {msg}"))
}

/// Compresses `input` into a single Zstandard frame using `libzstd`.
pub fn compress_zstd(input: &[u8]) -> Result<Vec<u8>> {
    compress_zstd_level(input, DEFAULT_COMPRESSION_LEVEL)
}

/// Compresses `input` at an explicit Zstandard compression level.
pub fn compress_zstd_level(input: &[u8], level: i32) -> Result<Vec<u8>> {
    let bound = unsafe { ZSTD_compressBound(input.len()) };
    if bound == 0 && !input.is_empty() {
        return Err(DinopkgError::Zstd(
            "input exceeds ZSTD_MAX_INPUT_SIZE".to_owned(),
        ));
    }
    let mut dst = vec![0u8; bound.max(64)];
    let src_ptr = if input.is_empty() {
        core::ptr::NonNull::dangling().as_ptr()
    } else {
        input.as_ptr() as *const c_void
    };
    let written = unsafe {
        ZSTD_compress(
            dst.as_mut_ptr() as *mut c_void,
            dst.len(),
            src_ptr,
            input.len(),
            level as c_int,
        )
    };
    if unsafe { ZSTD_isError(written) } != 0 {
        return Err(zstd_err(written, "ZSTD_compress"));
    }
    dst.truncate(written);
    Ok(dst)
}

/// Decompresses one or more Zstandard frames while enforcing a strict `max_output_bytes` ceiling.
pub fn decompress_zstd(compressed: &[u8], max_output_bytes: usize) -> Result<Vec<u8>> {
    if compressed.is_empty() {
        return Err(DinopkgError::Zstd("empty zstd input".to_owned()));
    }
    let frame_size =
        unsafe { ZSTD_getFrameContentSize(compressed.as_ptr() as *const c_void, compressed.len()) };
    if frame_size == ZSTD_CONTENTSIZE_ERROR {
        return Err(DinopkgError::Zstd(
            "invalid zstd frame header or corrupted magic".to_owned(),
        ));
    }
    if frame_size != ZSTD_CONTENTSIZE_UNKNOWN {
        let exact_usize = usize::try_from(frame_size).map_err(|_| {
            DinopkgError::Zstd("frame content size exceeds platform address space".to_owned())
        })?;
        if exact_usize > max_output_bytes {
            return Err(DinopkgError::Zstd(format!(
                "decompressed size {exact_usize} exceeds limit {max_output_bytes}"
            )));
        }
        let mut out = vec![0u8; exact_usize];
        let dst_ptr = if exact_usize == 0 {
            core::ptr::NonNull::dangling().as_ptr()
        } else {
            out.as_mut_ptr() as *mut c_void
        };
        let written = unsafe {
            ZSTD_decompress(
                dst_ptr,
                exact_usize,
                compressed.as_ptr() as *const c_void,
                compressed.len(),
            )
        };
        if unsafe { ZSTD_isError(written) } != 0 {
            return Err(zstd_err(written, "ZSTD_decompress"));
        }
        out.truncate(written);
        return Ok(out);
    }

    decompress_zstd_streaming(compressed, max_output_bytes)
}

fn decompress_zstd_streaming(compressed: &[u8], max_output_bytes: usize) -> Result<Vec<u8>> {
    struct DStreamGuard(*mut ZstdDStream);
    impl Drop for DStreamGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    ZSTD_freeDStream(self.0);
                }
            }
        }
    }

    let dstream = unsafe { ZSTD_createDStream() };
    if dstream.is_null() {
        return Err(DinopkgError::Zstd("ZSTD_createDStream returned null".to_owned()));
    }
    let _guard = DStreamGuard(dstream);

    let init_rc = unsafe { ZSTD_initDStream(dstream) };
    if unsafe { ZSTD_isError(init_rc) } != 0 {
        return Err(zstd_err(init_rc, "ZSTD_initDStream"));
    }

    let mut input = ZstdInBuffer {
        src: compressed.as_ptr() as *const c_void,
        size: compressed.len(),
        pos: 0,
    };
    let mut out = Vec::new();
    let mut scratch = vec![0u8; STREAM_CHUNK_BYTES];
    let mut last_ret = 1usize;

    while input.pos < input.size || last_ret > 0 {
        let mut output = ZstdOutBuffer {
            dst: scratch.as_mut_ptr() as *mut c_void,
            size: scratch.len(),
            pos: 0,
        };
        let ret = unsafe { ZSTD_decompressStream(dstream, &mut output, &mut input) };
        if unsafe { ZSTD_isError(ret) } != 0 {
            return Err(zstd_err(ret, "ZSTD_decompressStream"));
        }
        if out.len().saturating_add(output.pos) > max_output_bytes {
            return Err(DinopkgError::Zstd(format!(
                "streaming decompressed output exceeds limit {max_output_bytes}"
            )));
        }
        out.extend_from_slice(&scratch[..output.pos]);
        if ret == 0 && input.pos == input.size {
            break;
        }
        if output.pos == 0 && ret > 0 && input.pos == input.size {
            return Err(DinopkgError::Zstd(
                "truncated zstd stream before end of frame".to_owned(),
            ));
        }
        last_ret = ret;
    }

    Ok(out)
}
