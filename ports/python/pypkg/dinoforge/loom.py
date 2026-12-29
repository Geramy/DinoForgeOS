"""Zero-copy VMO tensors and GIL-free async Loom GPU/NPU compute bridge (`dinoforge.loom`).

Binds to the native `_dinoforge_loom` CPython C-extension (loaded via `ld-dino.so` on
DinoForgeOS) or `libdinoforge_loom_py` via `ctypes.CDLL` on host systems (both releasing
the Python GIL across every native compute and compilation call), falling back cleanly to a
pure-Python reference implementation when neither native library is present.
"""

from __future__ import annotations

try:
    import ctypes
except ImportError:  # pragma: no cover - e.g. minimal target without libffi
    ctypes = None  # type: ignore[assignment]

try:
    import _dinoforge_loom as _C_EXT  # type: ignore[import-not-found]
except ImportError:
    _C_EXT = None

import hashlib
import math
import os
import sys
from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path
from typing import Iterable, Sequence

DF_LOOM_OK = 0
DF_LOOM_ACCEL_ACTIVE = 0xFFFFFFFF


class Device(IntEnum):
    """DinoForgeOS Loom GPU & NPU compute accelerators."""

    AMD_RDNA35 = 0
    AMD_XDNA2_NPU = 1
    APPLE_M5_AGX = 2
    APPLE_M5_ANE = 3
    QCOM_ADRENO8XX = 4
    QCOM_HEXAGON_NPU = 5
    NVIDIA_MAXWELL_GM20B = 6
    CPU_SIMD = 7


class DType(IntEnum):
    """Supported tensor element data types."""

    F32 = 0
    F16 = 1
    BF16 = 2
    I8 = 3
    U8 = 4

    @property
    def elem_size(self) -> int:
        if self is DType.F32:
            return 4
        if self in (DType.F16, DType.BF16):
            return 2
        return 1


class MemoryPathKind(IntEnum):
    """Memory transport path between Python and the Loom accelerator."""

    ZERO_COPY_UNIFIED = 0
    DMA_FILE_TO_GPU = 1
    HOST_PINNED_STAGING = 2


_ACCELERATOR_METADATA: dict[Device, dict[str, object]] = {
    Device.AMD_RDNA35: {
        "name": "AMD RDNA 3.5/4 GPU",
        "packet_format": "PM4/AQL",
        "is_npu": False,
        "memory_path": MemoryPathKind.ZERO_COPY_UNIFIED,
    },
    Device.AMD_XDNA2_NPU: {
        "name": "AMD XDNA 2 NPU",
        "packet_format": "AIE2P-XDNA2-BD",
        "is_npu": True,
        "memory_path": MemoryPathKind.ZERO_COPY_UNIFIED,
    },
    Device.APPLE_M5_AGX: {
        "name": "Apple M5 AGX GPU",
        "packet_format": "AGX-CDM",
        "is_npu": False,
        "memory_path": MemoryPathKind.ZERO_COPY_UNIFIED,
    },
    Device.APPLE_M5_ANE: {
        "name": "Apple M5 ANE",
        "packet_format": "ANE-HWX",
        "is_npu": True,
        "memory_path": MemoryPathKind.ZERO_COPY_UNIFIED,
    },
    Device.QCOM_ADRENO8XX: {
        "name": "Qualcomm Adreno 810/830 GPU",
        "packet_format": "Adreno-PM4-Type7",
        "is_npu": False,
        "memory_path": MemoryPathKind.ZERO_COPY_UNIFIED,
    },
    Device.QCOM_HEXAGON_NPU: {
        "name": "Qualcomm Hexagon v79 NPU",
        "packet_format": "Hexagon-HVX-FastRPC",
        "is_npu": True,
        "memory_path": MemoryPathKind.ZERO_COPY_UNIFIED,
    },
    Device.NVIDIA_MAXWELL_GM20B: {
        "name": "NVIDIA Maxwell GM20B GPU",
        "packet_format": "Maxwell-GPFIFO-QMD",
        "is_npu": False,
        "memory_path": MemoryPathKind.ZERO_COPY_UNIFIED,
    },
    Device.CPU_SIMD: {
        "name": "Portable CPU SIMD",
        "packet_format": "Loom-WideVector-IR",
        "is_npu": False,
        "memory_path": MemoryPathKind.ZERO_COPY_UNIFIED,
    },
}


if ctypes is not None:
    class _CDmaDescriptor(ctypes.Structure):
        _fields_ = [
            ("vmo_id", ctypes.c_uint64),
            ("phys_or_va_addr", ctypes.c_uint64),
            ("byte_offset", ctypes.c_uint64),
            ("byte_len", ctypes.c_uint64),
            ("align_bytes", ctypes.c_uint32),
            ("path_kind", ctypes.c_uint32),
            ("flags", ctypes.c_uint32),
            ("_reserved", ctypes.c_uint32),
        ]


    class _CLoomStats(ctypes.Structure):
        _fields_ = [
            ("zero_copy_bytes", ctypes.c_uint64),
            ("cache_hits", ctypes.c_uint64),
            ("cache_misses", ctypes.c_uint64),
            ("dispatches", ctypes.c_uint64),
            ("batches_submitted", ctypes.c_uint64),
            ("completed_fences", ctypes.c_uint64),
            ("active_accelerator", ctypes.c_uint32),
            ("cached_kernels", ctypes.c_uint32),
        ]


@dataclass(frozen=True)
class DmaDescriptor:
    """Zero-copy VMO DMA descriptor exported to Loom GPU/NPU command queues."""

    vmo_id: int
    phys_or_va_addr: int
    byte_offset: int
    byte_len: int
    align_bytes: int
    path_kind: MemoryPathKind
    flags: int


@dataclass(frozen=True)
class RuntimeStats:
    """Runtime telemetry counters for zero-copy VMO transfers and kernel caching."""

    zero_copy_bytes: int
    cache_hits: int
    cache_misses: int
    dispatches: int
    batches_submitted: int
    completed_fences: int
    active_accelerator: Device
    cached_kernels: int
    native_backend: bool


@dataclass(frozen=True)
class CompiledKernelHandle:
    """Handle to a cached compiled `.lbin` Loom kernel."""

    kernel_id: int
    device: Device
    cache_hit: bool


def _candidate_lib_paths() -> list[Path]:
    env_path = os.environ.get("DINOFORGE_LOOM_LIB")
    candidates: list[Path] = []
    if env_path:
        candidates.append(Path(env_path))

    ext = ".dylib" if sys.platform == "darwin" else (".dll" if os.name == "nt" else ".so")
    lib_name = f"libdinoforge_loom_py{ext}"
    pkg_dir = Path(__file__).resolve().parent
    port_root = pkg_dir.parent.parent
    crate_target = port_root / "dinoforge-loom-py" / "target"
    for profile in ("release", "debug"):
        candidates.append(crate_target / profile / lib_name)
    candidates.append(Path("/lib") / lib_name)
    candidates.append(Path("/usr/lib") / lib_name)
    candidates.append(Path(lib_name))
    return candidates


def _configure_native_lib(lib: object) -> object:
    c_void_p = ctypes.c_void_p
    c_size_p = ctypes.POINTER(ctypes.c_size_t)

    lib.df_loom_rt_create.argtypes = [ctypes.c_uint32]
    lib.df_loom_rt_create.restype = c_void_p

    lib.df_loom_rt_set_accelerator.argtypes = [c_void_p, ctypes.c_uint32]
    lib.df_loom_rt_set_accelerator.restype = ctypes.c_int32

    lib.df_loom_rt_destroy.argtypes = [c_void_p]
    lib.df_loom_rt_destroy.restype = None

    lib.df_loom_rt_stats.argtypes = [c_void_p, ctypes.POINTER(_CLoomStats)]
    lib.df_loom_rt_stats.restype = ctypes.c_int32

    lib.df_loom_tensor_alloc.argtypes = [c_void_p, c_size_p, ctypes.c_size_t, ctypes.c_uint32]
    lib.df_loom_tensor_alloc.restype = c_void_p

    lib.df_loom_tensor_view.argtypes = [c_void_p]
    lib.df_loom_tensor_view.restype = c_void_p

    lib.df_loom_tensor_data.argtypes = [c_void_p, c_size_p]
    lib.df_loom_tensor_data.restype = c_void_p

    lib.df_loom_tensor_dma_desc.argtypes = [c_void_p, ctypes.POINTER(_CDmaDescriptor)]
    lib.df_loom_tensor_dma_desc.restype = ctypes.c_int32

    lib.df_loom_tensor_free.argtypes = [c_void_p]
    lib.df_loom_tensor_free.restype = None

    lib.df_loom_compile_cached.argtypes = [
        c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.df_loom_compile_cached.restype = ctypes.c_int32

    lib.df_loom_dispatch_matmul.argtypes = [
        c_void_p,
        c_void_p,
        c_void_p,
        c_void_p,
        ctypes.POINTER(ctypes.c_uint64),
    ]
    lib.df_loom_dispatch_matmul.restype = ctypes.c_int32

    lib.df_loom_dispatch_relu.argtypes = [
        c_void_p,
        c_void_p,
        c_void_p,
        ctypes.POINTER(ctypes.c_uint64),
    ]
    lib.df_loom_dispatch_relu.restype = ctypes.c_int32

    lib.df_loom_dispatch_softmax.argtypes = [
        c_void_p,
        c_void_p,
        c_void_p,
        ctypes.POINTER(ctypes.c_uint64),
    ]
    lib.df_loom_dispatch_softmax.restype = ctypes.c_int32
    return lib


def _load_native_lib() -> object | None:
    if os.environ.get("DINOFORGE_LOOM_PURE_PYTHON") == "1":
        return None
    if ctypes is None:
        return None
    for path in _candidate_lib_paths():
        if path.is_file():
            try:
                return _configure_native_lib(ctypes.CDLL(str(path)))
            except OSError:
                continue
    return None


_USE_C_EXT: bool = _C_EXT is not None and os.environ.get("DINOFORGE_LOOM_PURE_PYTHON") != "1"
_NATIVE_LIB: object | None = None if _USE_C_EXT else _load_native_lib()


def _prod(shape: Sequence[int]) -> int:
    total = 1
    for dim in shape:
        if dim < 0:
            raise ValueError(f"negative tensor dimension: {dim}")
        total *= dim
    return total


def _flatten_nested(values: object) -> tuple[tuple[int, ...], list[float]]:
    if isinstance(values, (int, float)):
        return (1,), [float(values)]
    if not isinstance(values, (list, tuple)) or len(values) == 0:
        raise ValueError("tensor data must be a non-empty list or nested list")
    first = values[0]
    if isinstance(first, (list, tuple)):
        sub_shape: tuple[int, ...] | None = None
        flat: list[float] = []
        for item in values:
            s, f = _flatten_nested(item)
            if sub_shape is None:
                sub_shape = s
            elif s != sub_shape:
                raise ValueError("ragged nested sequence cannot form a rectangular tensor")
            flat.extend(f)
        assert sub_shape is not None
        return (len(values), *sub_shape), flat
    return (len(values),), [float(v) for v in values]


class Runtime:
    """Manages a Loom GPU/NPU compute context, compiled kernel cache, and zero-copy VMO pool."""

    def __init__(self, device: Device = Device.AMD_RDNA35) -> None:
        self._device = Device(device)
        self._ext = _C_EXT if _USE_C_EXT else None
        self._lib = _NATIVE_LIB
        self._handle: int | None = None
        self._py_cache: dict[tuple[str, int], int] = {}
        self._py_next_kid = 1
        self._py_next_vmo = 1
        self._py_zero_copy_bytes = 0
        self._py_hits = 0
        self._py_misses = 0
        self._py_dispatches = 0
        self._py_fences = 0

        if self._ext is not None:
            handle = self._ext.rt_create(int(self._device))
            if not handle:
                raise RuntimeError(f"df_loom_rt_create failed for device {self._device!r}")
            self._handle = int(handle)
        elif self._lib is not None:
            handle = self._lib.df_loom_rt_create(int(self._device))
            if not handle:
                raise RuntimeError(f"df_loom_rt_create failed for device {self._device!r}")
            self._handle = int(handle)

    @property
    def is_native(self) -> bool:
        return (self._ext is not None or self._lib is not None) and self._handle is not None

    @property
    def device(self) -> Device:
        return self._device

    def set_device(self, device: Device) -> None:
        target = Device(device)
        if self.is_native:
            assert self._handle is not None
            if self._ext is not None:
                rc = self._ext.rt_set_accelerator(self._handle, int(target))
            else:
                assert self._lib is not None
                rc = self._lib.df_loom_rt_set_accelerator(ctypes.c_void_p(self._handle), int(target))
            if rc != DF_LOOM_OK:
                raise RuntimeError(f"df_loom_rt_set_accelerator failed with rc={rc}")
        self._device = target

    def close(self) -> None:
        if self._handle is not None:
            if self._ext is not None:
                self._ext.rt_destroy(self._handle)
                self._handle = None
            elif self._lib is not None:
                self._lib.df_loom_rt_destroy(ctypes.c_void_p(self._handle))
                self._handle = None

    def __enter__(self) -> Runtime:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()

    def compile_kernel(
        self, source: str, device: Device | None = None
    ) -> CompiledKernelHandle:
        target = self._device if device is None else Device(device)
        if not source.strip():
            raise ValueError("Loom kernel source cannot be empty")
        if self.is_native:
            assert self._handle is not None
            encoded = source.encode("utf-8")
            accel_arg = DF_LOOM_ACCEL_ACTIVE if device is None else int(target)
            if self._ext is not None:
                rc, kid_val, hit_val = self._ext.compile_cached(self._handle, encoded, accel_arg)
                if rc != DF_LOOM_OK:
                    raise RuntimeError(f"df_loom_compile_cached failed with rc={rc}")
                return CompiledKernelHandle(
                    kernel_id=int(kid_val),
                    device=target,
                    cache_hit=bool(hit_val),
                )
            assert self._lib is not None
            kid = ctypes.c_uint64(0)
            hit = ctypes.c_uint32(0)
            rc = self._lib.df_loom_compile_cached(
                ctypes.c_void_p(self._handle),
                encoded,
                len(encoded),
                accel_arg,
                ctypes.byref(kid),
                ctypes.byref(hit),
            )
            if rc != DF_LOOM_OK:
                raise RuntimeError(f"df_loom_compile_cached failed with rc={rc}")
            return CompiledKernelHandle(
                kernel_id=int(kid.value),
                device=target,
                cache_hit=bool(hit.value),
            )

        digest = hashlib.sha256(source.strip().encode("utf-8")).hexdigest()
        key = (digest, int(target))
        if key in self._py_cache:
            self._py_hits += 1
            return CompiledKernelHandle(self._py_cache[key], target, True)
        self._py_misses += 1
        kid_val = self._py_next_kid
        self._py_next_kid += 1
        self._py_cache[key] = kid_val
        return CompiledKernelHandle(kid_val, target, False)

    def stats(self) -> RuntimeStats:
        if self.is_native:
            assert self._handle is not None
            if self._ext is not None:
                zcb, hits, misses, disp, batches, fences, accel, cached = self._ext.rt_stats(self._handle)
                return RuntimeStats(
                    zero_copy_bytes=int(zcb),
                    cache_hits=int(hits),
                    cache_misses=int(misses),
                    dispatches=int(disp),
                    batches_submitted=int(batches),
                    completed_fences=int(fences),
                    active_accelerator=Device(int(accel)),
                    cached_kernels=int(cached),
                    native_backend=True,
                )
            assert self._lib is not None
            raw = _CLoomStats()
            rc = self._lib.df_loom_rt_stats(ctypes.c_void_p(self._handle), ctypes.byref(raw))
            if rc != DF_LOOM_OK:
                raise RuntimeError(f"df_loom_rt_stats failed with rc={rc}")
            return RuntimeStats(
                zero_copy_bytes=int(raw.zero_copy_bytes),
                cache_hits=int(raw.cache_hits),
                cache_misses=int(raw.cache_misses),
                dispatches=int(raw.dispatches),
                batches_submitted=int(raw.batches_submitted),
                completed_fences=int(raw.completed_fences),
                active_accelerator=Device(int(raw.active_accelerator)),
                cached_kernels=int(raw.cached_kernels),
                native_backend=True,
            )
        return RuntimeStats(
            zero_copy_bytes=self._py_zero_copy_bytes,
            cache_hits=self._py_hits,
            cache_misses=self._py_misses,
            dispatches=self._py_dispatches,
            batches_submitted=self._py_dispatches,
            completed_fences=self._py_fences,
            active_accelerator=self._device,
            cached_kernels=len(self._py_cache),
            native_backend=False,
        )


_DEFAULT_RUNTIME: Runtime | None = None


def default_runtime(device: Device | None = None) -> Runtime:
    """Returns the process-wide default Loom AI runtime."""
    global _DEFAULT_RUNTIME
    if _DEFAULT_RUNTIME is None:
        _DEFAULT_RUNTIME = Runtime(device if device is not None else Device.AMD_RDNA35)
    elif device is not None and _DEFAULT_RUNTIME.device != device:
        _DEFAULT_RUNTIME.set_device(device)
    return _DEFAULT_RUNTIME


class Tensor:
    """64-byte SIMD/DMA-aligned zero-copy VMO tensor accessible from Python, GPU, and NPU."""

    def __init__(
        self,
        shape: Sequence[int],
        dtype: DType = DType.F32,
        *,
        runtime: Runtime | None = None,
        _native_handle: int | None = None,
        _py_buf: list[float] | None = None,
        _py_vmo_id: int | None = None,
    ) -> None:
        self._shape = tuple(int(d) for d in shape)
        self._dtype = DType(dtype)
        self._runtime = runtime if runtime is not None else default_runtime()
        self._numel = _prod(self._shape)
        self._handle: int | None = None
        self._py_buf: list[float] | None = None
        self._py_vmo_id: int = 0

        if _native_handle is not None:
            self._handle = _native_handle
        elif self._runtime.is_native:
            rt_h = self._runtime._handle
            assert rt_h is not None
            if self._runtime._ext is not None:
                handle = self._runtime._ext.tensor_alloc(rt_h, self._shape, int(self._dtype))
            else:
                lib = self._runtime._lib
                assert lib is not None
                c_shape = (ctypes.c_size_t * len(self._shape))(*self._shape)
                handle = lib.df_loom_tensor_alloc(
                    ctypes.c_void_p(rt_h), c_shape, len(self._shape), int(self._dtype)
                )
            if not handle:
                raise MemoryError(f"df_loom_tensor_alloc failed for shape {self._shape}")
            self._handle = int(handle)
        else:
            if _py_buf is not None:
                self._py_buf = _py_buf
                self._py_vmo_id = _py_vmo_id or 0
            else:
                self._py_buf = [0.0] * self._numel
                self._py_vmo_id = self._runtime._py_next_vmo
                self._runtime._py_next_vmo += 1
                self._runtime._py_zero_copy_bytes += self._numel * self._dtype.elem_size

    @classmethod
    def zeros(
        cls,
        shape: Sequence[int],
        dtype: DType = DType.F32,
        *,
        runtime: Runtime | None = None,
    ) -> Tensor:
        return cls(shape, dtype, runtime=runtime)

    @classmethod
    def from_list(
        cls,
        values: Iterable[object],
        *,
        dtype: DType = DType.F32,
        runtime: Runtime | None = None,
    ) -> Tensor:
        shape, flat = _flatten_nested(list(values))
        tensor = cls(shape, dtype, runtime=runtime)
        if dtype is not DType.F32:
            raise ValueError("Tensor.from_list currently supports DType.F32 directly")
        tensor._write_f32(flat)
        return tensor

    @property
    def shape(self) -> tuple[int, ...]:
        return self._shape

    @property
    def dtype(self) -> DType:
        return self._dtype

    @property
    def numel(self) -> int:
        return self._numel

    @property
    def nbytes(self) -> int:
        return self._numel * self._dtype.elem_size

    @property
    def is_zero_copy(self) -> bool:
        desc = self.dma_descriptor()
        return desc.path_kind in (MemoryPathKind.ZERO_COPY_UNIFIED, MemoryPathKind.DMA_FILE_TO_GPU)

    def _write_f32(self, flat: Sequence[float]) -> None:
        if len(flat) != self._numel:
            raise ValueError(f"expected {self._numel} elements, got {len(flat)}")
        if self._handle is not None:
            if self._runtime._ext is not None:
                self._runtime._ext.tensor_write_f32(self._handle, flat)
                return
            lib = self._runtime._lib
            assert lib is not None
            nbytes = ctypes.c_size_t(0)
            ptr = lib.df_loom_tensor_data(ctypes.c_void_p(self._handle), ctypes.byref(nbytes))
            arr = (ctypes.c_float * self._numel).from_address(int(ptr))
            for idx, val in enumerate(flat):
                arr[idx] = val
        else:
            assert self._py_buf is not None
            self._py_buf[:] = [float(v) for v in flat]

    def _read_f32(self) -> list[float]:
        if self._handle is not None:
            if self._runtime._ext is not None:
                return list(self._runtime._ext.tensor_read_f32(self._handle))
            lib = self._runtime._lib
            assert lib is not None
            nbytes = ctypes.c_size_t(0)
            ptr = lib.df_loom_tensor_data(ctypes.c_void_p(self._handle), ctypes.byref(nbytes))
            arr = (ctypes.c_float * self._numel).from_address(int(ptr))
            return [float(arr[i]) for i in range(self._numel)]
        assert self._py_buf is not None
        return list(self._py_buf)

    def to_list(self) -> list[object]:
        flat = self._read_f32()
        if len(self._shape) == 1:
            return flat
        if len(self._shape) == 2:
            rows, cols = self._shape
            return [flat[r * cols : (r + 1) * cols] for r in range(rows)]
        return flat

    def view(self) -> Tensor:
        """Returns a zero-copy tensor view aliasing the exact same backing VMO."""
        if self._handle is not None:
            if self._runtime._ext is not None:
                vh = self._runtime._ext.tensor_view(self._handle)
            else:
                lib = self._runtime._lib
                assert lib is not None
                vh = lib.df_loom_tensor_view(ctypes.c_void_p(self._handle))
            if not vh:
                raise RuntimeError("df_loom_tensor_view failed")
            return Tensor(
                self._shape,
                self._dtype,
                runtime=self._runtime,
                _native_handle=int(vh),
            )
        return Tensor(
            self._shape,
            self._dtype,
            runtime=self._runtime,
            _py_buf=self._py_buf,
            _py_vmo_id=self._py_vmo_id,
        )

    def dma_descriptor(self) -> DmaDescriptor:
        if self._handle is not None:
            if self._runtime._ext is not None:
                vmo_id, addr, byte_offset, byte_len, align_bytes, path_kind, flags = (
                    self._runtime._ext.tensor_dma_desc(self._handle)
                )
                return DmaDescriptor(
                    vmo_id=int(vmo_id),
                    phys_or_va_addr=int(addr),
                    byte_offset=int(byte_offset),
                    byte_len=int(byte_len),
                    align_bytes=int(align_bytes),
                    path_kind=MemoryPathKind(int(path_kind)),
                    flags=int(flags),
                )
            lib = self._runtime._lib
            assert lib is not None
            raw = _CDmaDescriptor()
            rc = lib.df_loom_tensor_dma_desc(ctypes.c_void_p(self._handle), ctypes.byref(raw))
            if rc != DF_LOOM_OK:
                raise RuntimeError(f"df_loom_tensor_dma_desc failed with rc={rc}")
            return DmaDescriptor(
                vmo_id=int(raw.vmo_id),
                phys_or_va_addr=int(raw.phys_or_va_addr),
                byte_offset=int(raw.byte_offset),
                byte_len=int(raw.byte_len),
                align_bytes=int(raw.align_bytes),
                path_kind=MemoryPathKind(int(raw.path_kind)),
                flags=int(raw.flags),
            )
        return DmaDescriptor(
            vmo_id=self._py_vmo_id,
            phys_or_va_addr=id(self._py_buf),
            byte_offset=0,
            byte_len=self.nbytes,
            align_bytes=64,
            path_kind=MemoryPathKind.ZERO_COPY_UNIFIED,
            flags=0x7,
        )

    def close(self) -> None:
        if self._handle is not None:
            if self._runtime._ext is not None:
                self._runtime._ext.tensor_free(self._handle)
                self._handle = None
            elif self._runtime._lib is not None:
                self._runtime._lib.df_loom_tensor_free(ctypes.c_void_p(self._handle))
                self._handle = None

    def __matmul__(self, other: Tensor) -> Tensor:
        return matmul(self, other)

    def __del__(self) -> None:
        self.close()


def compile_kernel(
    source: str,
    device: Device | None = None,
    *,
    runtime: Runtime | None = None,
) -> CompiledKernelHandle:
    """Compiles a `.loom` compute kernel via the in-memory LRU cache (GIL released)."""
    rt = runtime if runtime is not None else default_runtime()
    return rt.compile_kernel(source, device=device)


def matmul(
    a: Tensor,
    b: Tensor,
    out: Tensor | None = None,
    *,
    runtime: Runtime | None = None,
) -> Tensor:
    """Executes zero-copy 2D matrix multiplication `a @ b` on the active Loom accelerator."""
    if len(a.shape) != 2 or len(b.shape) != 2 or a.shape[1] != b.shape[0]:
        raise ValueError(f"incompatible shapes for matmul: {a.shape} @ {b.shape}")
    rt = runtime if runtime is not None else a._runtime
    result = out if out is not None else Tensor.zeros((a.shape[0], b.shape[1]), a.dtype, runtime=rt)

    if rt.is_native and a._handle is not None and b._handle is not None and result._handle is not None:
        assert rt._handle is not None
        if rt._ext is not None:
            rc, _fence = rt._ext.dispatch_matmul(rt._handle, a._handle, b._handle, result._handle)
        else:
            assert rt._lib is not None
            fence = ctypes.c_uint64(0)
            rc = rt._lib.df_loom_dispatch_matmul(
                ctypes.c_void_p(rt._handle),
                ctypes.c_void_p(a._handle),
                ctypes.c_void_p(b._handle),
                ctypes.c_void_p(result._handle),
                ctypes.byref(fence),
            )
        if rc != DF_LOOM_OK:
            raise RuntimeError(f"df_loom_dispatch_matmul failed with rc={rc}")
        return result

    m, k = a.shape
    n = b.shape[1]
    fa = a._read_f32()
    fb = b._read_f32()
    acc = [0.0] * (m * n)
    for i in range(m):
        for p in range(k):
            av = fa[i * k + p]
            for j in range(n):
                acc[i * n + j] += av * fb[p * n + j]
    result._write_f32(acc)
    rt._py_dispatches += 1
    rt._py_fences += 1
    return result


def relu(
    x: Tensor,
    out: Tensor | None = None,
    *,
    runtime: Runtime | None = None,
) -> Tensor:
    """Executes zero-copy elementwise ReLU `max(0, x)` on the active Loom accelerator."""
    rt = runtime if runtime is not None else x._runtime
    result = out if out is not None else Tensor.zeros(x.shape, x.dtype, runtime=rt)

    if rt.is_native and x._handle is not None and result._handle is not None:
        assert rt._handle is not None
        if rt._ext is not None:
            rc, _fence = rt._ext.dispatch_relu(rt._handle, x._handle, result._handle)
        else:
            assert rt._lib is not None
            fence = ctypes.c_uint64(0)
            rc = rt._lib.df_loom_dispatch_relu(
                ctypes.c_void_p(rt._handle),
                ctypes.c_void_p(x._handle),
                ctypes.c_void_p(result._handle),
                ctypes.byref(fence),
            )
        if rc != DF_LOOM_OK:
            raise RuntimeError(f"df_loom_dispatch_relu failed with rc={rc}")
        return result

    fx = x._read_f32()
    result._write_f32([v if v > 0.0 else 0.0 for v in fx])
    rt._py_dispatches += 1
    rt._py_fences += 1
    return result


def softmax(
    x: Tensor,
    out: Tensor | None = None,
    *,
    runtime: Runtime | None = None,
) -> Tensor:
    """Executes numerically stable row-wise Softmax along the last dimension."""
    rt = runtime if runtime is not None else x._runtime
    result = out if out is not None else Tensor.zeros(x.shape, x.dtype, runtime=rt)

    if rt.is_native and x._handle is not None and result._handle is not None:
        assert rt._handle is not None
        if rt._ext is not None:
            rc, _fence = rt._ext.dispatch_softmax(rt._handle, x._handle, result._handle)
        else:
            assert rt._lib is not None
            fence = ctypes.c_uint64(0)
            rc = rt._lib.df_loom_dispatch_softmax(
                ctypes.c_void_p(rt._handle),
                ctypes.c_void_p(x._handle),
                ctypes.c_void_p(result._handle),
                ctypes.byref(fence),
            )
        if rc != DF_LOOM_OK:
            raise RuntimeError(f"df_loom_dispatch_softmax failed with rc={rc}")
        return result

    cols = x.shape[-1]
    fx = x._read_f32()
    out_vals: list[float] = []
    for row_start in range(0, len(fx), cols):
        row = fx[row_start : row_start + cols]
        m = max(row)
        exps = [math.exp(v - m) for v in row]
        s = sum(exps)
        out_vals.extend(e / s for e in exps)
    result._write_f32(out_vals)
    rt._py_dispatches += 1
    rt._py_fences += 1
    return result


def accelerator_info(device: Device | None = None) -> dict[str, object]:
    """Returns hardware metadata and zero-copy capabilities for a Loom accelerator."""
    dev = default_runtime().device if device is None else Device(device)
    meta = dict(_ACCELERATOR_METADATA[dev])
    meta["device"] = dev
    meta["native_bridge_loaded"] = _USE_C_EXT or (_NATIVE_LIB is not None)
    return meta


def stats(runtime: Runtime | None = None) -> RuntimeStats:
    """Returns zero-copy and kernel-cache telemetry for the active runtime."""
    rt = runtime if runtime is not None else default_runtime()
    return rt.stats()


__all__ = [
    "CompiledKernelHandle",
    "DType",
    "Device",
    "DmaDescriptor",
    "MemoryPathKind",
    "Runtime",
    "RuntimeStats",
    "Tensor",
    "accelerator_info",
    "compile_kernel",
    "default_runtime",
    "matmul",
    "relu",
    "softmax",
    "stats",
]
