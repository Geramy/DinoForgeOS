#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <stdint.h>
#include <stdlib.h>

#include "dinoforge_loom_py.h"

static void *u64_to_ptr(unsigned long long val) {
    return (void *)(uintptr_t)val;
}

static unsigned long long ptr_to_u64(const void *ptr) {
    return (unsigned long long)(uintptr_t)ptr;
}

static PyObject *py_rt_create(PyObject *self, PyObject *args) {
    (void)self;
    unsigned int accel_id = 0;
    if (!PyArg_ParseTuple(args, "I", &accel_id)) {
        return NULL;
    }
    DfLoomRuntime *rt = df_loom_rt_create((uint32_t)accel_id);
    if (rt == NULL) {
        return PyLong_FromUnsignedLongLong(0ULL);
    }
    return PyLong_FromUnsignedLongLong(ptr_to_u64(rt));
}

static PyObject *py_rt_set_accelerator(PyObject *self, PyObject *args) {
    (void)self;
    unsigned long long rt_h = 0;
    unsigned int accel_id = 0;
    if (!PyArg_ParseTuple(args, "KI", &rt_h, &accel_id)) {
        return NULL;
    }
    int32_t rc = df_loom_rt_set_accelerator((DfLoomRuntime *)u64_to_ptr(rt_h), (uint32_t)accel_id);
    return PyLong_FromLong((long)rc);
}

static PyObject *py_rt_destroy(PyObject *self, PyObject *args) {
    (void)self;
    unsigned long long rt_h = 0;
    if (!PyArg_ParseTuple(args, "K", &rt_h)) {
        return NULL;
    }
    if (rt_h != 0) {
        df_loom_rt_destroy((DfLoomRuntime *)u64_to_ptr(rt_h));
    }
    Py_RETURN_NONE;
}

static PyObject *py_rt_stats(PyObject *self, PyObject *args) {
    (void)self;
    unsigned long long rt_h = 0;
    if (!PyArg_ParseTuple(args, "K", &rt_h)) {
        return NULL;
    }
    DfLoomStats st;
    int32_t rc = df_loom_rt_stats((const DfLoomRuntime *)u64_to_ptr(rt_h), &st);
    if (rc != DF_LOOM_OK) {
        PyErr_Format(PyExc_RuntimeError, "df_loom_rt_stats failed with rc=%d", (int)rc);
        return NULL;
    }
    return Py_BuildValue(
        "(KKKKKKII)",
        (unsigned long long)st.zero_copy_bytes,
        (unsigned long long)st.cache_hits,
        (unsigned long long)st.cache_misses,
        (unsigned long long)st.dispatches,
        (unsigned long long)st.batches_submitted,
        (unsigned long long)st.completed_fences,
        (unsigned int)st.active_accelerator,
        (unsigned int)st.cached_kernels
    );
}

static PyObject *py_tensor_alloc(PyObject *self, PyObject *args) {
    (void)self;
    unsigned long long rt_h = 0;
    PyObject *shape_obj = NULL;
    unsigned int dtype = 0;
    if (!PyArg_ParseTuple(args, "KOI", &rt_h, &shape_obj, &dtype)) {
        return NULL;
    }
    PyObject *seq = PySequence_Fast(shape_obj, "shape must be a sequence");
    if (seq == NULL) {
        return NULL;
    }
    Py_ssize_t ndim = PySequence_Fast_GET_SIZE(seq);
    if (ndim <= 0) {
        Py_DECREF(seq);
        PyErr_SetString(PyExc_ValueError, "tensor shape must be non-empty");
        return NULL;
    }
    size_t stack_dims[8];
    size_t *dims = stack_dims;
    if ((size_t)ndim > sizeof(stack_dims) / sizeof(stack_dims[0])) {
        dims = (size_t *)PyMem_Malloc((size_t)ndim * sizeof(size_t));
        if (dims == NULL) {
            Py_DECREF(seq);
            return PyErr_NoMemory();
        }
    }
    PyObject **items = PySequence_Fast_ITEMS(seq);
    for (Py_ssize_t i = 0; i < ndim; i++) {
        Py_ssize_t d = PyLong_AsSsize_t(items[i]);
        if (d < 0 && PyErr_Occurred()) {
            if (dims != stack_dims) {
                PyMem_Free(dims);
            }
            Py_DECREF(seq);
            return NULL;
        }
        if (d < 0) {
            if (dims != stack_dims) {
                PyMem_Free(dims);
            }
            Py_DECREF(seq);
            PyErr_SetString(PyExc_ValueError, "negative tensor dimension");
            return NULL;
        }
        dims[i] = (size_t)d;
    }
    Py_DECREF(seq);

    DfVmoTensor *t = df_loom_tensor_alloc(
        (DfLoomRuntime *)u64_to_ptr(rt_h),
        dims,
        (size_t)ndim,
        (uint32_t)dtype
    );
    if (dims != stack_dims) {
        PyMem_Free(dims);
    }
    return PyLong_FromUnsignedLongLong(ptr_to_u64(t));
}

static PyObject *py_tensor_view(PyObject *self, PyObject *args) {
    (void)self;
    unsigned long long t_h = 0;
    if (!PyArg_ParseTuple(args, "K", &t_h)) {
        return NULL;
    }
    DfVmoTensor *v = df_loom_tensor_view((const DfVmoTensor *)u64_to_ptr(t_h));
    return PyLong_FromUnsignedLongLong(ptr_to_u64(v));
}

static PyObject *py_tensor_write_f32(PyObject *self, PyObject *args) {
    (void)self;
    unsigned long long t_h = 0;
    PyObject *vals_obj = NULL;
    if (!PyArg_ParseTuple(args, "KO", &t_h, &vals_obj)) {
        return NULL;
    }
    size_t nbytes = 0;
    float *buf = (float *)df_loom_tensor_data((DfVmoTensor *)u64_to_ptr(t_h), &nbytes);
    if (buf == NULL) {
        PyErr_SetString(PyExc_RuntimeError, "df_loom_tensor_data returned NULL");
        return NULL;
    }
    PyObject *seq = PySequence_Fast(vals_obj, "values must be a sequence");
    if (seq == NULL) {
        return NULL;
    }
    Py_ssize_t n = PySequence_Fast_GET_SIZE(seq);
    if ((size_t)n * sizeof(float) != nbytes) {
        Py_DECREF(seq);
        PyErr_Format(
            PyExc_ValueError,
            "expected %zu float elements, got %zd",
            nbytes / sizeof(float),
            n
        );
        return NULL;
    }
    PyObject **items = PySequence_Fast_ITEMS(seq);
    for (Py_ssize_t i = 0; i < n; i++) {
        double v = PyFloat_AsDouble(items[i]);
        if (v == -1.0 && PyErr_Occurred()) {
            Py_DECREF(seq);
            return NULL;
        }
        buf[i] = (float)v;
    }
    Py_DECREF(seq);
    Py_RETURN_NONE;
}

static PyObject *py_tensor_read_f32(PyObject *self, PyObject *args) {
    (void)self;
    unsigned long long t_h = 0;
    if (!PyArg_ParseTuple(args, "K", &t_h)) {
        return NULL;
    }
    size_t nbytes = 0;
    const float *buf = (const float *)df_loom_tensor_data((DfVmoTensor *)u64_to_ptr(t_h), &nbytes);
    if (buf == NULL) {
        PyErr_SetString(PyExc_RuntimeError, "df_loom_tensor_data returned NULL");
        return NULL;
    }
    Py_ssize_t n = (Py_ssize_t)(nbytes / sizeof(float));
    PyObject *out = PyList_New(n);
    if (out == NULL) {
        return NULL;
    }
    for (Py_ssize_t i = 0; i < n; i++) {
        PyObject *fobj = PyFloat_FromDouble((double)buf[i]);
        if (fobj == NULL) {
            Py_DECREF(out);
            return NULL;
        }
        PyList_SET_ITEM(out, i, fobj);
    }
    return out;
}

static PyObject *py_tensor_dma_desc(PyObject *self, PyObject *args) {
    (void)self;
    unsigned long long t_h = 0;
    if (!PyArg_ParseTuple(args, "K", &t_h)) {
        return NULL;
    }
    DfDmaDescriptor desc;
    int32_t rc = df_loom_tensor_dma_desc((const DfVmoTensor *)u64_to_ptr(t_h), &desc);
    if (rc != DF_LOOM_OK) {
        PyErr_Format(PyExc_RuntimeError, "df_loom_tensor_dma_desc failed with rc=%d", (int)rc);
        return NULL;
    }
    return Py_BuildValue(
        "(KKKKIII)",
        (unsigned long long)desc.vmo_id,
        (unsigned long long)desc.phys_or_va_addr,
        (unsigned long long)desc.byte_offset,
        (unsigned long long)desc.byte_len,
        (unsigned int)desc.align_bytes,
        (unsigned int)desc.path_kind,
        (unsigned int)desc.flags
    );
}

static PyObject *py_tensor_free(PyObject *self, PyObject *args) {
    (void)self;
    unsigned long long t_h = 0;
    if (!PyArg_ParseTuple(args, "K", &t_h)) {
        return NULL;
    }
    if (t_h != 0) {
        df_loom_tensor_free((DfVmoTensor *)u64_to_ptr(t_h));
    }
    Py_RETURN_NONE;
}

static PyObject *py_compile_cached(PyObject *self, PyObject *args) {
    (void)self;
    unsigned long long rt_h = 0;
    Py_buffer src_buf;
    unsigned int accel_id = 0;
    if (!PyArg_ParseTuple(args, "Ky*I", &rt_h, &src_buf, &accel_id)) {
        return NULL;
    }
    uint64_t kernel_id = 0;
    uint32_t cache_hit = 0;
    int32_t rc = 0;
    Py_BEGIN_ALLOW_THREADS
    rc = df_loom_compile_cached(
        (DfLoomRuntime *)u64_to_ptr(rt_h),
        (const char *)src_buf.buf,
        (size_t)src_buf.len,
        (uint32_t)accel_id,
        &kernel_id,
        &cache_hit
    );
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&src_buf);
    return Py_BuildValue(
        "(iKI)",
        (int)rc,
        (unsigned long long)kernel_id,
        (unsigned int)cache_hit
    );
}

static PyObject *py_dispatch_matmul(PyObject *self, PyObject *args) {
    (void)self;
    unsigned long long rt_h = 0;
    unsigned long long a_h = 0;
    unsigned long long b_h = 0;
    unsigned long long out_h = 0;
    if (!PyArg_ParseTuple(args, "KKKK", &rt_h, &a_h, &b_h, &out_h)) {
        return NULL;
    }
    uint64_t fence = 0;
    int32_t rc = 0;
    Py_BEGIN_ALLOW_THREADS
    rc = df_loom_dispatch_matmul(
        (DfLoomRuntime *)u64_to_ptr(rt_h),
        (const DfVmoTensor *)u64_to_ptr(a_h),
        (const DfVmoTensor *)u64_to_ptr(b_h),
        (DfVmoTensor *)u64_to_ptr(out_h),
        &fence
    );
    Py_END_ALLOW_THREADS
    return Py_BuildValue("(iK)", (int)rc, (unsigned long long)fence);
}

static PyObject *py_dispatch_relu(PyObject *self, PyObject *args) {
    (void)self;
    unsigned long long rt_h = 0;
    unsigned long long in_h = 0;
    unsigned long long out_h = 0;
    if (!PyArg_ParseTuple(args, "KKK", &rt_h, &in_h, &out_h)) {
        return NULL;
    }
    uint64_t fence = 0;
    int32_t rc = 0;
    Py_BEGIN_ALLOW_THREADS
    rc = df_loom_dispatch_relu(
        (DfLoomRuntime *)u64_to_ptr(rt_h),
        (const DfVmoTensor *)u64_to_ptr(in_h),
        (DfVmoTensor *)u64_to_ptr(out_h),
        &fence
    );
    Py_END_ALLOW_THREADS
    return Py_BuildValue("(iK)", (int)rc, (unsigned long long)fence);
}

static PyObject *py_dispatch_softmax(PyObject *self, PyObject *args) {
    (void)self;
    unsigned long long rt_h = 0;
    unsigned long long in_h = 0;
    unsigned long long out_h = 0;
    if (!PyArg_ParseTuple(args, "KKK", &rt_h, &in_h, &out_h)) {
        return NULL;
    }
    uint64_t fence = 0;
    int32_t rc = 0;
    Py_BEGIN_ALLOW_THREADS
    rc = df_loom_dispatch_softmax(
        (DfLoomRuntime *)u64_to_ptr(rt_h),
        (const DfVmoTensor *)u64_to_ptr(in_h),
        (DfVmoTensor *)u64_to_ptr(out_h),
        &fence
    );
    Py_END_ALLOW_THREADS
    return Py_BuildValue("(iK)", (int)rc, (unsigned long long)fence);
}

static PyMethodDef DinoforgeLoomMethods[] = {
    {"rt_create", py_rt_create, METH_VARARGS, "Create DfLoomRuntime handle."},
    {"rt_set_accelerator", py_rt_set_accelerator, METH_VARARGS, "Set active accelerator."},
    {"rt_destroy", py_rt_destroy, METH_VARARGS, "Destroy DfLoomRuntime handle."},
    {"rt_stats", py_rt_stats, METH_VARARGS, "Query runtime telemetry counters."},
    {"tensor_alloc", py_tensor_alloc, METH_VARARGS, "Allocate 64-byte aligned VMO tensor."},
    {"tensor_view", py_tensor_view, METH_VARARGS, "Create zero-copy VMO tensor view."},
    {"tensor_write_f32", py_tensor_write_f32, METH_VARARGS, "Write FP32 sequence to VMO."},
    {"tensor_read_f32", py_tensor_read_f32, METH_VARARGS, "Read FP32 list from VMO."},
    {"tensor_dma_desc", py_tensor_dma_desc, METH_VARARGS, "Export hardware DMA descriptor."},
    {"tensor_free", py_tensor_free, METH_VARARGS, "Free VmoTensor handle."},
    {"compile_cached", py_compile_cached, METH_VARARGS, "Compile cached .loom kernel (GIL-free)."},
    {"dispatch_matmul", py_dispatch_matmul, METH_VARARGS, "Dispatch zero-copy matmul (GIL-free)."},
    {"dispatch_relu", py_dispatch_relu, METH_VARARGS, "Dispatch zero-copy relu (GIL-free)."},
    {"dispatch_softmax", py_dispatch_softmax, METH_VARARGS, "Dispatch zero-copy softmax (GIL-free)."},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef dinoforge_loom_module = {
    .m_base = PyModuleDef_HEAD_INIT,
    .m_name = "_dinoforge_loom",
    .m_doc = "DinoForgeOS CPython C-API bridge to libdinoforge_loom_py (zero-copy VMO & GIL-free Loom dispatch).",
    .m_size = -1,
    .m_methods = DinoforgeLoomMethods,
};

PyMODINIT_FUNC PyInit__dinoforge_loom(void) {
    return PyModule_Create(&dinoforge_loom_module);
}
