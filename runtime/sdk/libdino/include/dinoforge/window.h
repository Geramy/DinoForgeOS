#pragma once
#ifndef DF_WINDOW_H_DEFINED
#define DF_WINDOW_H_DEFINED 1
/*
 * dinoforge/window.h — Native DinoForgeOS Window Handle Client C11 ABI.
 *
 * Bridges native apps and Gecko/WebRender directly onto DinoForgeOS retained
 * compositor layers, shared surface VMOs, and capability event/present channels
 * without GTK, X11, or Wayland.
 */
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* --- Window Surface & Chrome Flags --- */
#ifndef DF_WIN_FLAG_BGR8
#define DF_WIN_FLAG_BGR8          (1u)
#endif
#ifndef DF_WIN_FLAG_LOOM_GPU
#define DF_WIN_FLAG_LOOM_GPU      (2u)
#endif
#ifndef DF_WIN_FLAG_GLASS_CHROME
#define DF_WIN_FLAG_GLASS_CHROME  (4u)
#endif

/* --- Hardware Form Factors (resolved at boot from [machine].form_factor) --- */
#ifndef DF_FORM_DESKTOP
#define DF_FORM_DESKTOP           (0u)
#endif
#ifndef DF_FORM_TABLET
#define DF_FORM_TABLET            (1u)
#endif
#ifndef DF_FORM_PHONE
#define DF_FORM_PHONE             (2u)
#endif

/* --- Native Window Event Kinds --- */
#ifndef DF_WIN_EV_NONE
#define DF_WIN_EV_NONE            (0u)
#define DF_WIN_EV_KEY_CHAR        (1u)
#define DF_WIN_EV_KEY_ENTER       (2u)
#define DF_WIN_EV_KEY_BACKSPACE   (3u)
#define DF_WIN_EV_MOUSE_MOVE      (4u)
#define DF_WIN_EV_MOUSE_BUTTON    (5u)
#define DF_WIN_EV_TOUCH_DOWN      (6u)
#define DF_WIN_EV_TOUCH_MOVE      (7u)
#define DF_WIN_EV_TOUCH_UP        (8u)
#define DF_WIN_EV_TOUCH_PINCH     (9u)
#define DF_WIN_EV_RESIZE          (10u)
#define DF_WIN_EV_FOCUS           (11u)
#define DF_WIN_EV_CLOSE           (12u)
#define DF_WIN_EV_OSK_HEIGHT      (13u)
#endif

/* --- Compositor Surface Blit Descriptor (matches kernel #[repr(C)] ABI) --- */
typedef struct DfGfxSurfaceBlitAbi {
    uint32_t layer_id;
    uint32_t src_stride;
    uint32_t dst_x;
    uint32_t dst_y;
    uint32_t width;
    uint32_t height;
    uint32_t is_bgr;
    uint32_t flags;
    uint64_t src_pixels_va;
} DfGfxSurfaceBlitAbi;

/* --- Native Window Capability Handle (matches OS shell/compositor ABI) --- */
typedef struct DfWindowHandle {
    uint32_t window_id;
    uint32_t layer_id;
    uint32_t surface_vmo;
    uint32_t event_channel;
    uint32_t present_channel;
    uint32_t gpu_device_id;
    uint32_t width;
    uint32_t height;
    uint32_t stride_pixels;
    uint32_t scale_milli;
    uint32_t flags;
    uint32_t form_factor;
} DfWindowHandle;

/* --- Window Input & Lifecycle Event Wire Struct --- */
typedef struct DfWindowEvent {
    uint32_t kind;
    uint32_t window_id;
    uint32_t a;
    uint32_t b;
    uint32_t mods;
    uint32_t _pad;
    uint64_t timestamp_ns;
} DfWindowEvent;

/* --- Window Dirty-Rect Frame Presentation Wire Struct --- */
typedef struct DfWindowPresent {
    uint32_t window_id;
    uint32_t layer_id;
    uint32_t dmg_x;
    uint32_t dmg_y;
    uint32_t dmg_w;
    uint32_t dmg_h;
    uint32_t loom_gpu_submitted;
    uint32_t frame_seq;
} DfWindowPresent;

/* --- AF_UNIX WindowServer Protocol (/run/loom-compositor.sock) --- */
#ifndef DF_COMPOSITOR_SOCKET_PATH
#define DF_COMPOSITOR_SOCKET_PATH "/run/loom-compositor.sock"
#endif
#ifndef DF_COMPOSITOR_PROTO_MAGIC
#define DF_COMPOSITOR_PROTO_MAGIC (0x4446574Eu) /* "DFWN" */
#endif
#ifndef DF_WIN_REQ_CREATE
#define DF_WIN_REQ_CREATE    (1u)
#define DF_WIN_REQ_CLOSE     (2u)
#define DF_WIN_REQ_RESIZE    (3u)
#define DF_WIN_REQ_SET_TITLE (4u)
#endif
#ifndef DF_EXTERNAL_TITLE_MAX
#define DF_EXTERNAL_TITLE_MAX (48u)
#endif

typedef struct DfWindowCreateReq {
    uint32_t magic;
    uint32_t op;
    uint32_t width;
    uint32_t height;
    uint32_t flags;
    uint32_t window_id;
    uint32_t title_len;
    uint8_t  title[DF_EXTERNAL_TITLE_MAX];
    uint32_t _pad;
} DfWindowCreateReq;

#if !defined(__cplusplus) && defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(DfGfxSurfaceBlitAbi) == 40, "DfGfxSurfaceBlitAbi must be 40 bytes");
_Static_assert(sizeof(DfWindowHandle) == 48,      "DfWindowHandle must be 48 bytes");
_Static_assert(sizeof(DfWindowEvent) == 32,       "DfWindowEvent must be 32 bytes");
_Static_assert(sizeof(DfWindowPresent) == 32,     "DfWindowPresent must be 32 bytes");
_Static_assert(sizeof(DfWindowCreateReq) == 80,   "DfWindowCreateReq must be 80 bytes");
#endif

/* --- Window Handle Client API --- */
int       df_window_open(
    const char* title,
    uint32_t width,
    uint32_t height,
    uint32_t form_factor,
    DfWindowHandle* out_handle
);
int       df_window_create_handle(
    uint32_t width,
    uint32_t height,
    uint32_t layer_id,
    uint32_t form_factor,
    DfWindowHandle* out_handle
);
int       df_window_set_title(const DfWindowHandle* handle, const char* title);
uint32_t* df_window_map_pixels(const DfWindowHandle* handle);
int       df_window_unmap_pixels(const DfWindowHandle* handle, uint32_t* pixels);
int       df_window_present_damage(
    const DfWindowHandle* handle,
    const uint32_t* pixels,
    uint32_t x,
    uint32_t y,
    uint32_t w,
    uint32_t h,
    uint32_t frame_seq,
    uint32_t loom_gpu_submitted
);
int       df_window_push_event(const DfWindowHandle* handle, const DfWindowEvent* ev);
int       df_window_poll_event(const DfWindowHandle* handle, DfWindowEvent* out_ev);
int       df_window_poll_present(const DfWindowHandle* handle, DfWindowPresent* out_present);
int       df_window_close(DfWindowHandle* handle);

#ifdef __cplusplus
}
#endif
#endif /* DF_WINDOW_H_DEFINED */
