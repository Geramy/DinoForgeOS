#pragma once
/*
 * ports/firefox/widget/dinoforge/nsDinoforgeWidget.h
 *
 * Native Mozilla Gecko Platform Widget & WebRender-to-Loom Compositor Bridge for DinoForgeOS.
 * Maps Gecko's `nsIWidget`, `nsAppShell`, and WebRender software/GPU frame presentation
 * directly onto DinoForgeOS retained offscreen layers + `InputEventAbi` (mouse, touch, Swype, keyboard).
 */
#include <stdint.h>
#include <stddef.h>

namespace mozilla::widget::dinoforge {

enum class InputKind : uint32_t {
    None         = 0,
    KeyChar      = 1,
    KeyEnter     = 2,
    KeyBackspace = 3,
    MouseMove    = 4,
    MouseButton  = 5,
    TouchDown    = 6,
    TouchMove    = 7,
    TouchUp      = 8,
    TouchPinch   = 9,
};

struct GeckoInputEvent {
    InputKind kind;
    uint32_t  x_or_char;
    uint32_t  y_or_pressed;
    bool      is_left_button;
};

struct SurfaceDescriptor {
    uint32_t width;
    uint32_t height;
    uint32_t stride_pixels;
    bool     is_bgr;
    uint32_t retained_layer_id;
};

/// Bridges Gecko WebRender BGRA8 tiles directly into a DinoForgeOS retained hardware layer
/// (`GFX_OP_LAYER_BEGIN` / `GFX_OP_LAYER_PLACE` / `GFX_OP_COMPOSITE_FLUSH`).
class WebRenderLoomSurface {
public:
    WebRenderLoomSurface(uint32_t width, uint32_t height, uint32_t layer_id);
    ~WebRenderLoomSurface();

    bool AllocateBackbuffer();
    uint32_t* Pixels() noexcept { return mPixels; }
    const SurfaceDescriptor& Desc() const noexcept { return mDesc; }

    /// Marks dirty tile rectangle `(x, y, w, h)` for zero-copy Loom / virtio-gpu partial scanout.
    void MarkDamage(uint32_t x, uint32_t y, uint32_t w, uint32_t h) noexcept;
    /// Presents accumulated dirty region to DinoForgeOS compositor.
    bool PresentFrame() noexcept;

    uint64_t FramesPresented() const noexcept { return mFramesPresented; }

private:
    SurfaceDescriptor mDesc;
    uint32_t*         mPixels;
    uint32_t          mDmgX0, mDmgY0, mDmgX1, mDmgY1;
    bool              mHasDamage;
    uint64_t          mFramesPresented;
};

/// Native DinoForgeOS `nsWindow` counterpart owning a `WebRenderLoomSurface` and input dispatcher.
class DinoforgeWindow {
public:
    DinoforgeWindow(uint32_t width, uint32_t height, uint32_t layer_id);

    bool Create();
    void Resize(uint32_t width, uint32_t height);
    bool DispatchInput(const GeckoInputEvent& ev) noexcept;
    bool FlushToCompositor() noexcept { return mSurface.PresentFrame(); }

    uint32_t CursorX() const noexcept { return mCursorX; }
    uint32_t CursorY() const noexcept { return mCursorY; }
    uint32_t EventsDispatched() const noexcept { return mEventsDispatched; }
    WebRenderLoomSurface& Surface() noexcept { return mSurface; }

private:
    WebRenderLoomSurface mSurface;
    uint32_t             mCursorX;
    uint32_t             mCursorY;
    uint32_t             mEventsDispatched;
};

} // namespace mozilla::widget::dinoforge
