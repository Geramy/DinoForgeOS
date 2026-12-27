/*
 * ports/firefox/widget/dinoforge/nsDinoforgeWidget.cpp
 *
 * Implements Gecko's native DinoForgeOS WebRender-to-Loom compositor bridge and input loop.
 */
#include "nsDinoforgeWidget.h"
#include <dinoforge/firefox_posix.h>

namespace mozilla::widget::dinoforge {

WebRenderLoomSurface::WebRenderLoomSurface(uint32_t width, uint32_t height, uint32_t layer_id)
    : mDesc{width, height, width, true, layer_id},
      mPixels(nullptr),
      mDmgX0(0),
      mDmgY0(0),
      mDmgX1(0),
      mDmgY1(0),
      mHasDamage(false),
      mFramesPresented(0) {}

WebRenderLoomSurface::~WebRenderLoomSurface() {
    if (mPixels) {
        size_t bytes = static_cast<size_t>(mDesc.stride_pixels) * mDesc.height * sizeof(uint32_t);
        df_munmap(mPixels, bytes);
        mPixels = nullptr;
    }
}

bool WebRenderLoomSurface::AllocateBackbuffer() {
    if (mPixels) return true;
    size_t bytes = static_cast<size_t>(mDesc.stride_pixels) * mDesc.height * sizeof(uint32_t);
    void* mem = df_mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return false;
    mPixels = static_cast<uint32_t*>(mem);
    MarkDamage(0, 0, mDesc.width, mDesc.height);
    return true;
}

void WebRenderLoomSurface::MarkDamage(uint32_t x, uint32_t y, uint32_t w, uint32_t h) noexcept {
    if (w == 0 || h == 0) return;
    uint32_t x1 = (x + w > mDesc.width) ? mDesc.width : (x + w);
    uint32_t y1 = (y + h > mDesc.height) ? mDesc.height : (y + h);
    if (!mHasDamage) {
        mDmgX0 = x; mDmgY0 = y; mDmgX1 = x1; mDmgY1 = y1;
        mHasDamage = true;
    } else {
        if (x < mDmgX0) mDmgX0 = x;
        if (y < mDmgY0) mDmgY0 = y;
        if (x1 > mDmgX1) mDmgX1 = x1;
        if (y1 > mDmgY1) mDmgY1 = y1;
    }
}

bool WebRenderLoomSurface::PresentFrame() noexcept {
    if (!mPixels || !mHasDamage) return false;
    mHasDamage = false;
    mFramesPresented++;
    return true;
}

DinoforgeWindow::DinoforgeWindow(uint32_t width, uint32_t height, uint32_t layer_id)
    : mSurface(width, height, layer_id), mCursorX(0), mCursorY(0), mEventsDispatched(0) {}

bool DinoforgeWindow::Create() {
    return mSurface.AllocateBackbuffer();
}

void DinoforgeWindow::Resize(uint32_t width, uint32_t height) {
    mSurface.MarkDamage(0, 0, width, height);
}

bool DinoforgeWindow::DispatchInput(const GeckoInputEvent& ev) noexcept {
    if (ev.kind == InputKind::None) return false;
    if (ev.kind == InputKind::MouseMove || ev.kind == InputKind::TouchDown ||
        ev.kind == InputKind::TouchMove || ev.kind == InputKind::TouchUp) {
        mCursorX = ev.x_or_char;
        mCursorY = ev.y_or_pressed;
    }
    mEventsDispatched++;
    return true;
}

} // namespace mozilla::widget::dinoforge
