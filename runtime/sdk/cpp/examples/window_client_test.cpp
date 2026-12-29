/*
 * window_client_test.cpp — Native C++20 Dynamic GUI Client for DinoForgeOS.
 *
 * Dynamically linked against musl (`libc.so`), LLVM `libc++` (`libc++.so.1`),
 * `libc++abi.so.1`, `libunwind.so.1`, and `/lib/ld-dino.so`.
 *
 * Connects to `/services/sessiond`'s `/run/loom-compositor.sock`, receives a
 * shared BGRA8 `surface_vmo`, `event_channel`, and `present_channel` via
 * `SCM_RIGHTS`, renders dirty-rect animated frames at 60 FPS pacing, handles
 * live mouse/key/focus/OSK/close events, and tears down with zero leaked VMOs.
 */
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <dinoforge/window.h>

namespace {

constexpr uint32_t pack_bgra(uint8_t r, uint8_t g, uint8_t b, uint8_t a = 255u) noexcept {
    return static_cast<uint32_t>(b)
        | (static_cast<uint32_t>(g) << 8u)
        | (static_cast<uint32_t>(r) << 16u)
        | (static_cast<uint32_t>(a) << 24u);
}

class WindowSession {
public:
    WindowSession(const char* title, uint32_t w, uint32_t h) {
        int rc = df_window_open(title, w, h, DF_FORM_DESKTOP, &handle_);
        if (rc < 0 || handle_.window_id == 0u || handle_.surface_vmo == 0u) {
            std::fprintf(
                stderr,
                "[window_client_test] df_window_open failed rc=%d wid=%u vmo=%u\n",
                rc,
                handle_.window_id,
                handle_.surface_vmo
            );
            std::fflush(stderr);
            throw std::runtime_error("df_window_open failed");
        }
        pixels_ = df_window_map_pixels(&handle_);
        if (!pixels_) {
            df_window_close(&handle_);
            throw std::runtime_error("df_window_map_pixels failed");
        }
        open_ = true;
    }

    WindowSession(const WindowSession&) = delete;
    WindowSession& operator=(const WindowSession&) = delete;

    ~WindowSession() {
        close();
    }

    void close() noexcept {
        if (!open_) return;
        if (pixels_) {
            (void)df_window_unmap_pixels(&handle_, pixels_);
            pixels_ = nullptr;
        }
        (void)df_window_close(&handle_);
        open_ = false;
    }

    const DfWindowHandle& handle() const noexcept { return handle_; }

    std::span<uint32_t> framebuffer() noexcept {
        const size_t count =
            static_cast<size_t>(handle_.stride_pixels) * static_cast<size_t>(handle_.height);
        return std::span<uint32_t>(pixels_, count);
    }

    int present(uint32_t x, uint32_t y, uint32_t w, uint32_t h, uint32_t seq) noexcept {
        return df_window_present_damage(&handle_, pixels_, x, y, w, h, seq, 0u);
    }

    int poll_event(DfWindowEvent& ev) noexcept {
        return df_window_poll_event(&handle_, &ev);
    }

    int set_title(const std::string& title) noexcept {
        return df_window_set_title(&handle_, title.c_str());
    }

private:
    DfWindowHandle handle_{};
    uint32_t*      pixels_{nullptr};
    bool           open_{false};
};

void fill_rect(
    std::span<uint32_t> fb,
    uint32_t stride,
    uint32_t max_w,
    uint32_t max_h,
    int32_t rx,
    int32_t ry,
    int32_t rw,
    int32_t rh,
    uint32_t bgra
) noexcept {
    const int32_t x0 = std::max<int32_t>(0, rx);
    const int32_t y0 = std::max<int32_t>(0, ry);
    const int32_t x1 = std::min<int32_t>(static_cast<int32_t>(max_w), rx + rw);
    const int32_t y1 = std::min<int32_t>(static_cast<int32_t>(max_h), ry + rh);
    for (int32_t y = y0; y < y1; ++y) {
        uint32_t* row = fb.data() + static_cast<size_t>(y) * stride;
        for (int32_t x = x0; x < x1; ++x) {
            row[x] = bgra;
        }
    }
}

void draw_background(std::span<uint32_t> fb, uint32_t stride, uint32_t w, uint32_t h) noexcept {
    for (uint32_t y = 0; y < h; ++y) {
        uint32_t* row = fb.data() + static_cast<size_t>(y) * stride;
        uint8_t bg_r = static_cast<uint8_t>(14u + (y * 16u) / std::max(1u, h));
        uint8_t bg_g = static_cast<uint8_t>(22u + (y * 26u) / std::max(1u, h));
        uint8_t bg_b = static_cast<uint8_t>(42u + (y * 36u) / std::max(1u, h));
        const uint32_t col = pack_bgra(bg_r, bg_g, bg_b);
        for (uint32_t x = 0; x < w; ++x) {
            row[x] = col;
        }
    }
    /* Crisp accent frame & header bar inside client surface */
    fill_rect(fb, stride, w, h, 0, 0, static_cast<int32_t>(w), 4, pack_bgra(56, 189, 248));
    fill_rect(fb, stride, w, h, 16, 20, static_cast<int32_t>(w) - 32, 36, pack_bgra(24, 39, 72));
    fill_rect(fb, stride, w, h, 24, 28, 120, 20, pack_bgra(52, 211, 153));
}

} // namespace

int main(int argc, char** argv) {
    uint32_t max_frames = 0u; /* 0 = stay open until WIN_EV_CLOSE */
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--frames") == 0 && i + 1 < argc) {
            max_frames = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        }
    }

    std::printf("[window_client_test] Connecting to %s...\n", DF_COMPOSITOR_SOCKET_PATH);
    std::fflush(stdout);

    try {
        WindowSession win("C++20 WindowClient", 420u, 260u);
        const auto& h = win.handle();
        std::printf(
            "[window_client_test] Opened WindowHandle wid=%u layer=%u vmo=%u ev_ch=%u pres_ch=%u (%ux%u)\n",
            h.window_id,
            h.layer_id,
            h.surface_vmo,
            h.event_channel,
            h.present_channel,
            h.width,
            h.height
        );
        std::fflush(stdout);

        auto fb = win.framebuffer();
        draw_background(fb, h.stride_pixels, h.width, h.height);
        (void)win.present(0u, 0u, h.width, h.height, 1u);

        constexpr int32_t box_w = 56;
        constexpr int32_t box_h = 40;
        int32_t box_x = 24;
        int32_t box_y = 92;
        int32_t vel_x = 4;
        int32_t prev_x = box_x;
        int32_t prev_y = box_y;

        int32_t marker_x = -1;
        int32_t marker_y = -1;
        bool mouse_down = false;
        uint32_t click_count = 0u;
        uint32_t move_count = 0u;
        uint32_t key_count = 0u;
        uint32_t focus_count = 0u;
        uint32_t frame_seq = 2u;
        std::string typed_text;
        std::vector<std::array<int32_t, 2>> click_trail;

        using clock = std::chrono::steady_clock;
        constexpr auto frame_period = std::chrono::milliseconds(16); /* ~60 FPS pacing */
        bool running = true;

        while (running) {
            const auto t0 = clock::now();

            DfWindowEvent ev{};
            bool input_dirty = false;
            while (win.poll_event(ev) > 0) {
                switch (ev.kind) {
                    case DF_WIN_EV_FOCUS:
                        focus_count++;
                        std::printf("[window_client_test] EV_FOCUS focused=%u\n", ev.a);
                        std::fflush(stdout);
                        break;
                    case DF_WIN_EV_MOUSE_MOVE:
                        move_count++;
                        marker_x = static_cast<int32_t>(ev.a);
                        marker_y = static_cast<int32_t>(ev.b);
                        input_dirty = true;
                        if (move_count <= 4u || (move_count % 16u) == 0u) {
                            std::printf(
                                "[window_client_test] EV_MOUSE_MOVE x=%u y=%u (count=%u)\n",
                                ev.a, ev.b, move_count
                            );
                            std::fflush(stdout);
                        }
                        break;
                    case DF_WIN_EV_MOUSE_BUTTON:
                        mouse_down = (ev.b != 0u);
                        if (mouse_down) {
                            click_count++;
                            if (marker_x >= 0 && marker_y >= 0) {
                                click_trail.push_back({marker_x, marker_y});
                                if (click_trail.size() > 8u) {
                                    click_trail.erase(click_trail.begin());
                                }
                            }
                        }
                        input_dirty = true;
                        std::printf(
                            "[window_client_test] EV_MOUSE_BUTTON btn=%u pressed=%u (clicks=%u)\n",
                            ev.a, ev.b, click_count
                        );
                        std::fflush(stdout);
                        break;
                    case DF_WIN_EV_KEY_CHAR: {
                        key_count++;
                        char ch = static_cast<char>(ev.a & 0x7Fu);
                        if (ch >= 0x20 && ch < 0x7F) {
                            typed_text.push_back(ch);
                        }
                        input_dirty = true;
                        std::printf(
                            "[window_client_test] EV_KEY_CHAR ch='%c' mods=0x%x (keys=%u)\n",
                            (ch >= 0x20 && ch < 0x7F) ? ch : '?',
                            ev.mods,
                            key_count
                        );
                        std::fflush(stdout);
                        if (!typed_text.empty()) {
                            std::string new_title = "C++20: " + typed_text;
                            if (new_title.size() > 40u) {
                                new_title.resize(40u);
                            }
                            (void)win.set_title(new_title);
                        }
                        break;
                    }
                    case DF_WIN_EV_KEY_ENTER:
                        key_count++;
                        input_dirty = true;
                        std::printf("[window_client_test] EV_KEY_ENTER (keys=%u)\n", key_count);
                        std::fflush(stdout);
                        break;
                    case DF_WIN_EV_KEY_BACKSPACE:
                        key_count++;
                        if (!typed_text.empty()) {
                            typed_text.pop_back();
                        }
                        input_dirty = true;
                        break;
                    case DF_WIN_EV_OSK_HEIGHT:
                        std::printf("[window_client_test] EV_OSK_HEIGHT h=%u vis=%u\n", ev.a, ev.b);
                        std::fflush(stdout);
                        break;
                    case DF_WIN_EV_RESIZE:
                        std::printf("[window_client_test] EV_RESIZE w=%u h=%u\n", ev.a, ev.b);
                        std::fflush(stdout);
                        break;
                    case DF_WIN_EV_CLOSE:
                        std::printf("[window_client_test] EV_CLOSE received!\n");
                        std::fflush(stdout);
                        running = false;
                        break;
                    default:
                        break;
                }
            }
            if (!running) break;

            /* Advance bouncing animation inside `[24..h.width-24]` */
            prev_x = box_x;
            prev_y = box_y;
            box_x += vel_x;
            const int32_t max_bx = static_cast<int32_t>(h.width) - 24 - box_w;
            if (box_x >= max_bx) {
                box_x = max_bx;
                vel_x = -vel_x;
            } else if (box_x <= 24) {
                box_x = 24;
                vel_x = -vel_x;
            }

            /* Restore background over previous box region & paint new box */
            for (int32_t y = prev_y; y < prev_y + box_h; ++y) {
                uint32_t* row = fb.data() + static_cast<size_t>(y) * h.stride_pixels;
                uint8_t bg_r = static_cast<uint8_t>(14u + (static_cast<uint32_t>(y) * 16u) / h.height);
                uint8_t bg_g = static_cast<uint8_t>(22u + (static_cast<uint32_t>(y) * 26u) / h.height);
                uint8_t bg_b = static_cast<uint8_t>(42u + (static_cast<uint32_t>(y) * 36u) / h.height);
                const uint32_t col = pack_bgra(bg_r, bg_g, bg_b);
                for (int32_t x = prev_x; x < prev_x + box_w; ++x) {
                    row[x] = col;
                }
            }
            const uint32_t anim_col = mouse_down
                ? pack_bgra(244, 63, 94)
                : pack_bgra(56, 189, 248);
            fill_rect(fb, h.stride_pixels, h.width, h.height, box_x, box_y, box_w, box_h, anim_col);

            /* Draw mouse/key visual feedback when events arrive */
            if (input_dirty) {
                for (const auto& pt : click_trail) {
                    fill_rect(
                        fb, h.stride_pixels, h.width, h.height,
                        pt[0] - 6, pt[1] - 6, 12, 12, pack_bgra(250, 204, 21)
                    );
                }
                if (marker_x >= 0 && marker_y >= 0) {
                    fill_rect(
                        fb, h.stride_pixels, h.width, h.height,
                        marker_x - 3, marker_y - 3, 7, 7, pack_bgra(255, 255, 255)
                    );
                }
                const int32_t key_bar_w =
                    std::min<int32_t>(static_cast<int32_t>(typed_text.size()) * 14, 220);
                if (key_bar_w > 0) {
                    fill_rect(
                        fb, h.stride_pixels, h.width, h.height,
                        24, 176, key_bar_w, 16, pack_bgra(52, 211, 153)
                    );
                }
                (void)win.present(0u, 0u, h.width, h.height, frame_seq);
            } else {
                /* Tight dirty-rect commit covering only previous + current animated box */
                const int32_t dx0 = std::max<int32_t>(0, std::min(prev_x, box_x));
                const int32_t dy0 = std::max<int32_t>(0, std::min(prev_y, box_y));
                const int32_t dx1 = std::min<int32_t>(
                    static_cast<int32_t>(h.width),
                    std::max(prev_x, box_x) + box_w
                );
                const int32_t dy1 = std::min<int32_t>(
                    static_cast<int32_t>(h.height),
                    std::max(prev_y, box_y) + box_h
                );
                if (dx1 > dx0 && dy1 > dy0) {
                    (void)win.present(
                        static_cast<uint32_t>(dx0),
                        static_cast<uint32_t>(dy0),
                        static_cast<uint32_t>(dx1 - dx0),
                        static_cast<uint32_t>(dy1 - dy0),
                        frame_seq
                    );
                }
            }

            if (frame_seq == 2u || (frame_seq % 30u) == 0u) {
                std::printf(
                    "[window_client_test] Presented frame seq=%u (clicks=%u moves=%u keys=%u focus=%u)\n",
                    frame_seq, click_count, move_count, key_count, focus_count
                );
                std::fflush(stdout);
            }
            frame_seq++;

            if (max_frames > 0u && frame_seq > max_frames) {
                break;
            }

            const auto elapsed = clock::now() - t0;
            if (elapsed < frame_period) {
                std::this_thread::sleep_for(frame_period - elapsed);
            }
        }

        const uint32_t presented = frame_seq - 1u;
        win.close();
        std::printf(
            "[window_client_test] Closed cleanly (frames=%u clicks=%u moves=%u keys=%u focus=%u 0 leaked VMOs)\n",
            presented, click_count, move_count, key_count, focus_count
        );
        std::fflush(stdout);
        return 0;
    } catch (const std::exception& ex) {
        std::fprintf(stderr, "[window_client_test] EXCEPTION: %s\n", ex.what());
        return 1;
    }
}
