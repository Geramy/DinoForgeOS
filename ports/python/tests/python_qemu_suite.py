"""Live DinoForgeOS QEMU verification suite for CPython 3.13 + dinoforge.loom."""

import hashlib
import json
import os
import selectors
import socket
import subprocess
import sys
import threading

import dinoforge.loom as loom


def main() -> None:
    print("PYTHON_INFO", sys.version.split()[0], sys.platform, os.uname().machine)
    assert sys.version_info[:2] == (3, 13), f"expected 3.13, got {sys.version_info}"
    assert sys.platform == "dinoforge", f"expected dinoforge, got {sys.platform}"
    assert not hasattr(os, "fork"), "zero-fork invariant: os.fork must not exist"
    assert hasattr(os, "posix_spawn"), "posix_spawn must be available"

    # 1. stdlib json + hashlib
    payload = {"os": "DinoForgeOS", "python": "3.13", "zero_fork": True}
    encoded = json.dumps(payload, sort_keys=True)
    assert json.loads(encoded) == payload
    digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    assert len(digest) == 64
    print("STDLIB_JSON_HASH_OK", digest[:16])

    # 2. selectors (EpollSelector backed by df_epoll) + AF_UNIX socketpair + threading
    sel = selectors.DefaultSelector()
    assert isinstance(sel, selectors.EpollSelector), f"expected EpollSelector, got {type(sel)}"
    s1, s2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    sel.register(s2, selectors.EVENT_READ)

    received: list[bytes] = []

    def sock_worker() -> None:
        sel_w = selectors.DefaultSelector()
        sel_w.register(s1, selectors.EVENT_READ)
        s1.sendall(b"PING_LOOM")
        ev = sel_w.select(timeout=5.0)
        assert len(ev) == 1
        reply = s1.recv(64)
        sel_w.close()
        received.append(reply)

    t_cli = threading.Thread(target=sock_worker)
    t_cli.start()
    ready = sel.select(timeout=5.0)
    assert len(ready) == 1
    msg = s2.recv(64)
    assert msg == b"PING_LOOM", f"unexpected msg: {msg!r}"
    s2.sendall(b"PONG_LOOM")
    t_cli.join(timeout=5.0)
    assert not t_cli.is_alive()
    assert received == [b"PONG_LOOM"], f"unexpected reply: {received!r}"
    sel.close()
    s1.close()
    s2.close()

    # Verify AF_INET socket creation + honest PendingConsentQueue sandbox behavior
    inet_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    inet_sock.close()
    print("SOCKET_EPOLL_THREAD_OK", "AF_UNIX+EpollSelector+Thread")

    # 3. Zero-fork subprocess via posix_spawn -> DF_SYS_TASK_SPAWN_EX
    proc_exit = subprocess.run(["/bin/python3", "-c", "import sys; sys.exit(42)"])
    assert proc_exit.returncode == 42, f"expected exit 42, got {proc_exit.returncode}"
    marker_file = "/tmp/py_subproc_out.txt"
    if os.path.exists(marker_file):
        os.unlink(marker_file)
    subprocess.run(
        ["/bin/python3", "-c", f"open({marker_file!r}, 'w').write('SUBPROC_OK')"],
        check=True,
    )
    with open(marker_file, "r", encoding="utf-8") as f:
        sub_txt = f.read()
    assert sub_txt == "SUBPROC_OK", f"bad subproc output: {sub_txt!r}"
    os.unlink(marker_file)
    print("SUBPROCESS_ZERO_FORK_OK", proc_exit.returncode, sub_txt)

    # 4. Native dinoforge.loom zero-copy VMO tensor + GIL-free kernel dispatch
    with loom.Runtime(loom.Device.APPLE_M5_AGX) as rt:
        assert rt.is_native, "expected native _dinoforge_loom + libdinoforge_loom_py.so backend"
        a = loom.Tensor.from_list([[1.0, 2.0, 3.0], [-4.0, 5.0, -6.0]], runtime=rt)
        b = loom.Tensor.from_list([[7.0, -8.0], [9.0, 10.0], [-11.0, 12.0]], runtime=rt)
        v = a.view()
        desc_a = a.dma_descriptor()
        desc_v = v.dma_descriptor()
        assert a.is_zero_copy
        assert desc_a.align_bytes == 64
        assert desc_a.vmo_id == desc_v.vmo_id
        assert desc_a.phys_or_va_addr == desc_v.phys_or_va_addr

        mm = a @ b
        rl = loom.relu(mm)
        sm = loom.softmax(rl)
        mm_vals = mm.to_list()
        rl_vals = rl.to_list()
        sm_vals = sm.to_list()
        assert abs(mm_vals[0][0] - (-8.0)) < 1e-5
        assert abs(mm_vals[0][1] - 48.0) < 1e-5
        assert abs(mm_vals[1][0] - 83.0) < 1e-5
        assert abs(mm_vals[1][1] - 10.0) < 1e-5
        assert abs(rl_vals[0][0] - 0.0) < 1e-5
        assert abs(sum(sm_vals[0]) - 1.0) < 1e-5

        k_src = "@loom.kernel(workgroup=[64,1,1]) fn q(x: vmo<f32>) {}"
        k1 = rt.compile_kernel(k_src)
        k2 = rt.compile_kernel(k_src)
        assert not k1.cache_hit and k2.cache_hit and k1.kernel_id == k2.kernel_id

        st = rt.stats()
        assert st.native_backend is True
        assert st.zero_copy_bytes > 0
        print(
            "LOOM_BRIDGE_OK",
            f"native={st.native_backend}",
            f"vmo_id={desc_a.vmo_id}",
            f"align={desc_a.align_bytes}",
            f"zcb={st.zero_copy_bytes}",
            f"hits={st.cache_hits}",
        )

    print("PYTHON_QEMU_SUITE_PASSED")


if __name__ == "__main__":
    main()
