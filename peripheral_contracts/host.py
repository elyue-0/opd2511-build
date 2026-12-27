"""Exercise the pinned publisher verbatim. No I/O Kit or kernel stubs."""
import subprocess
from inputs import HERE, check


def host(out, env):
    touch = out / 'touch'
    cpp = (touch / 'IcelandTouchProbe.cpp').read_text()
    # Inputs are pinned before extraction; copy state, sink registration and
    # publishFingers without rewriting their definitions or touching MMIO code.
    a = cpp.index('volatile uint32_t native_touch_seq =')
    b = cpp.index('\n}\n\nnamespace {', a)
    c = cpp.index('static constexpr uint32_t kNativeHidMaxX =')
    d = cpp.index('\nvoid touchWorker(', c)
    check(a < b < c < d and 'unsigned rotMode = 1u;' in cpp and
          'unsigned flipMask = 0u;' in cpp, 'touch publication boundary')
    (out / 'finger_slice.inc').write_text(cpp[a:b] + '\n' + cpp[c:d])
    args = ['-O1', '-Wall', '-Wextra', '-Werror', '-fsanitize=address,undefined',
            '-fno-sanitize-recover=all', '-I', touch, '-I', out]
    subprocess.run(['clang-22', '-std=c11', *args, '-c', touch / 'IcelandNvtProtocol.c',
                    '-o', out / 'reader.o'], check=True, env=env)
    subprocess.run(['clang++-22', '-std=c++17', *args, HERE / 'touch_host.cpp',
                    out / 'reader.o', '-o', out / 'touch-host'], check=True, env=env)
    return subprocess.check_output([out / 'touch-host'], text=True, env=env).strip()
