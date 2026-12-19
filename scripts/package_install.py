"""运行 python scripts/package_install.py [amd64|arm64]，省略架构时打包两种架构。

将 bin/ 中生成的 .sh 文件上传到 Linux，核对本工具输出的 SHA256 后执行
sudo bash ./MMPanel-install-linux-amd64.sh --port 12889（按 CPU 架构更换文件名）。
使用 --uninstall --dry-run 预览主控卸载，使用 --uninstall 执行。
"""

import argparse
import base64
import gzip
import hashlib
from pathlib import Path
import tempfile


MACHINES = {"amd64": 62, "arm64": 183}  # ELF e_machine

WRAPPER = r"""#!/usr/bin/env bash
set -euo pipefail
usage() {
    echo '用法 sudo bash ./MMPanel-install-linux-@ARCH@.sh [--port 12889 | --uninstall [--dry-run]]' >&2
    exit 2
}
if [[ ! -f "${BASH_SOURCE[0]:-}" ]]; then
    echo '不支持管道运行，请先保存为文件。' >&2
    usage
fi
if [[ ${1:-} == --uninstall ]]; then
    [[ $# == 1 || $# == 2 && $2 == --dry-run ]] || usage
elif (( $# != 0 )) && [[ $# != 2 || $1 != --port || ! ${2:-} =~ ^[0-9]+$ ]]; then
    usage
fi
umask 077
work=$(mktemp -d -- "${TMPDIR:-/tmp}/mmpanel.XXXXXXXXXX")
cleanup() {
    rm -f -- "$work/install.sh" "$work/mmpanel-linux-@ARCH@"
    rmdir -- "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
(
    cd -- "$work"
    base64 -d <<'INSTALLER' | gzip -dc > install.sh
@INSTALLER@
INSTALLER
    printf '%s\n' '@SCRIPT_HASH@  install.sh' | sha256sum -c -
    if [[ ${1:-} == --uninstall ]]; then
        exec bash ./install.sh "$@"
    fi
    base64 -d <<'BINARY' | gzip -dc > mmpanel-linux-@ARCH@
@BINARY@
BINARY
    printf '%s\n' '@BINARY_HASH@  mmpanel-linux-@ARCH@' | sha256sum -c -
    chmod 700 ./mmpanel-linux-@ARCH@
    bash ./install.sh --binary ./mmpanel-linux-@ARCH@ --sha256 @BINARY_HASH@ "$@"
)
"""


def encode(data):
    return base64.encodebytes(gzip.compress(data, compresslevel=6, mtime=0)).decode("ascii").rstrip()


def package(root, arch):
    # Git on Windows may check out the installer with CRLF.
    script = (root / "install.sh").read_text(encoding="utf-8-sig").encode("utf-8")
    if b"--binary" not in script or b"--sha256" not in script:
        raise ValueError("install.sh 必须支持 --binary 和 --sha256")
    source = root / "bin" / f"mmpanel-linux-{arch}"
    binary = source.read_bytes()
    if binary[:6] != b"\x7fELF\x02\x01" or int.from_bytes(binary[18:20], "little") != MACHINES[arch]:
        raise ValueError(f"{source} 不是 {arch} 的 64 位小端 ELF 文件")
    output = source.with_name(f"MMPanel-install-linux-{arch}.sh")
    data = (WRAPPER.replace("@ARCH@", arch)
            .replace("@SCRIPT_HASH@", hashlib.sha256(script).hexdigest())
            .replace("@BINARY_HASH@", hashlib.sha256(binary).hexdigest())
            .replace("@INSTALLER@", encode(script))
            .replace("@BINARY@", encode(binary))).encode("utf-8")
    handle = tempfile.NamedTemporaryFile(dir=output.parent, delete=False)
    temp = Path(handle.name)
    try:
        with handle:
            handle.write(data)
        temp.chmod(0o755)
        temp.replace(output)
    finally:
        temp.unlink(missing_ok=True)
    return output, hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", nargs="?", choices=MACHINES)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    for arch in ([args.arch] if args.arch else MACHINES):
        try:
            output, digest = package(root, arch)
        except (OSError, ValueError) as error:
            parser.error(str(error))
        print(f"{digest}  {output.name}")


if __name__ == "__main__":
    main()
