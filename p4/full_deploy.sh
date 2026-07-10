#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
P4_DIR="$ROOT/p4"
VENV="$ROOT/.venv-p4"
P4_TOOLS_DIR="${P4_TOOLS_DIR:-$ROOT/.p4-tools}"
UV_CACHE_DIR="${UV_CACHE_DIR:-$ROOT/.uv-cache}"
UV_PYTHON_INSTALL_DIR="${UV_PYTHON_INSTALL_DIR:-$ROOT/.uv-python}"

usage() {
    cat <<EOF
Usage: $0 --install | --install-p4-toolchain | --compile | --run-controller | --run-topology | --run-nsfnet-topology | --check | --all

  --install                 Install apt packages and Python/Ryu/P4Runtime deps
  --install-p4-toolchain    Install p4c + BMv2/simple_switch_grpc using p4-utils installer
  --compile                 Compile p4/p4src/mitigate.p4
  --run-controller          Run controller/ft_ryu.py with P4Runtime mitigation enabled
  --run-topology            Run hybrid BMv2 + OVS Mininet topology (3 hosts)
  --run-nsfnet-topology     Run NSFNet hybrid BMv2 + OVS Mininet topology (13 hosts)
  --check                   Check installed requirements
  --all                     Run --install, --install-p4-toolchain, --compile, --check
EOF
}

find_uv() {
    if command -v uv >/dev/null 2>&1; then
        command -v uv
        return 0
    fi

    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
        local sudo_home
        sudo_home="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
        if [ -x "$sudo_home/.local/bin/uv" ]; then
            echo "$sudo_home/.local/bin/uv"
            return 0
        fi
    fi

    if [ -x "$HOME/.local/bin/uv" ]; then
        echo "$HOME/.local/bin/uv"
        return 0
    fi

    return 1
}

run_as_project_user() {
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
        sudo -u "$SUDO_USER" env \
            UV_CACHE_DIR="$UV_CACHE_DIR" \
            UV_PYTHON_INSTALL_DIR="$UV_PYTHON_INSTALL_DIR" \
            "$@"
    else
        env \
            UV_CACHE_DIR="$UV_CACHE_DIR" \
            UV_PYTHON_INSTALL_DIR="$UV_PYTHON_INSTALL_DIR" \
            "$@"
    fi
}

install_deps() {
    if [ "$EUID" -ne 0 ]; then
        echo "--install requires sudo" >&2
        exit 1
    fi

    apt-get update
    apt-get install -y \
        python3-venv python3-pip mininet openvswitch-switch \
        iperf3 hping3 tcpdump net-tools \
        build-essential cmake git automake autoconf libtool pkg-config \
        bison flex libfl-dev libboost-all-dev libgmp-dev libpcap-dev \
        libssl-dev libffi-dev libjudy-dev libreadline-dev

    local uv_bin
    if ! uv_bin="$(find_uv)"; then
        echo "uv is required to provision Python 3.11 (Ryu is incompatible with Python 3.14)." >&2
        echo "Install it first as your normal user: curl -LsSf https://astral.sh/uv/install.sh | sh" >&2
        exit 1
    fi

    run_as_project_user "$uv_bin" python install 3.11
    run_as_project_user "$uv_bin" venv --clear --python 3.11 "$VENV"
    run_as_project_user "$VENV/bin/python" -m ensurepip --upgrade

    # Ryu 4.34 has legacy setuptools hooks and broken wheel metadata.
    # Use pip with an older setuptools and no build isolation; uv's resolver
    # correctly rejects Ryu's metadata, but pip can still install it.
    run_as_project_user "$VENV/bin/python" -m pip install 'setuptools==57.5.0' wheel
    run_as_project_user "$VENV/bin/python" -m pip install --no-build-isolation -r "$P4_DIR/requirements-p4.txt"

    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
        chown -R "$SUDO_USER:$SUDO_USER" "$VENV" "$UV_CACHE_DIR" "$UV_PYTHON_INSTALL_DIR"
    fi
}

install_p4_toolchain() {
    if [ "$EUID" -ne 0 ]; then
        echo "--install-p4-toolchain requires sudo" >&2
        exit 1
    fi

    apt-get update
    apt-get install -y \
        git ca-certificates sudo \
        build-essential cmake automake autoconf libtool pkg-config \
        bison flex libfl-dev libboost-all-dev libgmp-dev libpcap-dev \
        libssl-dev libffi-dev libjudy-dev libreadline-dev \
        python3 python3-pip python3-venv

    mkdir -p "$P4_TOOLS_DIR"
    if [ ! -d "$P4_TOOLS_DIR/p4-utils/.git" ]; then
        git clone https://github.com/nsg-ethz/p4-utils.git "$P4_TOOLS_DIR/p4-utils"
    else
        git -C "$P4_TOOLS_DIR/p4-utils" pull --ff-only
    fi

    local installer="$P4_TOOLS_DIR/p4-utils/install-tools/install-p4-dev.sh"
    local patched_installer="$P4_TOOLS_DIR/install-p4-dev-ubuntu26.sh"

    # p4-utils currently guards its installer to Ubuntu 20.04/22.04.
    # Ubuntu 26.04 is not officially supported by that script, but the user is
    # already on 26.04 and needs p4c/simple_switch_grpc. Keep the upstream file
    # untouched and patch only the local copy used by this project.
    python3 - "$installer" "$patched_installer" <<'PY'
import pathlib
import sys

src = pathlib.Path(sys.argv[1])
dst = pathlib.Path(sys.argv[2])
text = src.read_text()

# The upstream script contains an accidental bare path/comment line near the
# header. Turn it into a real comment if present.
text = text.replace(
    "/home/ubuntu20/p4-tools/p4-utils# scripts installs required software",
    "# scripts installs required software",
)

# Ubuntu 26.04 renamed/retired some package names used by the older
# p4-utils installer.
text = text.replace("libgc1c2", "libgc1")

# Ubuntu 26.04 enforces PEP 668 for system Python. The upstream installer uses
# sudo pip3 for system-level P4 toolchain components, so allow those legacy
# installs explicitly in the patched copy.
text = text.replace("pip3 install ", "pip3 install --break-system-packages ")

needle = "    if [ ${supported_distribution} -eq 1 ]"
override = """    if [ "${ID}" = "ubuntu" ] && [ "${VERSION_ID}" = "26.04" ]
    then
        supported_distribution=1
    fi

"""
if override not in text:
    text = text.replace(needle, override + needle)

dst.write_text(text)
dst.chmod(0o755)
PY

    bash "$patched_installer"
}

compile_p4() {
    if ! command -v p4c-bm2-ss >/dev/null 2>&1; then
        echo "p4c-bm2-ss is missing. Run: sudo bash p4/full_deploy.sh --install-p4-toolchain" >&2
        exit 1
    fi

    mkdir -p "$P4_DIR/build"
    p4c-bm2-ss --p4v 16 \
        --p4runtime-files "$P4_DIR/build/mitigate.p4info.txt" \
        -o "$P4_DIR/build/mitigate.json" \
        "$P4_DIR/p4src/mitigate.p4"
}

check_deps() {
    local failed=0
    for cmd in p4c-bm2-ss simple_switch_grpc simple_switch_CLI mn ovs-vsctl; do
        if command -v "$cmd" >/dev/null 2>&1; then
            echo "OK $cmd"
        else
            echo "MISSING $cmd"
            failed=1
        fi
    done

    if [ -x "$VENV/bin/python" ]; then
        "$VENV/bin/python" -c 'import ryu, torch, sklearn, pandas, p4runtime_sh, grpc; print("OK Python dependencies")' || failed=1
    else
        echo "MISSING $VENV"
        failed=1
    fi

    return "$failed"
}

run_controller() {
    if [ ! -x "$VENV/bin/python" ]; then
        echo "Missing Python venv. Run: sudo bash p4/full_deploy.sh --install" >&2
        exit 1
    fi

    export P4_MITIGATION_ENABLED=1
    export P4_GRPC_ADDR="${P4_GRPC_ADDR:-127.0.0.1:50051}"
    export P4INFO_PATH="${P4INFO_PATH:-$P4_DIR/build/mitigate.p4info.txt}"
    export P4_JSON_PATH="${P4_JSON_PATH:-$P4_DIR/build/mitigate.json}"
    exec "$VENV/bin/python" "$ROOT/scripts/ryu_manager_compat.py" \
        --ofp-tcp-listen-port 6633 \
        "$ROOT/controller/ft_ryu.py"
}

run_topology() {
    if [ "$EUID" -ne 0 ]; then
        echo "--run-topology requires sudo" >&2
        exit 1
    fi
    if [ ! -f "$P4_DIR/build/mitigate.json" ]; then
        echo "Missing P4 build artifact. Run: bash p4/full_deploy.sh --compile" >&2
        exit 1
    fi

    mn -c
    exec /usr/bin/python3 "$ROOT/topology/hybrid_topology.py"
}

run_nsfnet_topology() {
    if [ "$EUID" -ne 0 ]; then
        echo "--run-nsfnet-topology requires sudo" >&2
        exit 1
    fi
    if [ ! -f "$P4_DIR/build/mitigate.json" ]; then
        echo "Missing P4 build artifact. Run: bash p4/full_deploy.sh --compile" >&2
        exit 1
    fi

    mn -c
    exec /usr/bin/python3 "$ROOT/topology/nsfnet_hybrid_topology.py"
}

case "${1:-}" in
    --install) install_deps ;;
    --install-p4-toolchain) install_p4_toolchain ;;
    --compile) compile_p4 ;;
    --check) check_deps ;;
    --run-controller) run_controller ;;
    --run-topology) run_topology ;;
    --run-nsfnet-topology) run_nsfnet_topology ;;
    --all) install_deps; install_p4_toolchain; compile_p4; check_deps ;;
    *) usage; exit 2 ;;
esac
