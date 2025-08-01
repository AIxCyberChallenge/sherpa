#!/usr/bin/env bash

# Simple environment bootstrapper for this repository.
#
# Features
#   • Confirms that basic system tools (git, docker) are available – offering to
#     install them via apt when missing.
#   • Optionally installs the libxapian-dev development headers.
#   • Optionally creates (or re-uses) a virtual-environment in ./.kudu-venv.
#   • Installs Python dependencies from requirements.txt.
#
# The script is intentionally interactive so it can be re-run safely.

#────────────
# Copyright (C) 2024 Kudu Dynamics LLC
#
# This file is part of AHEM (Automated Harness Expansion Methodology).
#
# AHEM is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# AHEM is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with AHEM. If not, see <https://www.gnu.org/licenses/>.
#
# ────────────

set -euo pipefail

#------------------------------------------------------------------------------
# Ensure required command-line tools are present
#------------------------------------------------------------------------------

# ensure_tool <command|""> <apt-package>
#   If <command> is non-empty the function checks for its presence in PATH. If
#   the command is absent (or <command> is empty) it falls back to verifying
#   that the corresponding apt package is installed via dpkg. When missing it
#   offers an interactive prompt to install it.

ensure_tool() {
    local cmd_name="$1"   # may be empty string for header-only libs like libxapian-dev
    local pkg_name="$2"

    local cmd_missing=false
    if [[ -n "$cmd_name" ]]; then
        if ! command -v "$cmd_name" >/dev/null 2>&1; then
            cmd_missing=true
        fi
    fi

    # If we didn't check a command or the command is present, still ensure the
    # package is installed (covers header-only deps).
    if dpkg -s "$pkg_name" >/dev/null 2>&1; then
        # Package present, and command (if any) is present—nothing to do.
        $cmd_missing && echo "'$cmd_name' will become available after reopening the shell." >&2
        return 0
    fi

    echo "The package '$pkg_name' is required${cmd_name:+ (provides '$cmd_name')}." >&2
    read -rp "Install '$pkg_name' now? [y/N]: " _install_pkg
    case "${_install_pkg:-N}" in
        [yY]|[yY][eE][sS])
            echo "Installing $pkg_name (requires sudo)..."
            sudo apt update && sudo apt install -y "$pkg_name"
            ;;
        *)
            echo "Cannot continue without '$pkg_name'. Please install it and re-run the script." >&2
            exit 1
            ;;
    esac
}

# Verify core dependencies
ensure_tool git git
ensure_tool docker docker.io
ensure_tool "" libxapian-dev

#------------------------------------------------------------------------------
# Optional: Codex CLI installation
#------------------------------------------------------------------------------

# The repository relies on the "codex" command-line tool.  It is **not**
# available via PyPI – the official way to obtain it is to build the Go-based
# CLI from source and install the resulting binary into your $PATH.  Provide a
# helper here so users can bootstrap everything in one go.

# install_codex <install-dir>
#   Build and install the Codex CLI into /usr/local/bin.  <install-dir> is a
#   writable directory that will be removed afterwards.

install_codex() {
    local _tmpdir="$1"

    echo "Cloning Codex CLI …"
    git clone --depth 1 https://github.com/openai/openai-codex.git "$_tmpdir/openai-codex"

    echo "Building Codex CLI (this may take a minute) …"
    pushd "$_tmpdir/openai-codex" >/dev/null
    make
    echo "Installing Codex CLI (requires sudo) …"
    sudo make install
    popd >/dev/null
}

# Detect Codex – offer to install when missing.
if ! command -v codex >/dev/null 2>&1; then
    echo "Codex CLI not detected in PATH. It is required for harness generation."
    read -rp "Install Codex CLI now? [y/N]: " _install_codex
    case "${_install_codex:-N}" in
        [yY]|[yY][eE][sS])
            # Ensure Go tool-chain is present before building Codex.
            ensure_tool go golang-go

            # Create a temporary workspace under /tmp.
            _workdir="$(mktemp -d -t codex-install-XXXXXX)"
            trap 'rm -rf "$_workdir"' EXIT

            install_codex "$_workdir"

            if command -v codex >/dev/null 2>&1; then
                echo "Codex CLI successfully installed."
            else
                echo "[!] Codex install appeared to succeed but 'codex' still not found in PATH." >&2
            fi
            ;;
        *)
            echo "Codex CLI will not be installed – certain scripts may fail without it." >&2
            ;;
    esac
fi

# libxapian-dev is handled by ensure_tool above.

PROJECT_ROOT="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
cd "$PROJECT_ROOT"

# Detect python executable
detect_python() {
    if command -v python3 > /dev/null 2>&1; then
        echo python3
    elif command -v python > /dev/null 2>&1; then
        echo python
    else
        echo "Error: Python interpreter not found in PATH." >&2
        exit 1
    fi
}

PYTHON_BIN="$(detect_python)"

VENV_DIR="${PROJECT_ROOT}/.kudu-venv"

#------------------------------------------------------------------------------
# Virtual-environment handling
#------------------------------------------------------------------------------

activate_venv=false

if [[ -d "$VENV_DIR" ]]; then
    echo "Found existing virtual environment at $VENV_DIR"
    activate_venv=true
else
    read -rp "No virtual environment found. Create one at ./.kudu-venv? [y/N]: " _create
    case "${_create:-N}" in
        [yY]|[yY][eE][sS])
            echo "Creating virtual environment..."
            "$PYTHON_BIN" -m venv "$VENV_DIR"
            activate_venv=true
            ;;
        *)
            echo "Proceeding without a dedicated virtual environment. Ensure you have the right permissions."
            ;;
    esac
fi

# Determine pip invocation (always via python -m pip to avoid PATH issues)

if $activate_venv; then
    # shellcheck source=/dev/null
    source "$VENV_DIR/bin/activate"
fi

# After potential activation re-detect python so it points to venv interpreter
PYTHON_BIN="$(detect_python)"

PIP_CMD=("$PYTHON_BIN" -m pip)

#------------------------------------------------------------------------------
# Requirements installation
#------------------------------------------------------------------------------

if [[ -f "$PROJECT_ROOT/requirements.txt" ]]; then
    echo "Installing dependencies from requirements.txt..."
    "${PIP_CMD[@]}" install --upgrade -r "$PROJECT_ROOT/requirements.txt"
else
    echo "requirements.txt not found – skipping dependency installation." >&2
fi

echo && echo "Environment setup complete. Ready for harness generation! 🚀"

if $activate_venv && [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    echo -e "\nExecute \`source ./.kudu-venv/bin/activate\` to enter the virtual environment."
fi
