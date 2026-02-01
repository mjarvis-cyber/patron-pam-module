#!/usr/bin/env python3
import argparse
import pathlib
import subprocess

# repo root (directory containing this build.py)
ROOT_DIR = pathlib.Path(__file__).resolve().parent

# source paths
SRC_DIR = ROOT_DIR / "src" / "linux"
MODULE_SRC = SRC_DIR / "pam"
INSTALLER_SRC = SRC_DIR / "installer"

# output roots (keep debug + release side-by-side)
TARGET_DIR = ROOT_DIR / "target"
OUT_REL = TARGET_DIR / "release"
OUT_DBG = TARGET_DIR / "debug"

# artifact names (must match Makefile defaults unless overridden)
SO_NAME = "pam_patron.so"
INSTALLER_NAME = "pam-installer"

# generated header
MOD_PRECOMPILED_H = "mod_precompiled.h"
MOD_CONST_NAME = "c_PamModule"

PRECOMPILED_HEADER_TEMPLATE = """\
/*
 *  THIS IS A GENERATED HEADER FILE
 */
#ifndef {define}
#define {define}

unsigned char {var_name}[{arr_len}] = {{ {init_list} }};
unsigned int {var_name}_len = {arr_len};

#endif  // {define}
"""


def _generate_header(binary: bytes, dst_path: pathlib.Path, var_name: str) -> None:
    print(f"\n** Generating header: {dst_path}")
    bin_str = binary.hex()
    arr_elems = [f"0x{bin_str[i:i+2]}" for i in range(0, len(bin_str), 2)]

    header_contents = PRECOMPILED_HEADER_TEMPLATE.format(
        define=dst_path.name.replace(".", "_").upper(),
        var_name=var_name,
        arr_len=len(arr_elems),
        init_list=", ".join(arr_elems),
    )
    dst_path.write_text(header_contents)


def run(cmd, cwd=None):
    print(f"\n> {cmd}")
    subprocess.run(cmd, cwd=cwd, shell=True, check=True)


def build_variant(variant: str) -> None:
    """
    variant: "release" or "debug"
    """
    if variant not in ("release", "debug"):
        raise ValueError("variant must be release or debug")

    out_root = OUT_REL if variant == "release" else OUT_DBG
    pam_out_dir = out_root / "linux" / "pam"
    installer_out_dir = out_root / "linux" / "installer"

    pam_out_dir.mkdir(parents=True, exist_ok=True)
    installer_out_dir.mkdir(parents=True, exist_ok=True)

    so_path = pam_out_dir / SO_NAME
    hdr_path = pam_out_dir / MOD_PRECOMPILED_H

    # 1) build PAM .so
    run(f"make pam-{variant} SO_NAME={SO_NAME}", cwd=ROOT_DIR)

    if not so_path.exists():
        raise FileNotFoundError(f"Expected PAM module not found: {so_path}")

    # 2) generate header from .so (write into pam output dir)
    mod_bin = so_path.read_bytes()
    _generate_header(mod_bin, hdr_path, MOD_CONST_NAME)

    # 3) build installer, pointing include dir at the generated header directory
    # Your Makefile uses PCH_INC_REL / PCH_INC_DBG, so set the right one:
    pch_var = "PCH_INC_REL" if variant == "release" else "PCH_INC_DBG"
    run(
        f"make installer-{variant} "
        f"INSTALLER_NAME={INSTALLER_NAME} "
        f"SO_NAME={SO_NAME} "
        f"{pch_var}={pam_out_dir}",
        cwd=ROOT_DIR,
    )

    print(f"\n** {variant} build complete")
    print(f"   PAM:       {so_path}")
    print(f"   Header:    {hdr_path}")
    print(f"   Installer: {installer_out_dir / INSTALLER_NAME}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("-d", "--debug", action="store_true", help="build debug only")
    parser.add_argument("-r", "--release", action="store_true", help="build release only")
    args = parser.parse_args()

    # default: build both (so you keep debug + release at the same time)
    if args.debug and args.release:
        build_variant("release")
        build_variant("debug")
    elif args.debug:
        build_variant("debug")
    elif args.release:
        build_variant("release")
    else:
        build_variant("release")
        build_variant("debug")
