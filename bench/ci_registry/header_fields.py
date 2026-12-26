import shutil


def suites(c):
    if not (shutil.which("g++") or shutil.which("clang++")):
        raise ValueError("test_emit_header_field_names requires g++ or clang++")
    return [("test_emit_header_field_names", c.both)]
