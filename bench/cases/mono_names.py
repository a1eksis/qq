"""Fixtures for compact generic specialization name collisions."""

import hashlib


def _collision_digest(base):
    return hashlib.sha256(
        b"qq-mono-name-v1"
        + len(base).to_bytes(8, "little")
        + base.encode()
        + (1).to_bytes(8, "little")
        + bytes((3,))
        + (64).to_bytes(8, "little")
        + bytes((0,))
    ).hexdigest()


def _collision_names():
    prefix = "G" * 12
    long_name = prefix + "x" * (4200 - len(prefix))
    return prefix, long_name, "h" + _collision_digest(long_name)


def _compact_fn_collision():
    prefix, long_name, arg_name = _collision_names()
    return (f"enum {arg_name}: Empty\n"
            f"{prefix}<T>(x T) T: x\n{long_name}<T>(x T) T: x\n"
            f"main():\n _={prefix}({arg_name}.Empty)\n"
            f" _={long_name}(1)\n")


def _compact_ownedfn_collision():
    prefix = "G" * 12
    long_name = prefix + "x" * (4200 - len(prefix))
    h = hashlib.sha256(b"qq-mono-name-v1")
    h.update(len(long_name).to_bytes(8, "little"))
    h.update(long_name.encode())
    h.update((1).to_bytes(8, "little"))
    h.update(bytes((17, 15)))
    h.update((256).to_bytes(8, "little"))
    h.update((1).to_bytes(8, "little"))
    h.update(bytes((3,)))
    h.update((64).to_bytes(8, "little"))
    h.update(bytes((0,)))
    h.update(bytes((3,)))
    h.update((64).to_bytes(8, "little"))
    h.update(bytes((0,)))
    arg_name = "h" + h.hexdigest()
    return ("mut counter=1\n"
            f"enum {arg_name}: Empty\n"
            f"{prefix}<T>(x T) uint uses alloc state: 1\n"
            f"{long_name}<T>(x T) uint uses alloc state: 1\n"
            f"main() uses alloc state:\n _={prefix}({arg_name}.Empty)\n"
            " f OwnedFn(uint) uint uses state=move |x uint| { counter+x }\n"
            f" _={long_name}(f)\n")


def _compact_method_collision():
    prefix, long_name, arg_name = _collision_names()
    return (f"struct Receiver: value uint\n"
            f"Receiver.{prefix}<T>(x T) T: x\n"
            f"Receiver.{long_name}<T>(x T) T: x\n"
            f"enum {arg_name}: Empty\n"
            f"main():\n r=Receiver{{value=0}}\n"
            f" _=r.{prefix}({arg_name}.Empty)\n"
            f" _=r.{long_name}(1)\n")


def _compact_enum_method_case(calls):
    prefix, long_name, arg_name = _collision_names()
    source = (f"enum Receiver: Start\n"
              f"Receiver.{prefix}<T>(x T) T: x\n"
              f"Receiver.{long_name}<T>(x T) T: x\n"
              f"enum {arg_name}: Empty\n"
              f"main():\n r=Receiver.Start\n")
    for method in calls:
        if method == "short":
            source += f" _=r.{prefix}({arg_name}.Empty)\n"
        else:
            source += f" _=r.{long_name}(1)\n"
    return source
