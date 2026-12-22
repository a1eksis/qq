"""Expected destruction events for one replacement in an ordinary qq block.

Digits 1..4 identify existing owners, 5..6 new ones, 7 an index evaluation,
8 a construction attempt, 9 a caught error or loop exit, and 0 the next statement.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Place:
    name: str
    init: str
    target: str
    live: str   # Live leaves in declaration order, including untouched siblings.
    old: str    # Consecutive leaves replaced by a single assignment.
    indexed: bool = False

    def expected(self, stop: int, mode: str) -> str:
        live = self.live
        assert 1 <= len(self.old) <= 2 and live.count(self.old) == 1
        events = "7" if self.indexed else ""
        pending = ""
        for step, owner in enumerate("56"[:len(self.old)], 1):
            events += "8"
            if step == stop:
                # The destination stays live until the entire RHS exists.
                events += pending[::-1]
                if mode == "break":
                    return events + "9" + live[::-1]
                return events + live[::-1] + ("9" if mode == "propagate" else "")
            pending += owner
        events += self.old[::-1]
        live = live.replace(self.old, pending)
        return events + "0" + ("9" if mode == "break" else "") + live[::-1]


_PAIR = "Pair{Item{1} Item{2}}"
_NEST = "Nest{Item{1} Pair{Item{2} Item{3}} Item{4}}"
_ARRAY = "[Pair{Item{1} Item{2}},Pair{Item{3} Item{4}}]"
_PLACES = (
    Place("whole", "Item{1}", "x", "1", "1"),
    Place("record", _PAIR, "x", "12", "12"),
    Place("first", _PAIR, "x.a", "12", "1"),
    Place("last", _PAIR, "x.b", "12", "2"),
    Place("nested", _NEST, "x.inner", "1234", "23"),
    Place("leaf", _NEST, "x.inner.a", "1234", "2"),
    Place("element", _ARRAY, "x[index()]", "1234", "34", True),
    Place("element_field", _ARRAY, "x[index()].a", "1234", "3", True),
)
_HEADER = """mut trace=0
mut count=0
struct Item: n uint
struct Pair: a,b Item
struct Nest: head Item,inner Pair,tail Item
mark(n uint) uses state { trace=trace*10+n; count++ }
Item.close() uses state: mark(n)
index() uint uses state { mark(7); 1 }
gate(n uint,ok bool) Item!stop uses state { mark(8); ok else stop; Item{n} }
maybe(n uint,ok bool) ?Item uses state { mark(8); if ok: Item{n} else: none }
dump() uses state io { print_u(trace); print_u(count); trace=0; count=0 }
"""


def program() -> tuple[str, list[tuple[str, str]]]:
    source = [_HEADER]
    main = ["main() uses state io:"]
    rows = []
    for place in _PLACES:
        for mode in ("propagate", "return", "break"):
            propagate = mode == "propagate"
            name = f"{place.name}_{mode}"
            items = []
            for i in range(1, len(place.old) + 1):
                args = f"({4 + i},stop!={i})"
                items.append(f"gate{args}?" if propagate else f"(maybe{args} else {mode})")
            rhs = items[0] if len(items) == 1 else "Pair{" + ",".join(items) + "}"
            error = " !stop" if propagate else ""
            source += [f"{name}(stop uint){error} uses state:", f" x={place.init}"]
            statement = f"{place.target}={rhs}"
            if mode == "break":
                source += [" for _..1:", "  " + statement, "  mark(0)", " mark(9)"]
            else:
                source += [" " + statement, " mark(0)"]
            for stop in range(len(items) + 1):
                catch = " !stop: mark(9)" if propagate else ""
                main += [f" {name}({stop}){catch}", " dump()"]
                expected = place.expected(stop, mode)
                assert 0 < len(expected) <= 19 and expected[0] != "0"
                rows.append((f"{name}_{stop}", expected))
    return "\n".join(source + main) + "\n", rows
