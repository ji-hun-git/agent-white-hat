"""The part of `dataclasses` that this program uses, without what it takes to load it.

dataclasses brings the modules along that take Python code apart (inspect, ast, dis, tokenize): 15 ms, and another half a millisecond for
every class. The guard's hook is a new process before every step of an agent, and this was a sixth of its time. The names mean the same here:
@dataclass with or without frozen=True, field(), replace(), asdict() and __post_init__. There is no inheritance, no order and no slots, and
asdict() goes one level deep.
"""
from __future__ import annotations

from operator import attrgetter
from reprlib import recursive_repr

_NOTHING = object()  # was given
_FIELDS = "__record_fields__"


class _Field:
    __slots__ = ("default", "default_factory", "repr", "compare")

    def __init__(self, default, default_factory, repr, compare):
        self.default, self.default_factory, self.repr, self.compare = default, default_factory, repr, compare


def field(*, default=_NOTHING, default_factory=_NOTHING, repr=True, compare=True):
    return _Field(default, default_factory, repr, compare)


def dataclass(cls=None, *, frozen: bool = False):
    if cls is None:
        return lambda c: dataclass(c, frozen=frozen)
    fields: dict[str, _Field] = {}
    takes, does, known = ["self"], [], {"_nothing": _NOTHING, "_set": object.__setattr__}
    for n, name in enumerate(cls.__annotations__):
        given = cls.__dict__.get(name, _NOTHING)
        f = fields[name] = given if isinstance(given, _Field) else _Field(given, _NOTHING, True, True)
        value = name
        if f.default_factory is not _NOTHING:
            takes.append(f"{name}=_nothing")
            known[f"_{n}"] = f.default_factory
            value = f"_{n}() if {name} is _nothing else {name}"
            delattr(cls, name)
        elif f.default is not _NOTHING:
            if f.default.__class__.__hash__ is None:
                raise ValueError(f"{cls.__name__}.{name}: every record would share this one; use default_factory")
            takes.append(f"{name}=_{n}")
            known[f"_{n}"] = f.default
            setattr(cls, name, f.default)
        else:
            takes.append(name)
        does.append(f"_set(self, {name!r}, {value})" if frozen else f"self.{name} = {value}")
    if hasattr(cls, "__post_init__"):
        does.append("self.__post_init__()")
    exec(f"def __init__({', '.join(takes)}):\n " + "\n ".join(does or ["pass"]), known)  # the names of the fields above, as dataclasses does it
    cls.__init__ = known["__init__"]
    cls.__init__.__qualname__ = f"{cls.__qualname__}.__init__"
    setattr(cls, _FIELDS, tuple(fields))
    cls.__match_args__ = tuple(fields)
    shown, compared = [name for name, f in fields.items() if f.repr], [name for name, f in fields.items() if f.compare]
    whole = attrgetter(*compared, *compared[:1] * (len(compared) == 1)) if compared else lambda _: ()  # a single name would give the bare value

    @recursive_repr()
    def __repr__(self) -> str:
        return f"{type(self).__qualname__}({', '.join(f'{name}={getattr(self, name)!r}' for name in shown)})"

    def __eq__(self, other) -> bool:
        return whole(self) == whole(other) if other.__class__ is self.__class__ else NotImplemented

    def __hash__(self) -> int:
        return hash(whole(self))

    def refuse(self, name, *_):
        raise AttributeError(f"cannot change {name!r}: this record stays as it was made")

    for method in (__repr__, __eq__):
        if method.__name__ not in cls.__dict__:
            setattr(cls, method.__name__, method)
    cls.__hash__ = __hash__ if frozen else None
    if frozen:
        cls.__setattr__ = cls.__delattr__ = refuse
    return cls


def replace(record, /, **changes):
    """The same record with other values in some of its fields."""
    return record.__class__(**{name: getattr(record, name) for name in getattr(record, _FIELDS)} | changes)


def asdict(record) -> dict:
    return {name: getattr(record, name) for name in getattr(record, _FIELDS)}
