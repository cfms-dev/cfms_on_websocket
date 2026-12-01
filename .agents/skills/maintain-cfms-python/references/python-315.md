# Python 3.15 guidance

## Contents

- Version and runtime policy
- Adopt Python 3.15 features deliberately
- Annotation rules
- Typing and data shapes
- Free-threading and concurrency
- Deprecation workflow
- Primary sources

## Version and runtime policy

The live repository is authoritative. `pyproject.toml` declares `requires-python = ">=3.15"` and `.github/workflows/test.yml` verifies both standard `3.15` (GIL enabled) and free-threaded `3.15t` (GIL disabled) builds. `pytest.ini` promotes `The global interpreter lock (GIL) has been enabled.*:RuntimeWarning` to an error.

When touching code or dependencies, verify that changes work cleanly on both `3.15` and `3.15t` without triggering GIL re-enabling warnings or relying on implicit GIL synchronization.

## Adopt Python 3.15 features deliberately

Adopt a Python 3.15 feature only for a demonstrated readability, correctness, security, observability, or measured performance benefit:

### Deferred annotations (PEP 649 and PEP 749)

Use default lazy annotation semantics. Leave ordinary forward references unquoted. Do not add `from __future__ import annotations`; it retains legacy PEP 563 stringized behavior and is deprecated.

Do not assume laziness means annotations can never execute. Access through `inspect.signature()`, `__annotations__`, `typing.get_type_hints()`, or `annotationlib` evaluates names and can expose missing imports or side effects.

### Explicit lazy imports (PEP 810)

`lazy import` and `lazy from` defer module execution to first use, moving import-time exceptions and side effects to the reification point. Do not enable global lazy imports for this stateful server. Use explicit lazy imports only after measuring a meaningful startup or memory problem and tracing extension registration, Pluggy hooks, provider discovery, configuration, logging, and optional-import failure timing.

### `frozendict` (PEP 814) and `sentinel` (PEP 661)

- Use `frozendict` only for a genuinely immutable mapping contract after confirming downstream code accepts `Mapping` rather than requiring or mutating a `dict` (and check serialization compatibility with `msgspec`/`pydantic`).
- Use `sentinel` when a public or cross-module missing-value state benefits from stable identity, concise representation, typing, and pickling. Do not replace every private `object()` sentinel mechanically.

### Comprehension unpacking (PEP 798)

Use `*` / `**` unpacking in comprehensions or generator expressions only when it is clearer than the existing nested comprehension or `itertools` form and preserves ordering, overwrite, and laziness semantics.

### UTF-8 default (PEP 686)

UTF-8 mode is enabled by default independently of locale. Keep explicit `encoding="utf-8"` at protocol, configuration, archive, manifest, credential, subprocess, and other persistence/interchange boundaries; the ambient default is not permission to make file formats locale-implicit.

### Package startup configuration (PEP 829) and `.pth` files

`.start` entry-point files make executable startup hooks auditable, `.pth` import lines are deprecated, and `.pth` files use `utf-8-sig`. Keep optional extension startup explicitly controlled by CFMS manifest discovery rather than ambient `.pth` side effects.

### Template strings (PEP 750) and compression namespace (PEP 784)

- Do not replace f-strings with t-strings mechanically; t-strings are useful only with an intentional renderer at an escaping or DSL boundary. Use SQLAlchemy parameter binding for SQL and argument sequences for subprocesses.
- `compression.zstd` and `compression.{gzip,bz2,lzma,zlib}` are available, while top-level compression modules remain supported. Do not change CFMS backup compression formats without an archive compatibility, versioning, failure-recovery, and migration design.

### Soft deprecations and syntax churn

- Do not replace `re.match()` solely because `re.prefixmatch()` exists; `re.match()` is soft-deprecated with no planned removal.
- Avoid syntax-only churn (such as stripping parentheses in `except A, B:`). Never place `return`, `break`, or `continue` in `finally`, which emits a `SyntaxWarning`.

## Annotation rules

Use normal unquoted annotations when names are available at evaluation time. Use `annotationlib.get_annotations()` with the least powerful format that meets the need:

- `Format.STRING` when only source-like names are required;
- `Format.FORWARDREF` when unresolved names must be represented safely;
- `Format.VALUE` only when actual runtime values are required and evaluation is expected.

Do not read, write, delete, or mutate `__annotations__` directly. Do not depend on private `typing` implementation classes; use `typing.get_origin()` and `typing.get_args()`.

### Pluggy exception

Pluggy obtains hook parameter names through `inspect.signature()`. This evaluates deferred annotations and raises `NameError` for a type imported only under `TYPE_CHECKING`. Use an explicit string annotation on both the hook specification and implementation:

```python
if TYPE_CHECKING:
    from sqlalchemy.orm import Session as OrmSession


@hookimpl
def ext_before_file_upload_finalize(
    session: "OrmSession",
    id: str,
    path: str,
    sha256: str,
) -> None: ...
```

Do not quote all annotations globally to solve this local framework boundary.

## Typing and data shapes

Prefer modern Python forms:

- `list[str]`, `dict[str, Any]`, and `X | None` rather than legacy aliases;
- `class Box[T]:` / `def choose[T](...)` for genuine generics;
- `Self` for fluent or alternative constructors returning the current class;
- `StrEnum` for values that cross configuration/protocol boundaries as strings;
- frozen, slotted dataclasses for immutable decisions or snapshots;
- `collections.abc` for behavioral input types and `typing` for special typing constructs;
- `TypedDict(closed=True)` or `extra_items=...` for static shape precision while keeping runtime validation (`jsonschema` / `pydantic` / `msgspec`) at untrusted boundaries.

Treat `TypeForm` and `@typing.disjoint_base` as specialized typing tools, not general refactors. Keep annotations truthful and useful: do not replace a precise type with `Any` to silence a checker, add `cast()` without a runtime invariant, or create a protocol only to avoid importing an existing concrete project contract.

Use `datetime.datetime.now(datetime.UTC).date()` rather than `datetime.date.today()` so the date has an explicit UTC basis. Use `datetime.UTC`, not `datetime.timezone.utc`. Use aware datetimes for absolute timestamps; preserve existing Unix-float protocol/database contracts unless an explicit migration changes them.

## Free-threading and concurrency

CFMS has process-global configuration, provider managers, Pluggy state, locks, threads, ORM sessions, and native extensions, and runs on `websockets.sync` threads.

- Never rely on the GIL for safety, even when running on standard `3.15`.
- Never share one SQLAlchemy `Session` across threads. Preserve explicit locks around shared in-process state.
- Do not convert `websockets.sync` server code to asyncio merely to use an asyncio feature. For actual asyncio code (such as async test clients), avoid the deprecated asyncio policy system; prefer `asyncio.run()` or `asyncio.Runner` with a `loop_factory`.
- Treat the JIT, tail-calling interpreter, subinterpreters (`concurrent.interpreters`), and the `profiling` package (`Tachyon` sampling profiler) as separate operational/benchmarking choices rather than drop-in assumptions.

## Deprecation workflow

Before changing an allegedly deprecated API:

1. Search the source and lockfile.
2. Identify the exact owning package and installed version.
3. Reproduce the warning with developer warnings visible when safe.
4. Read the official documentation, deprecation entry, replacement semantics, and migration guide for that version.
5. Check all call sites and behavior differences.
6. Make the narrowest change and add a behavioral regression test when behavior can change.

Do not use undocumented or private APIs. Notable Python 3.14/3.15 removals and deprecations to watch for:

- Removed in 3.15: `importlib`/`zipimport` `load_module()` (use `exec_module()`), `PurePath.is_reserved()` (use `os.path.isreserved()` on Windows), `sre_compile`/`sre_constants`/`sre_parse`, `code.co_lnotab`, `typing.no_type_check_decorator`, missing/unknown fields in AST node construction (`TypeError`), positional `sqlite3.connect()` args after `database` (now keyword-only).
- Deprecated: `typing.ByteString` / `collections.abc.ByteString` (use `Buffer` or explicit union), `asyncio.iscoroutinefunction()` (use `inspect.iscoroutinefunction()`), asyncio policy system, `argparse.FileType`, `PurePath.as_uri()` (use `Path.as_uri()`), `hashlib` `string=` parameter, protocol `isinstance` checks without `@runtime_checkable`, stdlib module `__version__` attributes (use `importlib.metadata.version()`), and `profile` (`cProfile` / `profiling` remain).

## Primary sources

- [What's new in Python 3.15](https://docs.python.org/3.15/whatsnew/3.15.html)
- [Python 3.15 deprecations](https://docs.python.org/3.15/deprecations/index.html)
- [Annotations best practices](https://docs.python.org/3.15/howto/annotations.html)
- [`annotationlib`](https://docs.python.org/3.15/library/annotationlib.html)
- [`typing`](https://docs.python.org/3.15/library/typing.html)
